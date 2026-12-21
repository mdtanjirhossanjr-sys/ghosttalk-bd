
const express = require("express");
const http = require("http");
const crypto = require("crypto");
const cookie = require("cookie");
const { Server } = require("socket.io");

const app = express();
const server = http.createServer(app);

const io = new Server(server, {
  cors: { origin: "*" },
  pingInterval: 25000,
  pingTimeout: 60000,
  maxHttpBufferSize: 2000000
});

app.use(express.json({ limit: "2mb" }));
app.use(express.static("public"));

const PORT = process.env.PORT || 3000;

const ADMIN_USERNAME = process.env.ADMIN_USERNAME;
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD;
const ADMIN_SESSION_SECRET = process.env.ADMIN_SESSION_SECRET;
console.log("Admin Environment Check:", {
  username: !!ADMIN_USERNAME,
  password: !!ADMIN_PASSWORD,
  sessionSecret: !!ADMIN_SESSION_SECRET
});

const users = new Map();
const waiting = [];
const blocked = new Map();
const adminBlocked = new Set();
const reports = [];
const sessions = new Map();
const loginAttempts = new Map();

function safeEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return false;
  const x = Buffer.from(a);
  const y = Buffer.from(b);
  return x.length === y.length && crypto.timingSafeEqual(x, y);
}

function broadcastOnline() {
  io.emit("online-count", users.size);
}

function isBlocked(a, b) {
  return adminBlocked.has(a) ||
         adminBlocked.has(b) ||
         (blocked.get(a) || new Set()).has(b) ||
         (blocked.get(b) || new Set()).has(a);
}

function removeFromWaiting(id) {
  const index = waiting.indexOf(id);
  if (index !== -1) waiting.splice(index, 1);
}

function endChat(id, notify = true) {
  const user = users.get(id);
  if (!user || !user.peerId) return;

  const peerId = user.peerId;
  user.peerId = null;

  const peer = users.get(peerId);
  if (peer) {
    peer.peerId = null;
    if (notify) io.to(peerId).emit("partner-left");
  }
}

function findPartner(id) {
  const user = users.get(id);
  if (!user) return;

  removeFromWaiting(id);
  endChat(id);

  for (let i = waiting.length - 1; i >= 0; i--) {
    const otherId = waiting[i];
    const other = users.get(otherId);

    if (!other || otherId === id || other.peerId ||
        isBlocked(user.deviceId, other.deviceId)) {
      waiting.splice(i, 1);
      continue;
    }

    waiting.splice(i, 1);
    user.peerId = otherId;
    other.peerId = id;

    io.to(id).emit("matched", {
      peerId: otherId,
      peerName: "অপরিচিত",
      initiator: true
    });

    io.to(otherId).emit("matched", {
      peerId: id,
      peerName: "অপরিচিত",
      initiator: false
    });

    return;
  }

  waiting.push(id);
  io.to(id).emit("searching");
}

function adminAuth(req, res, next) {
  const token = req.cookies?.ghost_admin;
  const session = token && sessions.get(token);

  if (!session || session.expires < Date.now()) {
    if (token) sessions.delete(token);
    return res.status(401).json({ error: "অনুমতি নেই। আবার লগইন করুন।" });
  }

  next();
}

// Cookie parser
app.use((req, res, next) => {
  req.cookies = cookie.parse(req.headers.cookie || "");
  next();
});

// Admin page
app.get("/admin", (req, res) => {
  res.sendFile(__dirname + "/public/admin.html");
});

// Admin login
app.post("/api/admin/login", (req, res) => {
  if (!ADMIN_USERNAME || !ADMIN_PASSWORD || !ADMIN_SESSION_SECRET) {
    return res.status(503).json({ error: "Admin নিরাপত্তা সেটআপ করা হয়নি।" });
  }

  const ip = req.ip;
  const attempt = loginAttempts.get(ip) || { count: 0, until: 0 };

  if (attempt.until > Date.now()) {
    return res.status(429).json({ error: "অনেকবার চেষ্টা হয়েছে। কিছুক্ষণ পরে চেষ্টা করুন।" });
  }

  const usernameOK = safeEqual(req.body.username, ADMIN_USERNAME);
  const passwordOK = safeEqual(req.body.password, ADMIN_PASSWORD);

  if (!usernameOK || !passwordOK) {
    attempt.count++;
    if (attempt.count >= 5) {
      attempt.count = 0;
      attempt.until = Date.now() + 10 * 60 * 1000;
    }
    loginAttempts.set(ip, attempt);
    return res.status(401).json({ error: "Username অথবা Password ভুল।" });
  }

  loginAttempts.delete(ip);

  const token = crypto.randomBytes(32).toString("hex");
  sessions.set(token, { expires: Date.now() + 8 * 60 * 60 * 1000 });

  res.setHeader("Set-Cookie", cookie.serialize("ghost_admin", token, {
    httpOnly: true,
    secure: process.env.NODE_ENV === "production",
    sameSite: "strict",
    path: "/",
    maxAge: 8 * 60 * 60
  }));

  res.json({ success: true });
});

// Admin dashboard data
app.get("/api/admin/dashboard", adminAuth, (req, res) => {
  const userList = [...users.entries()].map(([id, u]) => ({
    id,
    deviceId: u.deviceId,
    connected: !!u.peerId,
    waiting: waiting.includes(id)
  }));

  res.json({
    online: users.size,
    waiting: waiting.length,
    reports: reports.slice(-100).reverse(),
    users: userList,
    blocked: adminBlocked.size,
blockedUsers: [...adminBlocked]
  });
});

// Admin block user
app.post("/api/admin/block", adminAuth, (req, res) => {
  const deviceId = String(req.body.deviceId || "").slice(0, 150);
  if (!deviceId) return res.status(400).json({ error: "ইউজার পাওয়া যায়নি।" });

  adminBlocked.add(deviceId);

  for (const [id, user] of users.entries()) {
    if (user.deviceId === deviceId) {
      removeFromWaiting(id);
      endChat(id);
      io.to(id).emit("admin-blocked");
      io.sockets.sockets.get(id)?.disconnect(true);
    }
  }

  res.json({ success: true });
});
// Admin unblock user
app.post("/api/admin/unblock", adminAuth, (req, res) => {
  const deviceId = String(req.body.deviceId || "").slice(0, 150);

  if (!deviceId) {
    return res.status(400).json({ error: "ইউজার পাওয়া যায়নি।" });
  }

  adminBlocked.delete(deviceId);

  res.json({ success: true });
})
// Admin dismiss report
app.post("/api/admin/report-dismiss", adminAuth, (req, res) => {
  const reportId = String(req.body.reportId || "");

  const index = reports.findIndex(r => r.id === reportId);

  if (index === -1) {
    return res.status(404).json({ error: "রিপোর্ট পাওয়া যায়নি।" });
  }

  reports.splice(index, 1);
  res.json({ success: true });
});

// Admin logout
app.post("/api/admin/logout", adminAuth, (req, res) => {
  const token = req.cookies.ghost_admin;
  sessions.delete(token);
  res.setHeader("Set-Cookie", cookie.serialize("ghost_admin", "", {
    httpOnly: true,
    secure: process.env.NODE_ENV === "production",
    sameSite: "strict",
    path: "/",
    maxAge: 0
  }));
  res.json({ success: true });
});

app.get("/health", (req, res) => {
  res.json({ status: "ok", online: users.size });
});

// Socket chat
io.on("connection", socket => {
  broadcastOnline();

  socket.on("identify", data => {
    const deviceId = String(data?.deviceId || socket.id).slice(0, 150);
    users.set(socket.id, {
      deviceId,
      name: "Guest",
      peerId: null
    });
    broadcastOnline();
  });

  socket.on("find-stranger", () => {
    if (!users.has(socket.id)) {
      users.set(socket.id, {
        deviceId: socket.id,
        name: "Guest",
        peerId: null
      });
    }
    findPartner(socket.id);
  });

  socket.on("text-message", data => {
    const user = users.get(socket.id);
    if (!user?.peerId) return;

    const message = String(data?.message || "").trim().slice(0, 2000);
    if (message) io.to(user.peerId).emit("text-message", { message });
  });

  socket.on("voice-message", data => {
    const user = users.get(socket.id);
    const audio = data?.audio;

    if (!user?.peerId || typeof audio !== "string" ||
        !/^data:audio\/(webm|ogg|mp4|mpeg);base64,/.test(audio) ||
        audio.length > 650000) {
      socket.emit("voice-error", { message: "ভয়েস পাঠানো যায়নি।" });
      return;
    }

    io.to(user.peerId).emit("voice-message", { audio });
    socket.emit("voice-sent");
  });

  socket.on("image-message", data => {
    const user = users.get(socket.id);
    const image = data?.image;

    if (!user?.peerId || typeof image !== "string" ||
        !/^data:image\/(jpeg|png|webp);base64,/.test(image) ||
        image.length > 1500000) {
      socket.emit("image-error", { message: "ছবি পাঠানো যায়নি।" });
      return;
    }

    io.to(user.peerId).emit("image-message", { image });
    socket.emit("image-sent");
  });

  socket.on("leave-chat", () => {
    removeFromWaiting(socket.id);
    endChat(socket.id);
  });

  socket.on("report-and-block", data => {
    const user = users.get(socket.id);
    if (!user?.peerId) return;

    const peerId = user.peerId;
    const peer = users.get(peerId);

    if (peer) {
      if (!blocked.has(user.deviceId)) blocked.set(user.deviceId, new Set());
      blocked.get(user.deviceId).add(peer.deviceId);

      reports.push({
        id: crypto.randomBytes(12).toString("hex"),
        reporter: user.deviceId,
        reported: peer.deviceId,
        reason: String(data?.reason || "অভিযোগ").slice(0, 300),
        time: new Date().toISOString()
      });

      io.to(peerId).emit("partner-left");
    }

    endChat(socket.id, false);
    socket.emit("report-success");
  });

  socket.on("disconnect", () => {
    removeFromWaiting(socket.id);
    endChat(socket.id);
    users.delete(socket.id);
    broadcastOnline();
  });
});

server.listen(PORT, "0.0.0.0", () => {
  console.log("GhostTalK BD চলছে পোর্ট " + PORT);
});
