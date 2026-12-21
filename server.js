
const express = require("express");
const http = require("http");
const crypto = require("crypto");
const cookie = require("cookie");
const { Pool } = require("pg");
const { Server } = require("socket.io");

const app = express();
const server = http.createServer(app);

const io = new Server(server, {
  cors: { origin: "*" },
  pingInterval: 25000,
  pingTimeout: 60000,
  maxHttpBufferSize: 2000000
});

const PORT = process.env.PORT || 3000;

if (!process.env.DATABASE_URL) {
  console.error("DATABASE_URL পাওয়া যায়নি। Render PostgreSQL সংযুক্ত করুন।");
  process.exit(1);
}

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.NODE_ENV === "production"
    ? { rejectUnauthorized: false }
    : false
});

app.use(express.json({ limit: "2mb" }));
app.use((req, res, next) => {
  req.cookies = cookie.parse(req.headers.cookie || "");
  next();
});
app.use(express.static("public"));

const ADMIN_USERNAME = process.env.ADMIN_USERNAME;
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD;
const ADMIN_SESSION_SECRET = process.env.ADMIN_SESSION_SECRET;

const users = new Map();
const waiting = [];
const sessions = new Map();
const loginAttempts = new Map();
const chatEvidence = new Map();

function safeEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return false;
  const x = Buffer.from(a);
  const y = Buffer.from(b);
  return x.length === y.length && crypto.timingSafeEqual(x, y);
}

function sessionSignature(id) {
  return crypto.createHmac("sha256", ADMIN_SESSION_SECRET)
    .update(id).digest("hex");
}

function broadcastOnline() {
  io.emit("online-count", users.size);
}

function pairKey(a, b) {
  return [a, b].sort().join(":");
}

function removeFromWaiting(id) {
  const index = waiting.indexOf(id);
  if (index !== -1) waiting.splice(index, 1);
}

async function isAdminBlocked(deviceId) {
  const result = await pool.query(
    "SELECT 1 FROM admin_blocks WHERE device_id=$1",
    [deviceId]
  );
  return result.rowCount > 0;
}

async function isBlocked(a, b) {
  const result = await pool.query(
    `SELECT 1
     FROM admin_blocks
     WHERE device_id IN ($1,$2)
     UNION
     SELECT 1
     FROM user_blocks
     WHERE (blocker_id=$1 AND blocked_id=$2)
        OR (blocker_id=$2 AND blocked_id=$1)
     LIMIT 1`,
    [a, b]
  );
  return result.rowCount > 0;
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

async function findPartner(id) {
  const user = users.get(id);
  if (!user) return;

  removeFromWaiting(id);
  endChat(id);

  for (let i = waiting.length - 1; i >= 0; i--) {
    const otherId = waiting[i];
    const other = users.get(otherId);

    if (!other || otherId === id || other.peerId) {
      waiting.splice(i, 1);
      continue;
    }

    if (await isBlocked(user.deviceId, other.deviceId)) {
      waiting.splice(i, 1);
      continue;
    }

    waiting.splice(i, 1);
    user.peerId = otherId;
    other.peerId = id;

    const key = pairKey(id, otherId);
    chatEvidence.set(key, []);

    await pool.query(
      `INSERT INTO chat_sessions (user_a,user_b)
       VALUES ($1,$2)`,
      [user.deviceId, other.deviceId]
    );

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

  if (!waiting.includes(id)) waiting.push(id);
  io.to(id).emit("searching");
}

function adminAuth(req, res, next) {
  const token = req.cookies?.ghost_admin || "";
  const parts = token.split(".");
  if (parts.length !== 2 || !ADMIN_SESSION_SECRET) {
    return res.status(401).json({ error: "অনুমতি নেই। আবার লগইন করুন।" });
  }

  const [id, signature] = parts;
  if (!safeEqual(signature, sessionSignature(id))) {
    return res.status(401).json({ error: "সেশন সঠিক নয়। আবার লগইন করুন।" });
  }

  const session = sessions.get(id);
  if (!session || session.expires < Date.now()) {
    sessions.delete(id);
    return res.status(401).json({ error: "সেশনের মেয়াদ শেষ। আবার লগইন করুন।" });
  }

  next();
}

// Database tables তৈরি
async function initDatabase() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS visits (
      id BIGSERIAL PRIMARY KEY,
      device_id VARCHAR(150) NOT NULL,
      visited_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS chat_sessions (
      id BIGSERIAL PRIMARY KEY,
      user_a VARCHAR(150),
      user_b VARCHAR(150),
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS reports (
      id VARCHAR(40) PRIMARY KEY,
      reporter VARCHAR(150) NOT NULL,
      reported VARCHAR(150) NOT NULL,
      reason VARCHAR(300) NOT NULL,
      evidence JSONB NOT NULL DEFAULT '[]'::jsonb,
      status VARCHAR(30) NOT NULL DEFAULT 'pending',
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS admin_blocks (
      device_id VARCHAR(150) PRIMARY KEY,
      blocked_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS user_blocks (
      blocker_id VARCHAR(150) NOT NULL,
      blocked_id VARCHAR(150) NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      PRIMARY KEY (blocker_id, blocked_id)
    );

    CREATE INDEX IF NOT EXISTS visits_time_idx ON visits(visited_at);
    CREATE INDEX IF NOT EXISTS reports_time_idx ON reports(created_at);
  `);

  console.log("PostgreSQL Database প্রস্তুত।");
}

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
    return res.status(429).json({ error: "অনেকবার চেষ্টা হয়েছে। পরে চেষ্টা করুন।" });
  }

  if (!safeEqual(req.body.username, ADMIN_USERNAME) ||
      !safeEqual(req.body.password, ADMIN_PASSWORD)) {
    attempt.count++;
    if (attempt.count >= 5) {
      attempt.count = 0;
      attempt.until = Date.now() + 10 * 60 * 1000;
    }
    loginAttempts.set(ip, attempt);
    return res.status(401).json({ error: "ইউজারনেম অথবা পাসওয়ার্ড ভুল।" });
  }

  loginAttempts.delete(ip);

  const id = crypto.randomBytes(32).toString("hex");
  sessions.set(id, { expires: Date.now() + 8 * 60 * 60 * 1000 });
  const token = id + "." + sessionSignature(id);

  res.setHeader("Set-Cookie", cookie.serialize("ghost_admin", token, {
    httpOnly: true,
    secure: process.env.NODE_ENV === "production",
    sameSite: "strict",
    path: "/",
    maxAge: 8 * 60 * 60
  }));

  res.json({ success: true });
});

// Admin dashboard
app.get("/api/admin/dashboard", adminAuth, async (req, res) => {
  try {
    const [visits, unique, chats, reportRows, blockRows] = await Promise.all([
      pool.query("SELECT COUNT(*)::int AS total FROM visits"),
      pool.query("SELECT COUNT(DISTINCT device_id)::int AS total FROM visits"),
      pool.query("SELECT COUNT(*)::int AS total FROM chat_sessions"),
      pool.query(
        `SELECT id, reporter, reported, reason, evidence, status,
                created_at AS time
         FROM reports
         ORDER BY created_at DESC
         LIMIT 200`
      ),
      pool.query("SELECT device_id FROM admin_blocks ORDER BY blocked_at DESC")
    ]);

    const userList = [...users.entries()].map(([id, u]) => ({
      id,
      deviceId: u.deviceId,
      connected: !!u.peerId,
      waiting: waiting.includes(id)
    }));

    res.json({
      online: users.size,
      waiting: waiting.length,
      totalVisits: visits.rows[0].total,
      uniqueVisitors: unique.rows[0].total,
      totalChats: chats.rows[0].total,
      reports: reportRows.rows,
      users: userList,
      blocked: blockRows.rowCount,
      blockedUsers: blockRows.rows.map(r => r.device_id)
    });
  } catch (error) {
    console.error("Dashboard error:", error);
    res.status(500).json({ error: "ড্যাশবোর্ডের তথ্য লোড করা যায়নি।" });
  }
});

// Report status update
app.post("/api/admin/report-status", adminAuth, async (req, res) => {
  const reportId = String(req.body.reportId || "");
  const status = String(req.body.status || "");

  const allowed = ["pending", "reviewed", "confirmed", "dismissed", "insufficient"];
  if (!allowed.includes(status)) {
    return res.status(400).json({ error: "সঠিক Status নির্বাচন করুন।" });
  }

  const result = await pool.query(
    "UPDATE reports SET status=$1 WHERE id=$2",
    [status, reportId]
  );

  if (!result.rowCount) {
    return res.status(404).json({ error: "রিপোর্ট পাওয়া যায়নি।" });
  }

  res.json({ success: true });
});

// পুরোনো API-র জন্য সমাধান মানে রিপোর্ট Delete নয়
app.post("/api/admin/report-dismiss", adminAuth, async (req, res) => {
  const reportId = String(req.body.reportId || "");
  const result = await pool.query(
    "UPDATE reports SET status='dismissed' WHERE id=$1",
    [reportId]
  );

  if (!result.rowCount) {
    return res.status(404).json({ error: "রিপোর্ট পাওয়া যায়নি।" });
  }
  res.json({ success: true });
});

// Admin block
app.post("/api/admin/block", adminAuth, async (req, res) => {
  const deviceId = String(req.body.deviceId || "").slice(0, 150);
  if (!deviceId) return res.status(400).json({ error: "ইউজার পাওয়া যায়নি।" });

  await pool.query(
    "INSERT INTO admin_blocks(device_id) VALUES($1) ON CONFLICT DO NOTHING",
    [deviceId]
  );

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

// Admin unblock
app.post("/api/admin/unblock", adminAuth, async (req, res) => {
  const deviceId = String(req.body.deviceId || "").slice(0, 150);
  if (!deviceId) return res.status(400).json({ error: "ইউজার পাওয়া যায়নি।" });

  await pool.query("DELETE FROM admin_blocks WHERE device_id=$1", [deviceId]);
  res.json({ success: true });
});

// Logout
app.post("/api/admin/logout", adminAuth, (req, res) => {
  const token = req.cookies.ghost_admin || "";
  const id = token.split(".")[0];
  sessions.delete(id);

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
  socket.on("identify", async data => {
    try {
      const deviceId = String(data?.deviceId || socket.id).slice(0, 150);

      if (await isAdminBlocked(deviceId)) {
        socket.emit("admin-blocked");
        socket.disconnect(true);
        return;
      }

      if (!users.has(socket.id)) {
        users.set(socket.id, {
          deviceId,
          name: "Guest",
          peerId: null
        });

        await pool.query(
          "INSERT INTO visits(device_id) VALUES($1)",
          [deviceId]
        );
      }

      broadcastOnline();
    } catch (error) {
      console.error("Identify error:", error);
    }
  });

  socket.on("find-stranger", async () => {
    try {
      if (!users.has(socket.id)) {
        socket.emit("chat-error", { message: "আবার সংযোগ করুন।" });
        return;
      }
      await findPartner(socket.id);
    } catch (error) {
      console.error("Matching error:", error);
      socket.emit("chat-error", { message: "এখন Stranger খোঁজা যাচ্ছে না।" });
    }
  });

  socket.on("text-message", data => {
    const user = users.get(socket.id);
    if (!user?.peerId) return;

    const message = String(data?.message || "").trim().slice(0, 2000);
    if (!message) return;

    const peerId = user.peerId;
    const key = pairKey(socket.id, peerId);
    const evidence = chatEvidence.get(key) || [];

    evidence.push({
      sender: user.deviceId,
      message,
      time: new Date().toISOString()
    });

    if (evidence.length > 20) evidence.shift();
    chatEvidence.set(key, evidence);

    io.to(peerId).emit("text-message", { message });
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

  socket.on("report-and-block", async data => {
    const user = users.get(socket.id);
    if (!user?.peerId) return;

    const peerId = user.peerId;
    const peer = users.get(peerId);
    if (!peer) return;

    const key = pairKey(socket.id, peerId);
    const evidence = chatEvidence.get(key) || [];
    const reason = String(data?.reason || "অন্যান্য").slice(0, 300);

    try {
      await pool.query(
        `INSERT INTO reports(id,reporter,reported,reason,evidence)
         VALUES($1,$2,$3,$4,$5::jsonb)`,
        [
          crypto.randomUUID(),
          user.deviceId,
          peer.deviceId,
          reason,
          JSON.stringify(evidence)
        ]
      );

      await pool.query(
        `INSERT INTO user_blocks(blocker_id,blocked_id)
         VALUES($1,$2) ON CONFLICT DO NOTHING`,
        [user.deviceId, peer.deviceId]
      );

      io.to(peerId).emit("partner-left");
      endChat(socket.id, false);
      socket.emit("report-success");
    } catch (error) {
      console.error("Report error:", error);
      socket.emit("report-error", { message: "রিপোর্ট জমা হয়নি। আবার চেষ্টা করুন।" });
    }
  });

  socket.on("disconnect", () => {
    removeFromWaiting(socket.id);
    endChat(socket.id);
    users.delete(socket.id);
    broadcastOnline();
  });
});

initDatabase()
  .then(() => {
    server.listen(PORT, "0.0.0.0", () => {
      console.log("GhostTalK BD চলছে পোর্ট " + PORT);
    });
  })
  .catch(error => {
    console.error("Database চালু করা যায়নি:", error);
    process.exit(1);
  });
