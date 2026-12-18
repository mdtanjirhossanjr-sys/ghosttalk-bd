
const express = require("express");
const http = require("http");
const { Server } = require("socket.io");

const app = express();
const server = http.createServer(app);
const io = new Server(server, {
  cors: { origin: "*" },
  pingInterval: 25000,
  pingTimeout: 60000
});

app.use(express.json());
app.use(express.static("public"));

const PORT = process.env.PORT || 3000;
const ADMIN_KEY = process.env.ADMIN_KEY || "change-this-admin-key";

const waiting = [];
const users = new Map();
const blocked = new Map();
const reports = [];
const conversations = new Map();

function clean(value, max = 500) {
  return String(value || "").trim().slice(0, max);
}

function isBlocked(a, b) {
  return blocked.get(a)?.has(b) || blocked.get(b)?.has(a);
}

function removeFromQueue(id) {
  const index = waiting.indexOf(id);
  if (index !== -1) waiting.splice(index, 1);
}

function endChat(id, notify = true) {
  removeFromQueue(id);

  const peerId = conversations.get(id);
  if (!peerId) return;

  conversations.delete(id);
  conversations.delete(peerId);

  const peer = io.sockets.sockets.get(peerId);

  if (peer && notify) {
    peer.emit("partner-left");
  }
}

function findPartner(socket) {
  const user = users.get(socket.id);
  if (!user) return;

  removeFromQueue(socket.id);
  endChat(socket.id);

  let partnerId = null;

  for (let i = 0; i < waiting.length; i++) {
    const candidateId = waiting[i];
    const candidate = users.get(candidateId);

    if (
      candidate &&
      candidateId !== socket.id &&
      !conversations.has(candidateId) &&
      !isBlocked(user.deviceId, candidate.deviceId)
    ) {
      partnerId = candidateId;
      waiting.splice(i, 1);
      break;
    }
  }

  if (!partnerId) {
    waiting.push(socket.id);
    socket.emit("searching");
    return;
  }

  conversations.set(socket.id, partnerId);
  conversations.set(partnerId, socket.id);

  const partner = users.get(partnerId);

  socket.emit("matched", {
    peerId: partnerId,
    peerName: partner.name || "Stranger"
  });

  io.to(partnerId).emit("matched", {
    peerId: socket.id,
    peerName: user.name || "Stranger"
  });
}

app.get("/health", (req, res) => {
  res.json({ status: "online", service: "GhostTalK BD" });
});

app.get("/admin", (req, res) => {
  if (req.query.key !== ADMIN_KEY) {
    return res.status(401).send("Unauthorized");
  }

  res.json({
    onlineUsers: users.size,
    waitingUsers: waiting.length,
    reports
  });
});

io.on("connection", (socket) => {
  socket.on("identify", (data = {}) => {
    const deviceId = clean(data.deviceId, 100) || socket.id;
    const name = clean(data.name, 30) || "Guest";

    users.set(socket.id, { deviceId, name });
    socket.emit("identified", { id: socket.id });
    io.emit("online-count", users.size);
  });

  socket.on("find-stranger", () => {
    findPartner(socket);
  });

  socket.on("text-message", (data = {}) => {
    const peerId = conversations.get(socket.id);
    if (!peerId) return;

    const message = clean(data.message, 1000);
    if (!message) return;

    io.to(peerId).emit("text-message", {
      message,
      sender: "stranger",
      time: Date.now()
    });
  });
  
socket.on("voice-message", (data = {}) => {
  const peerId = conversations.get(socket.id);
  if (!peerId) return;

  const audio = data.audio;

  if (
    typeof audio !== "string" ||
    !audio.startsWith("data:audio/") ||
    audio.length > 650000
  ) return;

  io.to(peerId).emit("voice-message", {
    audio,
    time: Date.now()
  });
});

  socket.on("webrtc-signal", (data = {}) => {
    const peerId = conversations.get(socket.id);
    if (!peerId) return;

    io.to(peerId).emit("webrtc-signal", {
      signal: data.signal
    });
  });

  socket.on("leave-chat", () => {
    endChat(socket.id);
  });

  socket.on("report-and-block", (data = {}) => {
    const peerId = conversations.get(socket.id);
    const reporter = users.get(socket.id);
    const reported = users.get(peerId);

    if (!peerId || !reporter || !reported) return;

    if (!blocked.has(reporter.deviceId)) {
      blocked.set(reporter.deviceId, new Set());
    }

    blocked.get(reporter.deviceId).add(reported.deviceId);

    reports.push({
      reporter: reporter.deviceId,
      reported: reported.deviceId,
      reason: clean(data.reason, 200) || "Not specified",
      time: new Date().toISOString()
    });

    socket.emit("report-success");
    endChat(socket.id);
  });

  socket.on("disconnect", () => {
    endChat(socket.id);
    removeFromQueue(socket.id);
    users.delete(socket.id);
    io.emit("online-count", users.size);
  });
});

server.listen(PORT, "0.0.0.0", () => {
  console.log(`GhostTalK BD running on port ${PORT}`);
});
