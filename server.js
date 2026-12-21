
const express = require("express");
const http = require("http");
const { Server } = require("socket.io");

const app = express();
const server = http.createServer(app);

const io = new Server(server, {
  cors: { origin: "*" },
  pingInterval: 25000,
  pingTimeout: 60000,
  maxHttpBufferSize: 2000000
});

app.use(express.json({ limit: "1mb" }));
app.use(express.static("public"));

const PORT = process.env.PORT || 3000;
const ADMIN_KEY = process.env.ADMIN_KEY || "change-this-admin-key";

const waiting = [];
const users = new Map();
const blocked = new Map();
const reports = [];
const conversations = new Map();

// CLEAN INPUT
function clean(value, max = 500) {
  return String(value || "").trim().slice(0, max);
}

// BLOCK CHECK
function isBlocked(a, b) {
  return blocked.get(a)?.has(b) || blocked.get(b)?.has(a);
}

// REMOVE FROM QUEUE
function removeFromQueue(id) {
  const index = waiting.indexOf(id);
  if (index !== -1) waiting.splice(index, 1);
}

// END CHAT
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

// ONLINE COUNT
function updateOnlineCount() {
  io.emit("online-count", users.size);
}

// FIND STRANGER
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

// HEALTH CHECK
app.get("/health", (req, res) => {
  res.json({
    status: "online",
    service: "GhostTalK BD",
    onlineUsers: users.size,
    waitingUsers: waiting.length
  });
});

// ADMIN PANEL API
app.get("/admin", (req, res) => {
  if (req.query.key !== ADMIN_KEY) {
    return res.status(401).send("Unauthorized");
  }

  res.json({
    onlineUsers: users.size,
    waitingUsers: waiting.length,
    activeChats: conversations.size / 2,
    totalReports: reports.length,
    reports
  });
});

// SOCKET CONNECTION
io.on("connection", (socket) => {

  console.log("User connected:", socket.id);

  // IDENTIFY USER
  socket.on("identify", (data = {}) => {
    const deviceId = clean(data.deviceId, 100) || socket.id;
    const name = clean(data.name, 30) || "Guest";

    users.set(socket.id, { deviceId, name });

    socket.emit("identified", {
      id: socket.id
    });

    updateOnlineCount();

    console.log("User identified:", name);
  });

  // FIND STRANGER
  socket.on("find-stranger", () => {
    findPartner(socket);
  });

  // SEND TEXT MESSAGE
  socket.on("text-message", (data = {}) => {
    const peerId = conversations.get(socket.id);

    if (!peerId) return;

    const message = clean(data.message, 1000);
    if (!message) return;

    const peer = io.sockets.sockets.get(peerId);

    if (!peer) {
      endChat(socket.id);
      return;
    }

    peer.emit("text-message", {
      message,
      sender: "stranger",
      time: Date.now()
    });
  });

  // SEND VOICE MESSAGE
  socket.on("voice-message", (data = {}) => {
    const peerId = conversations.get(socket.id);

    if (!peerId) {
      socket.emit("voice-error", {
        message: "No stranger connected."
      });
      return;
    }

    const audio = data.audio;

    if (
      typeof audio !== "string" ||
      !/^data:audio\/[a-z0-9.+-]+(?:;[^,]*)?;base64,/i.test(audio) ||
      audio.length > 650000
    ) {
      socket.emit("voice-error", {
        message: "Invalid or oversized voice message."
      });
      return;
    }

    const peer = io.sockets.sockets.get(peerId);

    if (!peer) {
      endChat(socket.id);

      socket.emit("voice-error", {
        message: "Stranger disconnected."
      });
      return;
    }

    peer.emit("voice-message", {
      audio,
      sender: "stranger",
      time: Date.now()
    });

    socket.emit("voice-sent", {
      success: true
    });

    console.log("Voice delivered:", socket.id, "to", peerId);
  });

  // SEND IMAGE MESSAGE
  socket.on("image-message", (data = {}) => {
    const peerId = conversations.get(socket.id);

    if (!peerId) {
      socket.emit("image-error", {
        message: "No stranger connected."
      });
      return;
    }

    const image = data.image;

    if (
      typeof image !== "string" ||
      !/^data:image\/jpeg;base64,/i.test(image) ||
      image.length > 1500000
    ) {
      socket.emit("image-error", {
        message: "Invalid or oversized image."
      });
      return;
    }

    const peer = io.sockets.sockets.get(peerId);

    if (!peer) {
      endChat(socket.id);

      socket.emit("image-error", {
        message: "Stranger disconnected."
      });
      return;
    }

    peer.emit("image-message", {
      image,
      sender: "stranger",
      time: Date.now()
    });

    socket.emit("image-sent", {
      success: true
    });

    console.log("Image delivered:", socket.id, "to", peerId);
  });

  // WEBRTC SIGNAL SUPPORT
  socket.on("webrtc-signal", (data = {}) => {
    const peerId = conversations.get(socket.id);

    if (!peerId || !data.signal) return;

    const peer = io.sockets.sockets.get(peerId);
    if (!peer) return;

    peer.emit("webrtc-signal", {
      signal: data.signal
    });
  });

  // LEAVE CHAT
  socket.on("leave-chat", () => {
    endChat(socket.id);
    console.log("User left chat:", socket.id);
  });

  // REPORT AND BLOCK
  socket.on("report-and-block", (data = {}) => {
    const peerId = conversations.get(socket.id);

    const reporter = users.get(socket.id);
    const reported = users.get(peerId);

    if (!peerId || !reporter || !reported) return;

    if (reporter.deviceId === reported.deviceId) return;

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

    console.log("User reported and blocked:", reported.deviceId);
  });

  // DISCONNECT
  socket.on("disconnect", () => {
    endChat(socket.id);
    removeFromQueue(socket.id);

    users.delete(socket.id);

    updateOnlineCount();

    console.log("User disconnected:", socket.id);
  });

});

// START SERVER
server.listen(PORT, "0.0.0.0", () => {
  console.log(`GhostTalK BD running on port ${PORT}`);
});
