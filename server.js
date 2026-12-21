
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
  console.error("DATABASE_URL পাওয়া যায়নি।");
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
const messageRates = new Map();

const REPORT_REASONS = [
  "অশালীন আচরণ",
  "গালিগালাজ বা হয়রানি",
  "১৮+ বা যৌন হয়রানিমূলক মেসেজ",
  "অশালীন ছবি পাঠানো",
  "প্রতারণা বা স্প্যাম"
];

function safeEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return false;

  const x = Buffer.from(a);
  const y = Buffer.from(b);

  return x.length === y.length && crypto.timingSafeEqual(x, y);
}

function sessionSignature(id) {
  return crypto.createHmac("sha256", ADMIN_SESSION_SECRET)
    .update(id)
    .digest("hex");
}

function onlineCount() {
  return [...users.values()].filter(u => !u.banned).length;
}

function broadcastOnline() {
  io.emit("online-count", onlineCount());
}

function pairKey(a, b) {
  return [a, b].sort().join(":");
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

// ================================
// Database
// ================================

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

    CREATE TABLE IF NOT EXISTS user_bans (
      id VARCHAR(40) PRIMARY KEY,
      device_id VARCHAR(150) NOT NULL,
      category VARCHAR(50) NOT NULL,
      reason VARCHAR(300) NOT NULL,
      duration_minutes INTEGER,
      permanent BOOLEAN NOT NULL DEFAULT FALSE,
      active BOOLEAN NOT NULL DEFAULT TRUE,
      started_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      expires_at TIMESTAMPTZ,
      appeal_used BOOLEAN NOT NULL DEFAULT FALSE,
      created_by VARCHAR(30) NOT NULL DEFAULT 'system'
    );

    CREATE TABLE IF NOT EXISTS warnings (
      id BIGSERIAL PRIMARY KEY,
      device_id VARCHAR(150) NOT NULL,
      category VARCHAR(50) NOT NULL,
      reason VARCHAR(300) NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS unban_requests (
      id VARCHAR(40) PRIMARY KEY,
      ban_id VARCHAR(40) NOT NULL REFERENCES user_bans(id),
      device_id VARCHAR(150) NOT NULL,
      message VARCHAR(1000) NOT NULL DEFAULT '',
      status VARCHAR(30) NOT NULL DEFAULT 'pending',
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      reviewed_at TIMESTAMPTZ,
      admin_note VARCHAR(500)
    );

    CREATE TABLE IF NOT EXISTS moderation_events (
      id BIGSERIAL PRIMARY KEY,
      device_id VARCHAR(150) NOT NULL,
      event_type VARCHAR(40) NOT NULL,
      category VARCHAR(50),
      details VARCHAR(500),
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    CREATE INDEX IF NOT EXISTS visits_time_idx
      ON visits(visited_at);

    CREATE INDEX IF NOT EXISTS reports_time_idx
      ON reports(created_at);

    CREATE INDEX IF NOT EXISTS bans_device_idx
      ON user_bans(device_id, active);

    CREATE INDEX IF NOT EXISTS warnings_device_idx
      ON warnings(device_id, created_at);

    CREATE INDEX IF NOT EXISTS appeals_status_idx
      ON unban_requests(status, created_at);
  `);

  console.log("PostgreSQL Database প্রস্তুত।");
}

// ================================
// Ban and moderation helpers
// ================================

async function getActiveBan(deviceId) {
  await pool.query(
    `UPDATE user_bans
     SET active=FALSE
     WHERE device_id=$1
       AND active=TRUE
       AND permanent=FALSE
       AND expires_at IS NOT NULL
       AND expires_at <= NOW()`,
    [deviceId]
  );

  const result = await pool.query(
    `SELECT *
     FROM user_bans
     WHERE device_id=$1
       AND active=TRUE
     ORDER BY started_at DESC
     LIMIT 1`,
    [deviceId]
  );

  return result.rows[0] || null;
}

function banPublicInfo(ban) {
  return {
    id: ban.id,
    category: ban.category,
    reason: ban.reason,
    permanent: ban.permanent,
    startedAt: ban.started_at,
    expiresAt: ban.expires_at,
    appealUsed: ban.appeal_used
  };
}

async function sendModerationStatus(socket, deviceId) {
  const ban = await getActiveBan(deviceId);

  if (ban) {
    socket.emit("moderation-status", {
      banned: true,
      ban: banPublicInfo(ban)
    });
  } else {
    socket.emit("moderation-status", {
      banned: false
    });
  }
}

async function recordModerationEvent(
  deviceId,
  eventType,
  category,
  details
) {
  await pool.query(
    `INSERT INTO moderation_events
     (device_id,event_type,category,details)
     VALUES($1,$2,$3,$4)`,
    [
      deviceId,
      eventType,
      category || null,
      String(details || "").slice(0, 500)
    ]
  );
}

async function addWarning(deviceId, category, reason) {
  await pool.query(
    `INSERT INTO warnings(device_id,category,reason)
     VALUES($1,$2,$3)`,
    [deviceId, category, reason]
  );

  await recordModerationEvent(
    deviceId,
    "warning",
    category,
    reason
  );

  return pool.query(
    `SELECT COUNT(*)::int AS total
     FROM warnings
     WHERE device_id=$1
       AND created_at > NOW() - INTERVAL '30 days'`,
    [deviceId]
  ).then(r => r.rows[0].total);
}

async function createBan(
  deviceId,
  category,
  reason,
  durationMinutes,
  permanent = false,
  createdBy = "system"
) {
  await pool.query(
    `UPDATE user_bans
     SET active=FALSE
     WHERE device_id=$1 AND active=TRUE`,
    [deviceId]
  );

  const id = crypto.randomUUID();

  const result = await pool.query(
    `INSERT INTO user_bans
     (id,device_id,category,reason,duration_minutes,
      permanent,expires_at,created_by)
     VALUES(
       $1,$2,$3,$4,$5,$6,
       CASE WHEN $6 THEN NULL
       ELSE NOW() + ($5 * INTERVAL '1 minute') END,
       $7
     )
     RETURNING *`,
    [
      id,
      deviceId,
      category,
      reason,
      durationMinutes,
      permanent,
      createdBy
    ]
  );

  await recordModerationEvent(
    deviceId,
    "ban",
    category,
    reason
  );

  return result.rows[0];
}

async function applyBanToOnlineUsers(deviceId, ban) {
  for (const [socketId, user] of users.entries()) {
    if (user.deviceId !== deviceId) continue;

    user.banned = true;

    removeFromWaiting(socketId);
    endChat(socketId);

    io.to(socketId).emit("user-banned", {
      ban: banPublicInfo(ban)
    });

    setTimeout(() => {
      const socket = io.sockets.sockets.get(socketId);
      if (socket) socket.disconnect(true);
    }, 1200);
  }

  broadcastOnline();
}

// ================================
// Text violation detection
// ================================

function normalizeText(message) {
  return String(message || "")
    .toLowerCase()
    .normalize("NFKC")
    .replace(/[\u200B-\u200D\uFEFF]/g, "")
    .replace(/\s+/g, " ")
    .trim();
}

function detectTextViolation(message) {
  const text = normalizeText(message);

  // যৌন হয়রানি / স্পষ্ট ১৮+ শব্দের কিছু পরিচিত ধরন
  const sexualPatterns = [
    /যৌন নির্যাতন/,
    /যৌন হয়রানি/,
    /ধর্ষণ/,
    /নগ্ন ছবি/,
    /নগ্ন ভিডিও/,
    /sex chat/,
    /send nude/,
    /nude pic/,
    /naked photo/,
    /porn/,
    /xxx/,
    /sex video/
  ];

  if (sexualPatterns.some(pattern => pattern.test(text))) {
    return {
      category: "sexual",
      reason: "যৌন বা ১৮+ হয়রানিমূলক মেসেজ"
    };
  }

  // সাধারণ গালিগালাজের কিছু পরিচিত শব্দ
  const abusePatterns = [
    /হারামজাদা/,
    /হারামি/,
    /শুয়োর/,
    /কুত্তার বাচ্চা/,
    /বোকাচোদা/,
    /মাদারচোদ/,
    /বাল ফাল/,
    /\bfuck you\b/,
    /\bmotherfucker\b/,
    /\bson of a bitch\b/
  ];

  if (abusePatterns.some(pattern => pattern.test(text))) {
    return {
      category: "abuse",
      reason: "গালিগালাজ বা অপমানজনক ভাষা"
    };
  }

  return null;
}

function checkSpam(deviceId, message) {
  const now = Date.now();
  const text = normalizeText(message);

  let state = messageRates.get(deviceId);

  if (!state) {
    state = {
      times: [],
      lastMessage: "",
      repeatCount: 0
    };
  }

  state.times = state.times.filter(t => now - t < 10000);
  state.times.push(now);

  if (text === state.lastMessage && text.length > 3) {
    state.repeatCount++;
  } else {
    state.repeatCount = 0;
  }

  state.lastMessage = text;
  messageRates.set(deviceId, state);

  return state.times.length > 6 || state.repeatCount >= 3;
}

async function moderateMessage(deviceId, message) {
  
async function moderateMessage(deviceId, message) {
  const violation = detectTextViolation(message);

  if (violation) {
    const count = await pool.query(
      `SELECT COUNT(*)::int AS total
       FROM warnings
       WHERE device_id=$1
         AND category=$2
         AND created_at > NOW() - INTERVAL '30 days'`,
      [deviceId, violation.category]
    );

    const previous = count.rows[0].total;

    if (violation.category === "sexual") {
      await addWarning(deviceId, "sexual", violation.reason);

      const duration = previous >= 1 ? 10080 : 1440;

      return {
        type: "ban",
        ban: await createBan(
          deviceId,
          "sexual",
          violation.reason,
          duration,
          false,
          "system"
        )
      };
    }

    if (violation.category === "abuse") {
      await addWarning(deviceId, "abuse", violation.reason);

      return {
        type: "ban",
        ban: await createBan(
          deviceId,
          "abuse",
          violation.reason,
          60,
          false,
          "system"
        )
      };
    }
  }

  if (checkSpam(deviceId, message)) {
    const count = await pool.query(
      `SELECT COUNT(*)::int AS total
       FROM warnings
       WHERE device_id=$1
         AND category='spam'
         AND created_at > NOW() - INTERVAL '30 days'`,
      [deviceId]
    );

    if (count.rows[0].total >= 1) {
      return {
        type: "ban",
        ban: await createBan(
          deviceId,
          "spam",
          "বারবার স্প্যাম মেসেজ পাঠানো",
          30,
          false,
          "system"
        )
      };
    }

    const total = await addWarning(
      deviceId,
      "spam",
      "অতিরিক্ত বা একই ধরনের মেসেজ পাঠানো"
    );

    return {
      type: "warning",
      category: "spam",
      total
    };
  }

  return null;
}

  const violation = detectTextViolation(message);

  if (violation) {
    const count = await pool.query(
      `SELECT COUNT(*)::int AS total
       FROM warnings
       WHERE device_id=$1
         AND category=$2
         AND created_at > NOW() - INTERVAL '30 days'`,
      [deviceId, violation.category]
    );

    const previous = count.rows[0].total;

    if (violation.category === "sexual") {
      const duration = previous >= 1 ? 10080 : 1440;

      return {
        type: "ban",
        ban: await createBan(
          deviceId,
          "sexual",
          violation.reason,
          duration,
          false,
          "system"
        )
      };
    }

    if (violation.category === "abuse") {
      return {
        type: "ban",
        ban: await createBan(
          deviceId,
          "abuse",
          violation.reason,
          60,
          false,
          "system"
        )
      };
    }
  }

  if (checkSpam(deviceId, message)) {
    const count = await pool.query(
      `SELECT COUNT(*)::int AS total
       FROM warnings
       WHERE device_id=$1
         AND category='spam'
         AND created_at > NOW() - INTERVAL '30 days'`,
      [deviceId]
    );

    if (count.rows[0].total >= 1) {
      return {
        type: "ban",
        ban: await createBan(
          deviceId,
          "spam",
          "বারবার স্প্যাম মেসেজ পাঠানো",
          30,
          false,
          "system"
        )
      };
    }

    const total = await addWarning(
      deviceId,
      "spam",
      "অতিরিক্ত বা একই ধরনের মেসেজ পাঠানো"
    );

    return {
      type: "warning",
      category: "spam",
      total
    };
  }

  if (violation) {
    const total = await addWarning(
      deviceId,
      violation.category,
      violation.reason
    );

    return {
      type: "warning",
      category: violation.category,
      total
    };
  }

  return null;
}

// ================================
// Matching
// ================================

async function findPartner(id) {
  const user = users.get(id);

  if (!user || user.banned) return;

  removeFromWaiting(id);
  endChat(id);

  for (let i = waiting.length - 1; i >= 0; i--) {
    const otherId = waiting[i];
    const other = users.get(otherId);

    if (!other || other.banned || otherId === id || other.peerId) {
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
      `INSERT INTO chat_sessions(user_a,user_b)
       VALUES($1,$2)`,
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

// ================================
// Admin authentication
// ================================

function adminAuth(req, res, next) {
  const token = req.cookies?.ghost_admin || "";
  const parts = token.split(".");

  if (parts.length !== 2 || !ADMIN_SESSION_SECRET) {
    return res.status(401).json({
      error: "অনুমতি নেই। আবার লগইন করুন।"
    });
  }

  const [id, signature] = parts;

  if (!safeEqual(signature, sessionSignature(id))) {
    return res.status(401).json({
      error: "সেশন সঠিক নয়।"
    });
  }

  const session = sessions.get(id);

  if (!session || session.expires < Date.now()) {
    sessions.delete(id);

    return res.status(401).json({
      error: "সেশনের মেয়াদ শেষ।"
    });
  }

  next();
}

// ================================
// Admin page and login
// ================================

app.get("/admin", (req, res) => {
  res.sendFile(__dirname + "/public/admin.html");
});

app.post("/api/admin/login", (req, res) => {
  if (!ADMIN_USERNAME || !ADMIN_PASSWORD || !ADMIN_SESSION_SECRET) {
    return res.status(503).json({
      error: "Admin নিরাপত্তা সেটআপ করা হয়নি।"
    });
  }

  const ip = req.ip;
  const attempt = loginAttempts.get(ip) || {
    count: 0,
    until: 0
  };

  if (attempt.until > Date.now()) {
    return res.status(429).json({
      error: "অনেকবার চেষ্টা হয়েছে। পরে চেষ্টা করুন।"
    });
  }

  if (
    !safeEqual(req.body.username, ADMIN_USERNAME) ||
    !safeEqual(req.body.password, ADMIN_PASSWORD)
  ) {
    attempt.count++;

    if (attempt.count >= 5) {
      attempt.count = 0;
      attempt.until = Date.now() + 10 * 60 * 1000;
    }

    loginAttempts.set(ip, attempt);

    return res.status(401).json({
      error: "ইউজারনেম অথবা পাসওয়ার্ড ভুল।"
    });
  }

  loginAttempts.delete(ip);

  const id = crypto.randomBytes(32).toString("hex");

  sessions.set(id, {
    expires: Date.now() + 8 * 60 * 60 * 1000
  });

  const token = id + "." + sessionSignature(id);

  res.setHeader(
    "Set-Cookie",
    cookie.serialize("ghost_admin", token, {
      httpOnly: true,
      secure: process.env.NODE_ENV === "production",
      sameSite: "strict",
      path: "/",
      maxAge: 8 * 60 * 60
    })
  );

  res.json({ success: true });
});

// ================================
// Admin dashboard
// ================================

app.get("/api/admin/dashboard", adminAuth, async (req, res) => {
  try {
    const [
      visits,
      unique,
      chats,
      reportRows,
      blockRows,
      banRows,
      warningRows,
      appealRows
    ] = await Promise.all([
      pool.query(
        "SELECT COUNT(*)::int AS total FROM visits"
      ),

      pool.query(
        "SELECT COUNT(DISTINCT device_id)::int AS total FROM visits"
      ),

      pool.query(
        "SELECT COUNT(*)::int AS total FROM chat_sessions"
      ),

      pool.query(
        `SELECT id,reporter,reported,reason,evidence,status,
                created_at AS time
         FROM reports
         ORDER BY created_at DESC
         LIMIT 200`
      ),

      pool.query(
        "SELECT device_id FROM admin_blocks ORDER BY blocked_at DESC"
      ),

      pool.query(
        `SELECT *
         FROM user_bans
         WHERE active=TRUE
         ORDER BY started_at DESC
         LIMIT 200`
      ),

      pool.query(
        `SELECT device_id,category,reason,created_at
         FROM warnings
         ORDER BY created_at DESC
         LIMIT 200`
      ),

      pool.query(
        `SELECT a.id,a.ban_id,a.device_id,a.message,a.status,
                a.created_at,a.reviewed_at,a.admin_note,
                b.category,b.reason AS ban_reason,
                b.permanent,b.expires_at
         FROM unban_requests a
         LEFT JOIN user_bans b ON b.id=a.ban_id
         ORDER BY a.created_at DESC
         LIMIT 200`
      )
    ]);

    const userList = [...users.entries()]
      .filter(([id, u]) => !u.banned)
      .map(([id, u]) => ({
        id,
        deviceId: u.deviceId,
        connected: !!u.peerId,
        waiting: waiting.includes(id)
      }));

    res.json({
      online: onlineCount(),
      waiting: waiting.length,
      totalVisits: visits.rows[0].total,
      uniqueVisitors: unique.rows[0].total,
      totalChats: chats.rows[0].total,
      reports: reportRows.rows,
      users: userList,
      blocked: blockRows.rowCount,
      blockedUsers: blockRows.rows.map(r => r.device_id),
      activeBans: banRows.rows,
      warnings: warningRows.rows,
      unbanRequests: appealRows.rows
    });
  } catch (error) {
    console.error("Dashboard error:", error);

    res.status(500).json({
      error: "ড্যাশবোর্ডের তথ্য লোড করা যায়নি।"
    });
  }
});

// ================================
// Report status
// ================================

app.post("/api/admin/report-status", adminAuth, async (req, res) => {
  try {
    const reportId = String(req.body.reportId || "");
    const status = String(req.body.status || "");

    const allowed = [
      "pending",
      "reviewed",
      "confirmed",
      "dismissed",
      "insufficient"
    ];

    if (!allowed.includes(status)) {
      return res.status(400).json({
        error: "সঠিক Status নির্বাচন করুন।"
      });
    }

    const result = await pool.query(
      "UPDATE reports SET status=$1 WHERE id=$2",
      [status, reportId]
    );

    if (!result.rowCount) {
      return res.status(404).json({
        error: "রিপোর্ট পাওয়া যায়নি।"
      });
    }

    res.json({ success: true });
  } catch (error) {
    console.error(error);
    res.status(500).json({ error: "রিপোর্ট আপডেট হয়নি।" });
  }
});

app.post("/api/admin/report-dismiss", adminAuth, async (req, res) => {
  try {
    const reportId = String(req.body.reportId || "");

    const result = await pool.query(
      "UPDATE reports SET status='dismissed' WHERE id=$1",
      [reportId]
    );

    if (!result.rowCount) {
      return res.status(404).json({
        error: "রিপোর্ট পাওয়া যায়নি।"
      });
    }

    res.json({ success: true });
  } catch (error) {
    res.status(500).json({ error: "রিপোর্ট আপডেট হয়নি।" });
  }
});

// ================================
// Admin block and unblock
// ================================

app.post("/api/admin/block", adminAuth, async (req, res) => {
  try {
    const deviceId = String(req.body.deviceId || "").slice(0, 150);

    if (!deviceId) {
      return res.status(400).json({
        error: "ইউজার পাওয়া যায়নি।"
      });
    }

    await pool.query(
      `INSERT INTO admin_blocks(device_id)
       VALUES($1) ON CONFLICT DO NOTHING`,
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

    broadcastOnline();

    res.json({ success: true });
  } catch (error) {
    res.status(500).json({ error: "ব্লক করা যায়নি।" });
  }
});

app.post("/api/admin/unblock", adminAuth, async (req, res) => {
  try {
    const deviceId = String(req.body.deviceId || "").slice(0, 150);

    if (!deviceId) {
      return res.status(400).json({
        error: "ইউজার পাওয়া যায়নি।"
      });
    }

    await pool.query(
      "DELETE FROM admin_blocks WHERE device_id=$1",
      [deviceId]
    );

    res.json({ success: true });
  } catch (error) {
    res.status(500).json({ error: "আনব্লক করা যায়নি।" });
  }
});

// ================================
// Manual ban and unban
// ================================

app.post("/api/admin/ban", adminAuth, async (req, res) => {
  try {
    const deviceId = String(req.body.deviceId || "").slice(0, 150);
    const reason = String(req.body.reason || "অ্যাডমিন কর্তৃক Ban").slice(0, 300);
    const permanent = req.body.permanent === true;
    const duration = Number(req.body.durationMinutes || 60);

    if (!deviceId) {
      return res.status(400).json({ error: "Device ID প্রয়োজন।" });
    }

    if (!permanent && (!Number.isInteger(duration) || duration < 1 || duration > 525600)) {
      return res.status(400).json({ error: "Ban-এর সময় সঠিক নয়।" });
    }

    const ban = await createBan(
      deviceId,
      "admin",
      reason,
      permanent ? null : duration,
      permanent,
      "admin"
    );

    await applyBanToOnlineUsers(deviceId, ban);

    res.json({
      success: true,
      ban: banPublicInfo(ban)
    });
  } catch (error) {
    console.error("Manual ban error:", error);
    res.status(500).json({ error: "Ban করা যায়নি।" });
  }
});

app.post("/api/admin/unban", adminAuth, async (req, res) => {
  try {
    const deviceId = String(req.body.deviceId || "").slice(0, 150);

    if (!deviceId) {
      return res.status(400).json({ error: "Device ID প্রয়োজন।" });
    }

    const result = await pool.query(
      `UPDATE user_bans
       SET active=FALSE
       WHERE device_id=$1 AND active=TRUE`,
      [deviceId]
    );

    await recordModerationEvent(
      deviceId,
      "admin_unban",
      "admin",
      "অ্যাডমিন Ban তুলে দিয়েছেন"
    );

    res.json({
      success: true,
      updated: result.rowCount
    });
  } catch (error) {
    res.status(500).json({ error: "Unban করা যায়নি।" });
  }
});

// ================================
// Unban request review
// ================================

app.post("/api/admin/appeal-review", adminAuth, async (req, res) => {
  try {
    const requestId = String(req.body.requestId || "");
    const status = String(req.body.status || "");
    const note = String(req.body.note || "").slice(0, 500);

    if (!["approved", "rejected"].includes(status)) {
      return res.status(400).json({
        error: "সঠিক সিদ্ধান্ত নির্বাচন করুন।"
      });
    }

    const result = await pool.query(
      `UPDATE unban_requests
       SET status=$1,reviewed_at=NOW(),admin_note=$2
       WHERE id=$3 AND status='pending'
       RETURNING ban_id,device_id`,
      [status, note, requestId]
    );

    if (!result.rowCount) {
      return res.status(404).json({
        error: "আবেদন পাওয়া যায়নি অথবা আগে পর্যালোচনা হয়েছে।"
      });
    }

    const appeal = result.rows[0];

    if (status === "approved") {
      await pool.query(
        `UPDATE user_bans
         SET active=FALSE
         WHERE id=$1`,
        [appeal.ban_id]
      );

      await recordModerationEvent(
        appeal.device_id,
        "appeal_approved",
        "appeal",
        "অ্যাডমিন Unban আবেদন অনুমোদন করেছেন"
      );
    } else {
      await recordModerationEvent(
        appeal.device_id,
        "appeal_rejected",
        "appeal",
        "অ্যাডমিন Unban আবেদন প্রত্যাখ্যান করেছেন"
      );
    }

    res.json({ success: true });
  } catch (error) {
    console.error("Appeal review error:", error);
    res.status(500).json({ error: "আবেদন পর্যালোচনা করা যায়নি।" });
  }
});

// ================================
// Public ban status and appeal API
// ================================

app.get("/api/ban-status", async (req, res) => {
  try {
    const deviceId = String(req.query.deviceId || "").slice(0, 150);

    if (!deviceId) {
      return res.status(400).json({ error: "Device ID প্রয়োজন।" });
    }

    const ban = await getActiveBan(deviceId);

    res.json({
      banned: !!ban,
      ban: ban ? banPublicInfo(ban) : null
    });
  } catch (error) {
    res.status(500).json({ error: "Ban status পাওয়া যায়নি।" });
  }
});

app.post("/api/unban-request", async (req, res) => {
  try {
    const deviceId = String(req.body.deviceId || "").slice(0, 150);
    const banId = String(req.body.banId || "");
    const message = String(req.body.message || "").trim().slice(0, 1000);

    if (!deviceId || !banId) {
      return res.status(400).json({
        error: "প্রয়োজনীয় তথ্য পাওয়া যায়নি।"
      });
    }

    const banResult = await pool.query(
      `SELECT *
       FROM user_bans
       WHERE id=$1 AND device_id=$2 AND active=TRUE`,
      [banId, deviceId]
    );

    if (!banResult.rowCount) {
      return res.status(404).json({
        error: "এই Ban-এর আবেদন করা যাচ্ছে না।"
      });
    }

    const ban = banResult.rows[0];

    if (ban.appeal_used) {
      return res.status(409).json({
        error: "এই Ban-এর জন্য ইতিমধ্যে আবেদন করা হয়েছে।"
      });
    }

    await pool.query(
      `INSERT INTO unban_requests(id,ban_id,device_id,message)
       VALUES($1,$2,$3,$4)`,
      [crypto.randomUUID(), banId, deviceId, message]
    );

    await pool.query(
      "UPDATE user_bans SET appeal_used=TRUE WHERE id=$1",
      [banId]
    );

    await recordModerationEvent(
      deviceId,
      "appeal_submitted",
      ban.category,
      "Unban আবেদন জমা হয়েছে"
    );

    res.json({ success: true });
  } catch (error) {
    console.error("Unban request error:", error);

    res.status(500).json({
      error: "আবেদন জমা দেওয়া যায়নি।"
    });
  }
});

// ================================
// Logout and health
// ================================

app.post("/api/admin/logout", adminAuth, (req, res) => {
  const token = req.cookies.ghost_admin || "";
  const id = token.split(".")[0];

  sessions.delete(id);

  res.setHeader(
    "Set-Cookie",
    cookie.serialize("ghost_admin", "", {
      httpOnly: true,
      secure: process.env.NODE_ENV === "production",
      sameSite: "strict",
      path: "/",
      maxAge: 0
    })
  );

  res.json({ success: true });
});

app.get("/health", (req, res) => {
  res.json({
    status: "ok",
    online: onlineCount()
  });
});

// ================================
// Socket.IO
// ================================

io.on("connection", socket => {

  // পরিচয়
  socket.on("identify", async data => {
    try {
      const deviceId = String(data?.deviceId || socket.id).slice(0, 150);

      if (await isAdminBlocked(deviceId)) {
        socket.emit("admin-blocked");
        socket.disconnect(true);
        return;
      }

      const ban = await getActiveBan(deviceId);

      if (ban) {
        socket.emit("moderation-status", {
          banned: true,
          ban: banPublicInfo(ban)
        });
        return;
      }

      if (!users.has(socket.id)) {
        users.set(socket.id, {
          deviceId,
          name: "Guest",
          peerId: null,
          banned: false
        });

        await pool.query(
          "INSERT INTO visits(device_id) VALUES($1)",
          [deviceId]
        );
      }

      socket.emit("moderation-status", {
        banned: false
      });

      broadcastOnline();
    } catch (error) {
      console.error("Identify error:", error);
    }
  });

  // Stranger খোঁজা
  socket.on("find-stranger", async () => {
    try {
      const user = users.get(socket.id);

      if (!user || user.banned) {
        socket.emit("chat-error", {
          message: "আপনার ডিভাইস চ্যাট করার অনুমতি পাচ্ছে না।"
        });
        return;
      }

      const ban = await getActiveBan(user.deviceId);

      if (ban) {
        socket.emit("user-banned", {
          ban: banPublicInfo(ban)
        });
        return;
      }

      await findPartner(socket.id);
    } catch (error) {
      console.error("Matching error:", error);

      socket.emit("chat-error", {
        message: "এখন Stranger খোঁজা যাচ্ছে না।"
      });
    }
  });

  // Text message
  socket.on("text-message", async data => {
    try {
      const user = users.get(socket.id);

      if (!user || user.banned || !user.peerId) return;

      const ban = await getActiveBan(user.deviceId);

      if (ban) {
        socket.emit("user-banned", {
          ban: banPublicInfo(ban)
        });
        return;
      }

      const message = String(data?.message || "").trim().slice(0, 2000);
      if (!message) return;

      const moderation = await moderateMessage(user.deviceId, message);

      if (moderation?.type === "warning") {
        socket.emit("moderation-warning", {
          category: moderation.category,
          total: moderation.total,
          message: "সতর্কবার্তা: কমিউনিটি নিয়ম মেনে চলুন। বারবার নিয়ম ভাঙলে Ban হতে পারে।"
        });
      }

      if (moderation?.type === "ban") {
        await applyBanToOnlineUsers(user.deviceId, moderation.ban);
        return;
      }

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
    } catch (error) {
      console.error("Text message error:", error);

      socket.emit("chat-error", {
        message: "মেসেজ পাঠানো যায়নি।"
      });
    }
  });

  // Voice
  socket.on("voice-message", data => {
    const user = users.get(socket.id);
    const audio = data?.audio;

    if (!user || user.banned || !user.peerId ||
        typeof audio !== "string" ||
        !/^data:audio\/(webm|ogg|mp4|mpeg)(;codecs=[^;,]+)?;base64,/.test(audio) ||
        audio.length > 650000) {
      socket.emit("voice-error", {
        message: "ভয়েস পাঠানো যায়নি।"
      });
      return;
    }

    io.to(user.peerId).emit("voice-message", { audio });
    socket.emit("voice-sent");
  });

  // Photo
  socket.on("image-message", data => {
    const user = users.get(socket.id);
    const image = data?.image;

    if (!user || user.banned || !user.peerId ||
        typeof image !== "string" ||
        !/^data:image\/(jpeg|png|webp);base64,/.test(image) ||
        image.length > 1500000) {
      socket.emit("image-error", {
        message: "ছবি পাঠানো যায়নি।"
      });
      return;
    }

    io.to(user.peerId).emit("image-message", { image });
    socket.emit("image-sent");
  });

  // Leave
  socket.on("leave-chat", () => {
    removeFromWaiting(socket.id);
    endChat(socket.id);
  });

  // Report
  socket.on("report-and-block", async data => {
    try {
      const user = users.get(socket.id);

      if (!user || user.banned || !user.peerId) return;

      const peerId = user.peerId;
      const peer = users.get(peerId);

      if (!peer) return;

      const reason = String(data?.reason || "");

      if (!REPORT_REASONS.includes(reason)) {
        socket.emit("report-error", {
          message: "রিপোর্টের সঠিক কারণ নির্বাচন করুন।"
        });
        return;
      }

      const key = pairKey(socket.id, peerId);
      const evidence = chatEvidence.get(key) || [];

      await pool.query(
        `INSERT INTO reports
         (id,reporter,reported,reason,evidence)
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
         VALUES($1,$2)
         ON CONFLICT DO NOTHING`,
        [user.deviceId, peer.deviceId]
      );

      io.to(peerId).emit("partner-left");

      endChat(socket.id, false);

      socket.emit("report-success");
    } catch (error) {
      console.error("Report error:", error);

      socket.emit("report-error", {
        message: "রিপোর্ট জমা হয়নি। আবার চেষ্টা করুন।"
      });
    }
  });

  // Disconnect
  socket.on("disconnect", () => {
    removeFromWaiting(socket.id);
    endChat(socket.id);
    users.delete(socket.id);
    broadcastOnline();
  });
});

// ================================
// Start server
// ================================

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
