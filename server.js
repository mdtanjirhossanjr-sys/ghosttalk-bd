
const express = require("express");
const http = require("http");
const crypto = require("crypto");
const cookie = require("cookie");
const { Server } = require("socket.io");
const { Pool } = require("pg");

const app = express();
const server = http.createServer(app);

const io = new Server(server, {
  cors: { origin: "*" },
  pingInterval: 25000,
  pingTimeout: 60000,
  maxHttpBufferSize: 2e6
});

const PORT = process.env.PORT || 3000;
const DATABASE_URL = process.env.DATABASE_URL;

if (!DATABASE_URL) {
  console.error("DATABASE_URL is missing.");
  process.exit(1);
}

const pool = new Pool({
  connectionString: DATABASE_URL,
  ssl: process.env.NODE_ENV === "production"
    ? { rejectUnauthorized: false }
    : false
});

app.use(express.json({ limit: "1mb" }));
app.use(express.static("public"));

const ADMIN_USERNAME = process.env.ADMIN_USERNAME || "";
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || "";
const ADMIN_SESSION_SECRET = process.env.ADMIN_SESSION_SECRET || "";

const users = new Map();
const waiting = [];
const sessions = new Map();
const loginAttempts = new Map();
const chatEvidence = new Map();
const recentMessages = new Map();

const REPORT_REASONS = [
  "অশালীন আচরণ",
  "গালিগালাজ বা হয়রানি",
  "১৮+ বা যৌন হয়রানিমূলক মেসেজ",
  "স্প্যাম বা বিরক্তিকর মেসেজ",
  "প্রতারণা বা ভুয়া তথ্য",
  "অনুমতি ছাড়া অশালীন ছবি"
];

function safeEqual(a, b) {
  const aa = Buffer.from(String(a || ""));
  const bb = Buffer.from(String(b || ""));
  return aa.length === bb.length && crypto.timingSafeEqual(aa, bb);
}

function sessionSignature(token) {
  return crypto
    .createHmac("sha256", ADMIN_SESSION_SECRET)
    .update(token)
    .digest("hex");
}

function makeId() {
  return crypto.randomUUID();
}

function pairKey(a, b) {
  return [a, b].sort().join(":");
}

function removeFromWaiting(id) {
  const index = waiting.indexOf(id);
  if (index !== -1) waiting.splice(index, 1);
}

function broadcastOnline() {
  io.emit("online-count", users.size);
}

function adminAuth(req, res, next) {
  try {
    const cookies = cookie.parse(req.headers.cookie || "");
    const token = cookies.admin_session;
    if (!token) return res.status(401).json({ error: "অনুমতি নেই" });

    const signature = sessionSignature(token);
    if (!sessions.has(signature)) {
      return res.status(401).json({ error: "সেশন শেষ হয়েছে" });
    }

    next();
  } catch {
    res.status(401).json({ error: "অনুমতি নেই" });
  }
}

async function isAdminBlocked(deviceId) {
  const result = await pool.query(
    "SELECT 1 FROM admin_blocks WHERE device_id=$1 LIMIT 1",
    [deviceId]
  );
  return result.rowCount > 0;
}

async function getActiveBan(deviceId) {
  await pool.query(`
    UPDATE user_bans
    SET active=false
    WHERE active=true AND permanent=false
      AND expires_at IS NOT NULL AND expires_at <= NOW()
  `);

  const result = await pool.query(`
    SELECT * FROM user_bans
    WHERE device_id=$1 AND active=true
      AND (permanent=true OR expires_at > NOW())
    ORDER BY created_at DESC LIMIT 1
  `, [deviceId]);

  return result.rows[0] || null;
}

async function isBlocked(a, b) {
  const result = await pool.query(`
    SELECT 1 FROM user_blocks
    WHERE (blocker=$1 AND blocked=$2)
       OR (blocker=$2 AND blocked=$1)
    LIMIT 1
  `, [a, b]);
  return result.rowCount > 0;
}

async function isUserAllowed(deviceId) {
  if (!deviceId) return false;
  if (await isAdminBlocked(deviceId)) return false;
  if (await getActiveBan(deviceId)) return false;
  return true;
}

async function endChat(deviceId, message = "অপর প্রান্তের ব্যবহারকারী চ্যাট ছেড়ে দিয়েছেন।") {
  const user = users.get(deviceId);
  if (!user || !user.partner) return;

  const partnerId = user.partner;
  const partner = users.get(partnerId);

  user.partner = null;
  if (partner) {
    partner.partner = null;
    partner.socket.emit("partner-left", message);
  }
}

async function findPartner(deviceId) {
  const user = users.get(deviceId);
  if (!user || !(await isUserAllowed(deviceId))) return;

  removeFromWaiting(deviceId);

  for (let i = waiting.length - 1; i >= 0; i--) {
    const otherId = waiting[i];
    const other = users.get(otherId);

    if (!other || otherId === deviceId || other.partner) {
      waiting.splice(i, 1);
      continue;
    }

    if (!(await isUserAllowed(otherId))) {
      waiting.splice(i, 1);
      continue;
    }

    if (await isBlocked(deviceId, otherId)) continue;

    waiting.splice(i, 1);

    user.partner = otherId;
    other.partner = deviceId;

    const chatId = makeId();

    await pool.query(
      "INSERT INTO chat_sessions (chat_id, user1, user2) VALUES ($1,$2,$3)",
      [chatId, deviceId, otherId]
    );

    chatEvidence.set(pairKey(deviceId, otherId), []);
    user.socket.emit("matched");
    other.socket.emit("matched");
    return;
  }

  waiting.push(deviceId);
  user.socket.emit("searching");
}

function normalizeText(text) {
  return String(text || "")
    .toLowerCase()
    .normalize("NFKC")
    .replace(/[\u200B-\u200D\uFEFF]/g, "")
    .replace(/[০-৯]/g, ch => "০১২৩৪৫৬৭৮৯".indexOf(ch))
    .replace(/[\s._*~!@#$%^&()\-+=,،;:|/\\]+/g, " ")
    .trim();
}

/*
  সাধারণ শব্দের ছোট অংশ ধরে কাউকে ব্যান করা হয় না।
  শব্দভিত্তিক তালিকা পরিবর্তনযোগ্য; কোনো স্বয়ংক্রিয় শনাক্তকরণই শতভাগ নির্ভুল নয়।
*/
function detectTextViolation(message) {
  const text = normalizeText(message);
  if (!text) return null;

  const spamPatterns = [
    /(https?:\/\/|www\.)/i,
    /(একই মেসেজ|বার বার|বারবার).{0,12}(পাঠা|দেও)/,
    /(টাকা|ডলার).{0,15}(ইনকাম|আয়).{0,15}(লিংক|ক্লিক)/,
    /(free money|click here|earn money fast|buy now)/i
  ];

  const sexualPatterns = [
    /(নগ্ন ছবি|নিউড ছবি|সেক্স ভিডিও|যৌন ভিডিও|অশ্লীল ছবি)/,
    /(send nudes|sex video|nude photo|xxx video)/i
  ];

  const abusePatterns = [
    /(হারামজাদা|শুয়োরের বাচ্চা|কুত্তার বাচ্চা|মাদারচোদ|বোকাচোদা)/,
    /(মাগী|চোদা|চুদ|fuck you|motherfucker|bitch)/i
  ];

  if (sexualPatterns.some(pattern => pattern.test(text))) {
    return { category: "sexual", reason: "যৌন বা ১৮+ হয়রানিমূলক মেসেজ" };
  }

  if (abusePatterns.some(pattern => pattern.test(text))) {
    return { category: "abuse", reason: "গালিগালাজ বা অপমানজনক ভাষা" };
  }

  if (spamPatterns.some(pattern => pattern.test(text))) {
    return { category: "spam", reason: "স্প্যাম বা সন্দেহজনক প্রচারণা" };
  }

  return null;
}

function checkSpam(deviceId) {
  const now = Date.now();
  const history = recentMessages.get(deviceId) || [];
  const fresh = history.filter(time => now - time < 10000);
  fresh.push(now);
  recentMessages.set(deviceId, fresh);
  return fresh.length >= 6;
}

async function addWarning(deviceId, category, reason) {
  await pool.query(
    "INSERT INTO warnings (device_id, category, reason) VALUES ($1,$2,$3)",
    [deviceId, category, reason]
  );
}

async function createBan(deviceId, category, reason, durationMinutes, permanent = false, source = "automatic") {
  const banId = makeId();

  const expiresAt = permanent
    ? null
    : new Date(Date.now() + durationMinutes * 60000);

  await pool.query(`
    INSERT INTO user_bans
      (id, device_id, category, reason, source, expires_at, permanent, active)
    VALUES ($1,$2,$3,$4,$5,$6,$7,true)
  `, [banId, deviceId, category, reason, source, expiresAt, permanent]);

  return {
    id: banId,
    category,
    reason,
    expiresAt: expiresAt ? expiresAt.toISOString() : null,
    permanent
  };
}

async function moderateMessage(deviceId, message) {
  const violation = detectTextViolation(message);

  if (violation) {
    const countResult = await pool.query(`
      SELECT COUNT(*)::int AS total
      FROM warnings
      WHERE device_id=$1 AND category=$2
        AND created_at > NOW() - INTERVAL '30 days'
    `, [deviceId, violation.category]);

    const previous = countResult.rows[0].total;
    await addWarning(deviceId, violation.category, violation.reason);

    let duration = 0;
    let permanent = false;

    if (violation.category === "spam") {
      duration = previous === 0 ? 0 : 30;
    } else if (violation.category === "abuse") {
      duration = previous === 0 ? 60 : 360;
    } else if (violation.category === "sexual") {
      duration = previous === 0 ? 1440 : 10080;
      if (previous >= 3) permanent = true;
    }

    if (duration === 0 && !permanent) {
      return {
        type: "warning",
        reason: violation.reason,
        category: violation.category
      };
    }

    const ban = await createBan(
      deviceId,
      violation.category,
      violation.reason,
      duration,
      permanent
    );

    return { type: "ban", ban };
  }

  if (checkSpam(deviceId)) {
    const countResult = await pool.query(`
      SELECT COUNT(*)::int AS total FROM warnings
      WHERE device_id=$1 AND category='spam'
        AND created_at > NOW() - INTERVAL '30 days'
    `, [deviceId]);

    await addWarning(deviceId, "spam", "অল্প সময়ে অতিরিক্ত মেসেজ পাঠানো");

    if (countResult.rows[0].total === 0) {
      return {
        type: "warning",
        category: "spam",
        reason: "খুব দ্রুত অনেক মেসেজ পাঠাচ্ছেন। একটু বিরতি দিন।"
      };
    }

    const ban = await createBan(
      deviceId,
      "spam",
      "বারবার অতিরিক্ত মেসেজ পাঠানো",
      30
    );

    return { type: "ban", ban };
  }

  return null;
}

async function initDatabase() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS visits (
      id BIGSERIAL PRIMARY KEY,
      device_id VARCHAR(150),
      visited_at TIMESTAMPTZ DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS chat_sessions (
      id BIGSERIAL PRIMARY KEY,
      chat_id VARCHAR(100),
      user1 VARCHAR(150),
      user2 VARCHAR(150),
      started_at TIMESTAMPTZ DEFAULT NOW(),
      ended_at TIMESTAMPTZ
    );

    CREATE TABLE IF NOT EXISTS reports (
      id BIGSERIAL PRIMARY KEY,
      reporter VARCHAR(150),
      reported VARCHAR(150),
      reason TEXT,
      evidence JSONB DEFAULT '[]'::jsonb,
      status VARCHAR(30) DEFAULT 'pending',
      created_at TIMESTAMPTZ DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS admin_blocks (
      id BIGSERIAL PRIMARY KEY,
      device_id VARCHAR(150) UNIQUE,
      reason TEXT,
      created_at TIMESTAMPTZ DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS user_blocks (
      id BIGSERIAL PRIMARY KEY,
      blocker VARCHAR(150),
      blocked VARCHAR(150),
      created_at TIMESTAMPTZ DEFAULT NOW(),
      UNIQUE(blocker, blocked)
    );

    CREATE TABLE IF NOT EXISTS warnings (
      id BIGSERIAL PRIMARY KEY,
      device_id VARCHAR(150) NOT NULL,
      category VARCHAR(30) NOT NULL,
      reason TEXT,
      created_at TIMESTAMPTZ DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS user_bans (
      id UUID PRIMARY KEY,
      device_id VARCHAR(150) NOT NULL,
      category VARCHAR(30),
      reason TEXT,
      source VARCHAR(20) DEFAULT 'automatic',
      starts_at TIMESTAMPTZ DEFAULT NOW(),
      expires_at TIMESTAMPTZ,
      permanent BOOLEAN DEFAULT false,
      active BOOLEAN DEFAULT true,
      appeal_used BOOLEAN DEFAULT false,
      created_at TIMESTAMPTZ DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS unban_requests (
      id BIGSERIAL PRIMARY KEY,
      ban_id UUID UNIQUE REFERENCES user_bans(id),
      device_id VARCHAR(150),
      message TEXT,
      status VARCHAR(20) DEFAULT 'pending',
      created_at TIMESTAMPTZ DEFAULT NOW(),
      reviewed_at TIMESTAMPTZ,
      admin_note TEXT
    );
  `);

  await pool.query(`
    CREATE INDEX IF NOT EXISTS idx_bans_device_active
    ON user_bans(device_id, active);

    CREATE INDEX IF NOT EXISTS idx_warnings_device_date
    ON warnings(device_id, created_at);

    CREATE INDEX IF NOT EXISTS idx_visits_date
    ON visits(visited_at);
  `);
}

/* -------------------- সাধারণ API -------------------- */

app.get("/api/ban-status", async (req, res) => {
  try {
    const deviceId = String(req.query.deviceId || "").slice(0, 150);
    if (!deviceId) return res.json({ banned: false });

    const ban = await getActiveBan(deviceId);
    if (!ban) return res.json({ banned: false });

    const appeal = await pool.query(
      "SELECT status FROM unban_requests WHERE ban_id=$1",
      [ban.id]
    );

    res.json({
      banned: true,
      ban: {
        id: ban.id,
        reason: ban.reason,
        category: ban.category,
        permanent: ban.permanent,
        expiresAt: ban.expires_at,
        appealUsed: ban.appeal_used,
        appealStatus: appeal.rows[0]?.status || null
      }
    });
  } catch (error) {
    console.error(error);
    res.status(500).json({ error: "সার্ভার সমস্যা" });
  }
});

app.post("/api/unban-request", async (req, res) => {
  try {
    const deviceId = String(req.body.deviceId || "").slice(0, 150);
    const banId = String(req.body.banId || "");
    const message = String(req.body.message || "").trim().slice(0, 500);

    if (!deviceId || !banId || !message) {
      return res.status(400).json({ error: "সব তথ্য পূরণ করুন" });
    }

    const result = await pool.query(`
      SELECT * FROM user_bans
      WHERE id=$1 AND device_id=$2 AND active=true
        AND (permanent=true OR expires_at > NOW())
    `, [banId, deviceId]);

    const ban = result.rows[0];
    if (!ban) return res.status(404).json({ error: "সক্রিয় ব্যান পাওয়া যায়নি" });
    if (ban.appeal_used) {
      return res.status(409).json({ error: "এই ব্যানের জন্য আবেদন আগেই করা হয়েছে" });
    }

    await pool.query("BEGIN");
    await pool.query(`
      INSERT INTO unban_requests (ban_id, device_id, message)
      VALUES ($1,$2,$3)
    `, [banId, deviceId, message]);

    await pool.query(
      "UPDATE user_bans SET appeal_used=true WHERE id=$1",
      [banId]
    );
    await pool.query("COMMIT");

    res.json({ success: true, message: "আপনার আবেদন অ্যাডমিনের কাছে পাঠানো হয়েছে" });
  } catch (error) {
    await pool.query("ROLLBACK").catch(() => {});
    console.error(error);
    res.status(500).json({ error: "আবেদন পাঠানো যায়নি" });
  }
});

/* -------------------- অ্যাডমিন লগইন -------------------- */

app.post("/api/admin/login", (req, res) => {
  const ip = req.ip;
  const attempt = loginAttempts.get(ip) || { count: 0, time: Date.now() };

  if (Date.now() - attempt.time > 10 * 60 * 1000) {
    attempt.count = 0;
    attempt.time = Date.now();
  }

  if (attempt.count >= 8) {
    return res.status(429).json({ error: "অনেকবার চেষ্টা হয়েছে। পরে চেষ্টা করুন।" });
  }

  if (
    !safeEqual(req.body.username, ADMIN_USERNAME) ||
    !safeEqual(req.body.password, ADMIN_PASSWORD)
  ) {
    attempt.count++;
    loginAttempts.set(ip, attempt);
    return res.status(401).json({ error: "ইউজারনেম বা পাসওয়ার্ড ভুল" });
  }

  loginAttempts.delete(ip);

  const token = crypto.randomBytes(32).toString("hex");
  const signature = sessionSignature(token);
  sessions.set(signature, true);

  res.setHeader("Set-Cookie", cookie.serialize("admin_session", token, {
    httpOnly: true,
    secure: process.env.NODE_ENV === "production",
    sameSite: "strict",
    path: "/",
    maxAge: 60 * 60 * 12
  }));

  res.json({ success: true });
});

app.get("/api/admin/session", adminAuth, (req, res) => {
  res.json({ authenticated: true });
});

app.post("/api/admin/logout", adminAuth, (req, res) => {
  const cookies = cookie.parse(req.headers.cookie || "");
  sessions.delete(sessionSignature(cookies.admin_session));

  res.setHeader("Set-Cookie", cookie.serialize("admin_session", "", {
    httpOnly: true,
    secure: process.env.NODE_ENV === "production",
    sameSite: "strict",
    path: "/",
    maxAge: 0
  }));

  res.json({ success: true });
});

/* -------------------- অ্যাডমিন ড্যাশবোর্ড -------------------- */

app.get("/api/admin/dashboard", adminAuth, async (req, res) => {
  try {
    await pool.query(`
      UPDATE user_bans SET active=false
      WHERE active=true AND permanent=false
        AND expires_at IS NOT NULL AND expires_at <= NOW()
    `);

    const [
      online, waitingCount, visits, uniqueVisitors, totalChats,
      reports, blocked, blockedUsers, activeBans, unbanRequests, warningCount
    ] = await Promise.all([
      Promise.resolve(users.size),
      Promise.resolve(waiting.length),
      pool.query("SELECT COUNT(*)::int AS n FROM visits"),
      pool.query("SELECT COUNT(DISTINCT device_id)::int AS n FROM visits"),
      pool.query("SELECT COUNT(*)::int AS n FROM chat_sessions"),
      pool.query("SELECT * FROM reports ORDER BY created_at DESC LIMIT 100"),
      pool.query("SELECT COUNT(*)::int AS n FROM admin_blocks"),
      pool.query("SELECT * FROM admin_blocks ORDER BY created_at DESC"),
      pool.query(`SELECT * FROM user_bans WHERE active=true AND (permanent=true OR expires_at>NOW()) ORDER BY created_at DESC`),
      pool.query(`SELECT * FROM unban_requests ORDER BY created_at DESC LIMIT 100`),
      pool.query("SELECT COUNT(*)::int AS n FROM warnings")
    ]);

    res.json({
      online,
      waiting: waitingCount,
      visits: visits.rows[0].n,
      uniqueVisitors: uniqueVisitors.rows[0].n,
      totalChats: totalChats.rows[0].n,
      reports: reports.rows,
      reportCount: reports.rowCount,
      blocked: blocked.rows[0].n,
      blockedUsers: blockedUsers.rows,
      activeBans: activeBans.rows,
      unbanRequests: unbanRequests.rows,
      warningCount: warningCount.rows[0].n,
      users: [...users.entries()].map(([deviceId, user]) => ({
        deviceId,
        online: true,
        chatting: !!user.partner,
        waiting: waiting.includes(deviceId)
      }))
    });
  } catch (error) {
    console.error(error);
    res.status(500).json({ error: "ড্যাশবোর্ড লোড হয়নি" });
  }
});

/* -------------------- রিপোর্ট নিয়ন্ত্রণ -------------------- */

app.post("/api/admin/report-status", adminAuth, async (req, res) => {
  try {
    const id = Number(req.body.id);
    const status = String(req.body.status || "");
    if (!id || !["pending", "reviewed", "dismissed"].includes(status)) {
      return res.status(400).json({ error: "তথ্য সঠিক নয়" });
    }

    await pool.query("UPDATE reports SET status=$1 WHERE id=$2", [status, id]);
    res.json({ success: true });
  } catch (error) {
    res.status(500).json({ error: "আপডেট করা যায়নি" });
  }
});

app.post("/api/admin/block", adminAuth, async (req, res) => {
  try {
    const deviceId = String(req.body.deviceId || "").slice(0, 150);
    if (!deviceId) return res.status(400).json({ error: "Device ID প্রয়োজন" });

    await pool.query(`
      INSERT INTO admin_blocks (device_id, reason)
      VALUES ($1,$2) ON CONFLICT (device_id) DO NOTHING
    `, [deviceId, String(req.body.reason || "অ্যাডমিন ব্লক").slice(0, 300)]);

    const user = users.get(deviceId);
    if (user) {
      user.socket.emit("admin-blocked");
      await endChat(deviceId);
      user.socket.disconnect(true);
    }

    res.json({ success: true });
  } catch (error) {
    res.status(500).json({ error: "ব্লক করা যায়নি" });
  }
});

app.post("/api/admin/unblock", adminAuth, async (req, res) => {
  try {
    await pool.query(
      "DELETE FROM admin_blocks WHERE device_id=$1",
      [String(req.body.deviceId || "")]
    );
    res.json({ success: true });
  } catch {
    res.status(500).json({ error: "আনব্লক করা যায়নি" });
  }
});

/* -------------------- নতুন ব্যান নিয়ন্ত্রণ -------------------- */

app.post("/api/admin/ban", adminAuth, async (req, res) => {
  try {
    const deviceId = String(req.body.deviceId || "").slice(0, 150);
    const reason = String(req.body.reason || "অ্যাডমিন কর্তৃক ব্যান").slice(0, 300);
    const category = String(req.body.category || "manual").slice(0, 30);
    const permanent = req.body.permanent === true;
    const duration = Number(req.body.durationMinutes || 60);

    if (!deviceId || (!permanent && (!Number.isFinite(duration) || duration < 1 || duration > 43200))) {
      return res.status(400).json({ error: "ব্যানের তথ্য সঠিক নয়" });
    }

    const ban = await createBan(
      deviceId, category, reason, duration, permanent, "admin"
    );

    const user = users.get(deviceId);
    if (user) {
      user.socket.emit("user-banned", ban);
      removeFromWaiting(deviceId);
      await endChat(deviceId, "নিয়ম ভঙ্গের কারণে এই ব্যবহারকারীকে ব্যান করা হয়েছে।");
      setTimeout(() => user.socket.disconnect(true), 1200);
    }

    res.json({ success: true, ban });
  } catch (error) {
    console.error(error);
    res.status(500).json({ error: "ব্যান করা যায়নি" });
  }
});

app.post("/api/admin/unban", adminAuth, async (req, res) => {
  try {
    const banId = String(req.body.banId || "");
    const deviceId = String(req.body.deviceId || "");

    if (banId) {
      await pool.query("UPDATE user_bans SET active=false WHERE id=$1", [banId]);
    } else if (deviceId) {
      await pool.query("UPDATE user_bans SET active=false WHERE device_id=$1", [deviceId]);
    } else {
      return res.status(400).json({ error: "Ban ID অথবা Device ID প্রয়োজন" });
    }

    res.json({ success: true });
  } catch (error) {
    res.status(500).json({ error: "আনব্যান করা যায়নি" });
  }
});

app.post("/api/admin/appeal-status", adminAuth, async (req, res) => {
  try {
    const requestId = Number(req.body.requestId);
    const status = String(req.body.status || "");
    const adminNote = String(req.body.adminNote || "").slice(0, 300);

    if (!requestId || !["approved", "rejected"].includes(status)) {
      return res.status(400).json({ error: "তথ্য সঠিক নয়" });
    }

    const result = await pool.query(
      "SELECT ban_id FROM unban_requests WHERE id=$1",
      [requestId]
    );
    if (!result.rowCount) return res.status(404).json({ error: "আবেদন পাওয়া যায়নি" });

    await pool.query("BEGIN");
    await pool.query(`
      UPDATE unban_requests
      SET status=$1, admin_note=$2, reviewed_at=NOW()
      WHERE id=$3
    `, [status, adminNote, requestId]);

    if (status === "approved") {
      await pool.query(
        "UPDATE user_bans SET active=false WHERE id=$1",
        [result.rows[0].ban_id]
      );
    }

    await pool.query("COMMIT");
    res.json({ success: true });
  } catch (error) {
    await pool.query("ROLLBACK").catch(() => {});
    res.status(500).json({ error: "আবেদন আপডেট করা যায়নি" });
  }
});

/* -------------------- অ্যাডমিন পেজ -------------------- */

app.get("/admin", (req, res) => {
  res.sendFile(require("path").join(__dirname, "public", "admin.html"));
});

/* -------------------- Socket.IO চ্যাট -------------------- */

io.on("connection", socket => {
  let myId = null;

  socket.on("identify", async data => {
    try {
      const deviceId = String(data?.deviceId || "").slice(0, 150);
      if (!deviceId) return;

      if (await isAdminBlocked(deviceId)) {
        socket.emit("admin-blocked");
        return socket.disconnect(true);
      }

      const ban = await getActiveBan(deviceId);
      if (ban) {
        const appeal = await pool.query(
          "SELECT status FROM unban_requests WHERE ban_id=$1",
          [ban.id]
        );

        socket.emit("user-banned", {
          id: ban.id,
          reason: ban.reason,
          category: ban.category,
          permanent: ban.permanent,
          expiresAt: ban.expires_at,
          appealUsed: ban.appeal_used,
          appealStatus: appeal.rows[0]?.status || null
        });
        return;
      }

      myId = deviceId;

      const previous = users.get(myId);
      if (previous && previous.socket.id !== socket.id) {
        previous.socket.disconnect(true);
      }

      users.set(myId, { socket, partner: null });

      await pool.query(
        "INSERT INTO visits (device_id) VALUES ($1)",
        [myId]
      );

      broadcastOnline();
    } catch (error) {
      console.error("identify error:", error);
    }
  });

  socket.on("find-stranger", async () => {
    if (!myId || !users.has(myId)) return;
    if (!(await isUserAllowed(myId))) return;

    await endChat(myId);
    await findPartner(myId);
  });

  socket.on("text-message", async data => {
    try {
      if (!myId || !users.has(myId)) return;
      if (!(await isUserAllowed(myId))) return;

      const message = String(data?.message || "").trim().slice(0, 2000);
      if (!message) return;

      const moderation = await moderateMessage(myId, message);

      if (moderation?.type === "warning") {
        socket.emit("warning", moderation);
        return;
      }

      if (moderation?.type === "ban") {
        socket.emit("user-banned", moderation.ban);
        removeFromWaiting(myId);
        await endChat(myId, "নিয়ম ভঙ্গের কারণে ব্যবহারকারীকে ব্যান করা হয়েছে।");
        setTimeout(() => socket.disconnect(true), 1200);
        return;
      }

      const user = users.get(myId);
      const partner = user?.partner ? users.get(user.partner) : null;
      if (!partner) return;

      const key = pairKey(myId, user.partner);
      const evidence = chatEvidence.get(key) || [];
      evidence.push({
        sender: myId,
        message,
        time: new Date().toISOString()
      });
      chatEvidence.set(key, evidence.slice(-20));

      partner.socket.emit("text-message", {
        message,
        sender: myId,
        time: new Date().toISOString()
      });

      socket.emit("text-sent", { message });
    } catch (error) {
      console.error("text-message error:", error);
    }
  });

  socket.on("voice-message", async data => {
    try {
      if (!myId || !users.has(myId) || !(await isUserAllowed(myId))) return;

      const audio = String(data?.audio || "");
      if (!/^data:audio\/(webm|ogg|mp4)(;codecs=[a-z0-9._-]+)?;base64,[a-z0-9+/=]+$/i.test(audio)) return;
      if (audio.length > 1500000) return;

      const partner = users.get(users.get(myId)?.partner);
      if (!partner) return;

      partner.socket.emit("voice-message", { audio, sender: myId });
      socket.emit("voice-sent");
    } catch (error) {
      console.error("voice error:", error);
    }
  });

  socket.on("image-message", async data => {
    try {
      if (!myId || !users.has(myId) || !(await isUserAllowed(myId))) return;

      const image = String(data?.image || "");
      if (!/^data:image\/(jpeg|jpg|png|webp);base64,[a-z0-9+/=]+$/i.test(image)) return;
      if (image.length > 1200000) return;

      const partner = users.get(users.get(myId)?.partner);
      if (!partner) return;

      partner.socket.emit("image-message", { image, sender: myId });
      socket.emit("image-sent");
    } catch (error) {
      console.error("image error:", error);
    }
  });

  socket.on("leave-chat", async () => {
    if (!myId) return;
    await endChat(myId);
    removeFromWaiting(myId);
  });

  socket.on("report-and-block", async data => {
    try {
      if (!myId || !users.has(myId)) return;

      const user = users.get(myId);
      const reported = user.partner;
      if (!reported) return;

      const reason = String(data?.reason || "");
      if (!REPORT_REASONS.includes(reason)) {
        socket.emit("report-error", "রিপোর্টের কারণ নির্বাচন করুন");
        return;
      }

      const key = pairKey(myId, reported);
      const evidence = chatEvidence.get(key) || [];

      await pool.query(`
        INSERT INTO reports (reporter, reported, reason, evidence)
        VALUES ($1,$2,$3,$4)
      `, [myId, reported, reason, JSON.stringify(evidence)]);

      await pool.query(`
        INSERT INTO user_blocks (blocker, blocked)
        VALUES ($1,$2) ON CONFLICT (blocker, blocked) DO NOTHING
      `, [myId, reported]);

      socket.emit("report-success");
      await endChat(myId, "রিপোর্টের কারণে চ্যাট শেষ করা হয়েছে।");
    } catch (error) {
      console.error("report error:", error);
      socket.emit("report-error", "রিপোর্ট পাঠানো যায়নি");
    }
  });

  socket.on("disconnect", async () => {
    if (!myId) return;

    removeFromWaiting(myId);
    await endChat(myId);

    const current = users.get(myId);
    if (current?.socket.id === socket.id) {
      users.delete(myId);
    }

    broadcastOnline();
  });
});

/* -------------------- সার্ভার চালু -------------------- */

initDatabase()
  .then(() => {
    server.listen(PORT, "0.0.0.0", () => {
      console.log(`GhostTalK BD running on port ${PORT}`);
    });
  })
  .catch(error => {
    console.error("Database initialization failed:", error);
    process.exit(1);
  });
