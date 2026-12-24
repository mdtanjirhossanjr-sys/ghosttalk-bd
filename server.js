
const express = require("express");
const http = require("http");
const crypto = require("crypto");
const cookie = require("cookie");
const { Pool } = require("pg");
const { Server } = require("socket.io");

const app = express();
const server = http.createServer(app);

const PORT = process.env.PORT || 3000;

const ADMIN_USERNAME = process.env.ADMIN_USERNAME;
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD;
const ADMIN_SESSION_SECRET = process.env.ADMIN_SESSION_SECRET;

if (!process.env.DATABASE_URL) {
  throw new Error("DATABASE_URL সেট করা নেই!");
}

if (!ADMIN_USERNAME || !ADMIN_PASSWORD ||
    !ADMIN_SESSION_SECRET || ADMIN_SESSION_SECRET.length < 32) {
  throw new Error("Admin Environment Variables ঠিকভাবে সেট করো।");
}

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.DATABASE_URL.includes("localhost")
    ? false
    : { rejectUnauthorized: false },
  max: 10,
  idleTimeoutMillis: 30000,
  connectionTimeoutMillis: 10000
});
async function maintenanceEnabled() {
  try {
    const result = await pool.query(
      "SELECT setting_value FROM website_settings WHERE setting_key = $1 LIMIT 1",
      ["maintenanceMode"]
    );

    return result.rows[0]?.setting_value === "true";
  } catch (error) {
    console.error("Maintenance check error:", error);
    return false;
  }
}

const io = new Server(server, {
  cors: { origin: "*" },
  pingInterval: 25000,
  pingTimeout: 60000,
  maxHttpBufferSize: 2000000
});

app.disable("x-powered-by");
app.use(express.json({ limit: "2mb" }));

// Cookie parser
app.use((req, res, next) => {
  req.cookies = cookie.parse(req.headers.cookie || "");
  next();
});

app.use((req, res, next) => {
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("Referrer-Policy", "strict-origin-when-cross-origin");
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader("Cache-Control", "no-store");
  next();
});

app.use(express.static("public"));

// ================================
// DATABASE TABLES
// ================================

async function initDatabase() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS reports (
      id TEXT PRIMARY KEY,
      reporter TEXT NOT NULL,
      reported TEXT NOT NULL,
      reason TEXT NOT NULL,
      details TEXT DEFAULT '',
      status TEXT DEFAULT 'pending',
      created_at TIMESTAMPTZ DEFAULT NOW(),
      resolved_at TIMESTAMPTZ,
      resolved_by TEXT,
      resolution TEXT DEFAULT ''
    );

    CREATE TABLE IF NOT EXISTS blocks (
      id BIGSERIAL PRIMARY KEY,
      blocker TEXT NOT NULL,
      blocked TEXT NOT NULL,
      created_at TIMESTAMPTZ DEFAULT NOW(),
      UNIQUE(blocker, blocked)
    );

    CREATE TABLE IF NOT EXISTS admin_blocks (
      device_id TEXT PRIMARY KEY,
      reason TEXT DEFAULT '',
      admin_id TEXT DEFAULT 'admin',
      created_at TIMESTAMPTZ DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS user_bans (
      device_id TEXT PRIMARY KEY,
      ban_type TEXT NOT NULL,
      reason TEXT DEFAULT '',
      created_at TIMESTAMPTZ DEFAULT NOW(),
      expires_at TIMESTAMPTZ,
      active BOOLEAN DEFAULT TRUE,
      admin_id TEXT DEFAULT 'admin'
    );

    CREATE TABLE IF NOT EXISTS admin_logs (
      id BIGSERIAL PRIMARY KEY,
      admin_id TEXT NOT NULL,
      action TEXT NOT NULL,
      target_id TEXT DEFAULT '',
      details TEXT DEFAULT '',
      ip TEXT DEFAULT '',
      created_at TIMESTAMPTZ DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS safety_rules (
      id SERIAL PRIMARY KEY,
      title TEXT NOT NULL,
      description TEXT NOT NULL,
      active BOOLEAN DEFAULT TRUE
    );

    CREATE INDEX IF NOT EXISTS reports_status_idx
    ON reports(status);

    CREATE INDEX IF NOT EXISTS reports_reported_idx
    ON reports(reported);

    CREATE INDEX IF NOT EXISTS blocks_blocker_idx
    ON blocks(blocker);

    CREATE INDEX IF NOT EXISTS admin_logs_created_idx
    ON admin_logs(created_at DESC);

    CREATE INDEX IF NOT EXISTS bans_active_idx
    ON user_bans(active, expires_at);
  `);

  const rules = [
    ["হয়রানি নিষিদ্ধ", "কাউকে বিরক্ত, হুমকি বা অপমান করা যাবে না।"],
    ["অশ্লীল কনটেন্ট নিষিদ্ধ", "অশ্লীল ছবি, ভিডিও বা যৌন হয়রানি নিষিদ্ধ।"],
    ["প্রতারণা নিষিদ্ধ", "টাকা চাওয়া, স্ক্যাম বা প্রতারণা করা যাবে না।"],
    ["ব্যক্তিগত তথ্য", "নিজের বা অন্যের ব্যক্তিগত তথ্য অনুমতি ছাড়া প্রকাশ করা যাবে না।"],
    ["পরিচয়ের অপব্যবহার", "অন্যের ছবি বা পরিচয় ব্যবহার করা নিষিদ্ধ।"],
    ["অপ্রাপ্তবয়স্কদের সুরক্ষা", "শিশুদের শোষণ বা যৌন হয়রানি সম্পূর্ণ নিষিদ্ধ।"],
    ["নিয়ম ভঙ্গের শাস্তি", "নিয়ম ভাঙলে Warning, Temporary Ban বা Permanent Ban হতে পারে।"]
  ];

  for (const [title, description] of rules) {
    await pool.query(
      `INSERT INTO safety_rules(title, description)
       SELECT $1, $2
       WHERE NOT EXISTS (
         SELECT 1 FROM safety_rules WHERE title = $1
       )`,
      [title, description]
    );
  }
  await pool.query(`
  CREATE TABLE IF NOT EXISTS website_settings (
    setting_key TEXT PRIMARY KEY,
    setting_value TEXT NOT NULL DEFAULT '',
    updated_at TIMESTAMPTZ DEFAULT NOW(),
    updated_by TEXT
  )
`);

await pool.query(`
  INSERT INTO website_settings (setting_key, setting_value)
  VALUES
    ('siteName', 'GhostTalK BD'),
    ('subtitle', 'অপরিচিত মানুষের সঙ্গে নতুন বন্ধুত্ব'),
    ('welcomeText', 'GhostTalK BD-তে স্বাগতম'),
    ('maintenanceMode', 'false')
  ON CONFLICT (setting_key) DO NOTHING
`);

  console.log("PostgreSQL Database Ready");
}

// ================================
// MEMORY DATA
// ================================

const users = new Map();
const waiting = [];
const blocked = new Map();
const adminBlocked = new Set();
const sessions = new Map();

const loginAttempts = new Map();
const socketLimits = new Map();

function safeEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string") {
    return false;
  }

  const x = Buffer.from(a);
  const y = Buffer.from(b);

  return x.length === y.length &&
    crypto.timingSafeEqual(x, y);
}

function clean(value, max = 500) {
  return String(value || "").trim().slice(0, max);
}

function broadcastOnline() {
  io.emit("online-count", users.size);
}

function removeFromWaiting(id) {
  const index = waiting.indexOf(id);

  if (index !== -1) {
    waiting.splice(index, 1);
  }
}

function endChat(id, notify = true) {
  const user = users.get(id);

  if (!user || !user.peerId) return;

  const peerId = user.peerId;
  user.peerId = null;

  const peer = users.get(peerId);

  if (peer) {
    peer.peerId = null;

    if (notify) {
      io.to(peerId).emit("partner-left");
    }
  }
}

// ================================
// RATE LIMIT
// ================================

function rateLimit(id, action, max, windowMs) {
  const key = id + ":" + action;
  const now = Date.now();

  let item = socketLimits.get(key);

  if (!item || now - item.start > windowMs) {
    item = { start: now, count: 0 };
  }

  item.count++;
  socketLimits.set(key, item);

  return item.count <= max;
}

// ================================
// SECURITY CHECKS
// ================================

async function isBlocked(a, b) {
  if (adminBlocked.has(a) || adminBlocked.has(b)) {
    return true;
  }

  const result = await pool.query(
    `SELECT 1 FROM blocks
     WHERE (blocker = $1 AND blocked = $2)
        OR (blocker = $2 AND blocked = $1)
     LIMIT 1`,
    [a, b]
  );

  return result.rowCount > 0;
}

async function getBan(deviceId) {
  const result = await pool.query(
    `SELECT * FROM user_bans
     WHERE device_id = $1
     AND active = TRUE
     AND (expires_at IS NULL OR expires_at > NOW())
     LIMIT 1`,
    [deviceId]
  );

  return result.rows[0] || null;
}

async function addAdminLog(req, action, targetId = "", details = "") {
  await pool.query(
    `INSERT INTO admin_logs
     (admin_id, action, target_id, details, ip)
     VALUES ($1, $2, $3, $4, $5)`,
    [
      ADMIN_USERNAME,
      clean(action, 100),
      clean(targetId, 150),
      clean(details, 1000),
      clean(req.ip, 100)
    ]
  );
}

function adminAuth(req, res, next) {
  const token = req.cookies?.ghost_admin;
  const session = token && sessions.get(token);

  if (!session || session.expires < Date.now()) {
    if (token) sessions.delete(token);

    return res.status(401).json({
      error: "অনুমতি নেই। আবার লগইন করুন।"
    });
  }

  req.adminId = session.adminId;
  next();
}

// Same-origin protection for admin actions
function sameOrigin(req, res, next) {
  const origin = req.get("origin");

  if (origin) {
    try {
      if (new URL(origin).host !== req.get("host")) {
        return res.status(403).json({
          error: "Cross-origin request নিষিদ্ধ।"
        });
      }
    } catch {
      return res.status(403).json({
        error: "Invalid Origin"
      });
    }
  }

  if (req.get("sec-fetch-site") === "cross-site") {
    return res.status(403).json({
      error: "Cross-site request নিষিদ্ধ।"
    });
  }

  next();
}

// ================================
// ADMIN PAGE
// ================================

app.get("/admin", (req, res) => {
  res.sendFile(__dirname + "/public/admin.html");
});

// ================================
// ADMIN LOGIN
// ================================

app.post("/api/admin/login", sameOrigin, async (req, res) => {
  try {
    const ip = clean(req.ip, 100);
    const now = Date.now();

    let attempt = loginAttempts.get(ip) || {
      count: 0,
      until: 0
    };

    if (attempt.until > now) {
      return res.status(429).json({
        error: "অনেকবার চেষ্টা হয়েছে। কিছুক্ষণ পরে চেষ্টা করুন।"
      });
    }

    const usernameOK = safeEqual(
      req.body?.username,
      ADMIN_USERNAME
    );

    const passwordOK = safeEqual(
      req.body?.password,
      ADMIN_PASSWORD
    );

    if (!usernameOK || !passwordOK) {
      attempt.count++;

      if (attempt.count >= 5) {
        attempt.count = 0;
        attempt.until = now + 10 * 60 * 1000;
      }

      loginAttempts.set(ip, attempt);

      return res.status(401).json({
        error: "Username অথবা Password ভুল।"
      });
    }

    loginAttempts.delete(ip);

    const random = crypto.randomBytes(32).toString("hex");

    const signature = crypto
      .createHmac("sha256", ADMIN_SESSION_SECRET)
      .update(random)
      .digest("hex");

    const token = random + "." + signature;

    sessions.set(token, {
      adminId: ADMIN_USERNAME,
      expires: now + 8 * 60 * 60 * 1000
    });

    res.setHeader("Set-Cookie", cookie.serialize(
      "ghost_admin",
      token,
      {
        httpOnly: true,
        secure: process.env.NODE_ENV === "production",
        sameSite: "strict",
        path: "/",
        maxAge: 8 * 60 * 60
      }
    ));

    await addAdminLog(req, "ADMIN_LOGIN", "", "Admin logged in");

    res.json({ success: true });

  } catch (error) {
    console.error("Admin Login Error:", error);

    res.status(500).json({
      error: "Login করা যায়নি।"
    });
  }
});

// ================================
// DASHBOARD
// ================================

app.get("/api/admin/dashboard", adminAuth, async (req, res) => {
  try {
    const [reportResult, banResult, blockResult, logResult] =
      await Promise.all([
        pool.query(
          `SELECT * FROM reports
           ORDER BY created_at DESC LIMIT 100`
        ),

        pool.query(
          `SELECT COUNT(*) FROM user_bans
           WHERE active = TRUE
           AND (expires_at IS NULL OR expires_at > NOW())`
        ),

        pool.query(
          `SELECT COUNT(*) FROM admin_blocks`
        ),

        pool.query(
          `SELECT * FROM admin_logs
           ORDER BY created_at DESC LIMIT 20`
        )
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
      reports: reportResult.rows,
      users: userList,
      banned: Number(banResult.rows[0].count),
      blocked: Number(blockResult.rows[0].count),
      blockedUsers: [...adminBlocked],
      logs: logResult.rows
    });

  } catch (error) {
    console.error("Dashboard Error:", error);

    res.status(500).json({
      error: "Dashboard তথ্য পাওয়া যায়নি।"
    });
  }
});

// ================================
// REPORT MANAGEMENT
// ================================

app.get("/api/admin/reports", adminAuth, async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT * FROM reports ORDER BY created_at DESC LIMIT 300`
    );

    res.json({ reports: result.rows });
  } catch (error) {
    res.status(500).json({ error: "Reports পাওয়া যায়নি।" });
  }
});

// Resolve report instead of deleting it
app.post(
  "/api/admin/report-dismiss",
  sameOrigin,
  adminAuth,
  async (req, res) => {
    try {
      const reportId = clean(req.body?.reportId, 100);

      const result = await pool.query(
        `UPDATE reports
         SET status = 'resolved',
             resolved_at = NOW(),
             resolved_by = $1,
             resolution = 'Dismissed'
         WHERE id = $2
         RETURNING id`,
        [req.adminId, reportId]
      );

      if (!result.rowCount) {
        return res.status(404).json({
          error: "রিপোর্ট পাওয়া যায়নি।"
        });
      }

      await addAdminLog(
        req,
        "REPORT_DISMISSED",
        reportId,
        "Report dismissed"
      );

      res.json({ success: true });

    } catch (error) {
      console.error(error);
      res.status(500).json({ error: "কাজটি করা যায়নি।" });
    }
  }
);

// ================================
// ADMIN BLOCK
// ================================

app.post(
  "/api/admin/block",
  sameOrigin,
  adminAuth,
  async (req, res) => {
    try {
      const deviceId = clean(req.body?.deviceId, 150);
      const reason = clean(req.body?.reason || "Admin Block", 300);

      if (!deviceId) {
        return res.status(400).json({
          error: "ইউজার পাওয়া যায়নি।"
        });
      }

      await pool.query(
        `INSERT INTO admin_blocks(device_id, reason, admin_id)
         VALUES($1, $2, $3)
         ON CONFLICT(device_id)
         DO UPDATE SET reason = EXCLUDED.reason,
                       admin_id = EXCLUDED.admin_id`,
        [deviceId, reason, req.adminId]
      );

      adminBlocked.add(deviceId);

      for (const [id, user] of users.entries()) {
        if (user.deviceId === deviceId) {
          removeFromWaiting(id);
          endChat(id);
          io.to(id).emit("admin-blocked");
          io.sockets.sockets.get(id)?.disconnect(true);
        }
      }

      await addAdminLog(
        req,
        "ADMIN_BLOCK",
        deviceId,
        reason
      );

      res.json({ success: true });

    } catch (error) {
      console.error(error);
      res.status(500).json({ error: "Block করা যায়নি।" });
    }
  }
);

// ================================
// ADMIN UNBLOCK
// ================================

app.post(
  "/api/admin/unblock",
  sameOrigin,
  adminAuth,
  async (req, res) => {
    try {
      const deviceId = clean(req.body?.deviceId, 150);

      if (!deviceId) {
        return res.status(400).json({
          error: "ইউজার পাওয়া যায়নি।"
        });
      }

      await pool.query(
        "DELETE FROM admin_blocks WHERE device_id = $1",
        [deviceId]
      );

      adminBlocked.delete(deviceId);

      await addAdminLog(
        req,
        "ADMIN_UNBLOCK",
        deviceId,
        "Admin unblocked user"
      );

      res.json({ success: true });

    } catch (error) {
      res.status(500).json({ error: "Unblock করা যায়নি।" });
    }
  }
);

// ================================
// BAN USER
// ================================

app.post(
  "/api/admin/ban",
  sameOrigin,
  adminAuth,
  async (req, res) => {
    try {
      const deviceId = clean(req.body?.deviceId, 150);
      const banType = req.body?.banType === "permanent"
        ? "permanent"
        : "temporary";

      const reason = clean(req.body?.reason || "নিয়ম ভঙ্গ", 500);

      let expiresAt = null;

      if (banType === "temporary") {
        const hours = Number(req.body?.hours || 24);

        if (!Number.isFinite(hours) || hours < 1 || hours > 720) {
          return res.status(400).json({
            error: "Ban সময় ১ থেকে ৭২০ ঘণ্টার মধ্যে হতে হবে।"
          });
        }

        expiresAt = new Date(
          Date.now() + hours * 60 * 60 * 1000
        );
      }

      if (!deviceId) {
        return res.status(400).json({
          error: "ইউজার পাওয়া যায়নি।"
        });
      }

      await pool.query(
        `INSERT INTO user_bans
         (device_id, ban_type, reason, expires_at, active, admin_id)
         VALUES($1, $2, $3, $4, TRUE, $5)
         ON CONFLICT(device_id)
         DO UPDATE SET
           ban_type = EXCLUDED.ban_type,
           reason = EXCLUDED.reason,
           expires_at = EXCLUDED.expires_at,
           active = TRUE,
           admin_id = EXCLUDED.admin_id`,
        [deviceId, banType, reason, expiresAt, req.adminId]
      );

      for (const [id, user] of users.entries()) {
        if (user.deviceId === deviceId) {
          removeFromWaiting(id);
          endChat(id);
          io.to(id).emit("banned", {
            reason,
            banType
          });
          io.sockets.sockets.get(id)?.disconnect(true);
        }
      }

      await addAdminLog(
        req,
        banType === "permanent" ? "PERMANENT_BAN" : "TEMPORARY_BAN",
        deviceId,
        reason
      );

      res.json({ success: true });

    } catch (error) {
      console.error(error);
      res.status(500).json({ error: "Ban করা যায়নি।" });
    }
  }
);

// ================================
// UNBAN USER
// ================================

app.post(
  "/api/admin/unban",
  sameOrigin,
  adminAuth,
  async (req, res) => {
    try {
      const deviceId = clean(req.body?.deviceId, 150);

      if (!deviceId) {
        return res.status(400).json({
          error: "ইউজার পাওয়া যায়নি।"
        });
      }

      const result = await pool.query(
        `UPDATE user_bans
         SET active = FALSE
         WHERE device_id = $1`,
        [deviceId]
      );

      await addAdminLog(
        req,
        "USER_UNBANNED",
        deviceId,
        "Ban removed"
      );

      res.json({ success: true });

    } catch (error) {
      res.status(500).json({ error: "Unban করা যায়নি।" });
    }
  }
);

// ================================
// BANNED USER LIST
// ================================

app.get("/api/admin/bans", adminAuth, async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT * FROM user_bans
       WHERE active = TRUE
       ORDER BY created_at DESC`
    );

    res.json({ bans: result.rows });
  } catch (error) {
    res.status(500).json({ error: "Ban List পাওয়া যায়নি।" });
  }
});

// ================================
// ADMIN ACTIVITY LOGS
// ================================

app.get("/api/admin/logs", adminAuth, async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT * FROM admin_logs
       ORDER BY created_at DESC LIMIT 300`
    );

    res.json({ logs: result.rows });
  } catch (error) {
    res.status(500).json({ error: "Logs পাওয়া যায়নি।" });
  }
});

// ================================
// SAFETY RULES
// ================================

app.get("/api/safety-rules", async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT id, title, description
       FROM safety_rules
       WHERE active = TRUE
       ORDER BY id`
    );

    res.json({ rules: result.rows });
  } catch (error) {
    res.status(500).json({ error: "Safety Rules পাওয়া যায়নি।" });
  }
});

app.get("/api/admin/safety-rules", adminAuth, async (req, res) => {
  try {
    const result = await pool.query(
      "SELECT * FROM safety_rules ORDER BY id"
    );

    res.json({ rules: result.rows });
  } catch (error) {
    res.status(500).json({ error: "Rules পাওয়া যায়নি।" });
  }
});

app.post(
  "/api/admin/safety-rules",
  sameOrigin,
  adminAuth,
  async (req, res) => {
    try {
      const title = clean(req.body?.title, 200);
      const description = clean(req.body?.description, 1000);

      if (!title || !description) {
        return res.status(400).json({
          error: "Title এবং Description প্রয়োজন।"
        });
      }

      const result = await pool.query(
        `INSERT INTO safety_rules(title, description)
         VALUES($1, $2) RETURNING *`,
        [title, description]
      );

      await addAdminLog(
        req,
        "SAFETY_RULE_CREATED",
        String(result.rows[0].id),
        title
      );

      res.json({
        success: true,
        rule: result.rows[0]
      });

    } catch (error) {
      res.status(500).json({ error: "Rule যোগ করা যায়নি।" });
    }
  }
);
// =====================================
// GHOSTTALK BD - ADVANCED ADMIN API
// =====================================

// WEBSITE SETTINGS
app.get("/api/admin/settings", adminAuth, async (req, res) => {
  try {
    const result = await pool.query(
      "SELECT setting_key, setting_value FROM website_settings"
    );

    const settings = {};

    for (const row of result.rows) {
      settings[row.setting_key] = row.setting_value;
    }

    res.json({ success: true, settings });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: "সেটিংস লোড করা যায়নি" });
  }
});

app.post("/api/admin/settings", adminAuth, async (req, res) => {
  try {
    const allowed = [
      "siteName",
      "subtitle",
      "welcomeText",
      "maintenanceMode"
    ];

    const values = req.body || {};

    for (const key of allowed) {
      if (values[key] === undefined) continue;

      const value = String(values[key]).slice(0, 1000);

      await pool.query(
        `INSERT INTO website_settings
         (setting_key, setting_value, updated_at, updated_by)
         VALUES ($1, $2, NOW(), $3)
         ON CONFLICT (setting_key)
         DO UPDATE SET
           setting_value = EXCLUDED.setting_value,
           updated_at = NOW(),
           updated_by = EXCLUDED.updated_by`,
        [key, value, req.adminId]
      );
    }
        if (String(values.maintenanceMode) === "true") {
      for (const [socketId] of users.entries()) {
        removeFromWaiting(socketId);

        const client = io.sockets.sockets.get(socketId);

        if (client) {
          client.emit("maintenance-mode", {
            message: "ওয়েবসাইট বর্তমানে রক্ষণাবেক্ষণের কাজে বন্ধ রয়েছে।"
          });

          client.disconnect(true);
        }
      }
    }

    await addAdminLog(req, "UPDATE_SETTINGS", "website", "Website settings updated");

    res.json({ success: true, message: "সেটিংস সংরক্ষণ হয়েছে" });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: "সেটিংস সংরক্ষণ করা যায়নি" });
  }
});

// PUBLIC WEBSITE SETTINGS
app.get("/api/site-settings", async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT setting_key, setting_value
       FROM website_settings
       WHERE setting_key IN ('siteName','subtitle','welcomeText','maintenanceMode')`
    );

    const settings = {};

    for (const row of result.rows) {
      settings[row.setting_key] = row.setting_value;
    }

    res.json(settings);
  } catch (err) {
    res.status(500).json({ error: "Settings unavailable" });
  }
});

// REPORT DELETE
app.post("/api/admin/report-delete", adminAuth, async (req, res) => {
  try {
    const reportId = clean(req.body.reportId, 100);

    if (!reportId) {
      return res.status(400).json({ error: "Report ID প্রয়োজন" });
    }

    const result = await pool.query(
      "DELETE FROM reports WHERE id = $1 RETURNING id",
      [reportId]
    );

    if (!result.rowCount) {
      return res.status(404).json({ error: "রিপোর্ট পাওয়া যায়নি" });
    }

    await addAdminLog(
      req,
      "DELETE_REPORT",
      reportId,
      "Report permanently deleted"
    );

    res.json({ success: true, message: "রিপোর্ট মুছে ফেলা হয়েছে" });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: "রিপোর্ট মুছতে সমস্যা হয়েছে" });
  }
});

// SAFETY RULE EDIT
app.put("/api/admin/safety-rules/:id", adminAuth, async (req, res) => {
  try {
    const id = Number(req.params.id);
    const title = clean(req.body.title, 200);
    const description = clean(req.body.description, 1000);
    const active = req.body.active === true || req.body.active === "true";

    if (!Number.isInteger(id) || id < 1 || !title || !description) {
      return res.status(400).json({ error: "সঠিক তথ্য দিন" });
    }

    const result = await pool.query(
      `UPDATE safety_rules
       SET title = $1, description = $2, active = $3
       WHERE id = $4
       RETURNING id`,
      [title, description, active, id]
    );

    if (!result.rowCount) {
      return res.status(404).json({ error: "নিয়মটি পাওয়া যায়নি" });
    }

    await addAdminLog(req, "EDIT_SAFETY_RULE", String(id), title);

    res.json({ success: true, message: "নিয়ম আপডেট হয়েছে" });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: "নিয়ম আপডেট করা যায়নি" });
  }
});

// SAFETY RULE DELETE
app.delete("/api/admin/safety-rules/:id", adminAuth, async (req, res) => {
  try {
    const id = Number(req.params.id);

    if (!Number.isInteger(id) || id < 1) {
      return res.status(400).json({ error: "সঠিক Rule ID দিন" });
    }

    const result = await pool.query(
      "DELETE FROM safety_rules WHERE id = $1 RETURNING id",
      [id]
    );

    if (!result.rowCount) {
      return res.status(404).json({ error: "নিয়মটি পাওয়া যায়নি" });
    }

    await addAdminLog(req, "DELETE_SAFETY_RULE", String(id), "Safety rule deleted");

    res.json({ success: true, message: "নিয়ম মুছে ফেলা হয়েছে" });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: "নিয়ম মুছতে সমস্যা হয়েছে" });
  }
});

// ONLINE USER SEARCH
app.get("/api/admin/users", adminAuth, async (req, res) => {
  try {
    const q = clean(req.query.q || "", 100).toLowerCase();
    const result = [];

    for (const [socketId, user] of users.entries()) {
      const deviceId = String(user.deviceId || "");
      const item = {
        socketId,
        deviceId,
        connected: true,
        waiting: waiting.includes(socketId)
      };

      if (
        !q ||
        deviceId.toLowerCase().includes(q) ||
        socketId.toLowerCase().includes(q)
      ) {
        result.push(item);
      }
    }

    res.json({ success: true, users: result });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: "ইউজার লোড করা যায়নি" });
  }
});

// DISCONNECT ONLINE USER
app.post("/api/admin/disconnect", adminAuth, async (req, res) => {
  try {
    const socketId = clean(req.body.socketId, 150);

    if (!socketId) {
      return res.status(400).json({ error: "Socket ID প্রয়োজন" });
    }

    const socket = io.sockets.sockets.get(socketId);

    if (!socket) {
      return res.status(404).json({ error: "ইউজার বর্তমানে অনলাইনে নেই" });
    }

    removeFromWaiting(socketId);
    socket.emit("admin-disconnected", {
      message: "অ্যাডমিন আপনাকে চ্যাট থেকে বিচ্ছিন্ন করেছেন"
    });

    await addAdminLog(
      req,
      "DISCONNECT_USER",
      socketId,
      "Online user disconnected"
    );

    socket.disconnect(true);

    res.json({ success: true, message: "ইউজার Disconnect করা হয়েছে" });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: "Disconnect করা যায়নি" });
  }
});

// DATABASE EXPORT - NO CHAT CONTENT
app.get("/api/admin/export", adminAuth, async (req, res) => {
  try {
    const [reports, bans, blocks, rules, settings, logs] =
      await Promise.all([
        pool.query("SELECT * FROM reports ORDER BY created_at DESC"),
        pool.query("SELECT * FROM user_bans ORDER BY created_at DESC"),
        pool.query("SELECT * FROM admin_blocks ORDER BY created_at DESC"),
        pool.query("SELECT * FROM safety_rules ORDER BY id"),
        pool.query("SELECT * FROM website_settings ORDER BY setting_key"),
        pool.query("SELECT * FROM admin_logs ORDER BY created_at DESC LIMIT 1000")
      ]);

    const backup = {
      product: "GhostTalK BD",
      exportedAt: new Date().toISOString(),
      reports: reports.rows,
      bans: bans.rows,
      adminBlocks: blocks.rows,
      safetyRules: rules.rows,
      settings: settings.rows,
      adminLogs: logs.rows
    };

    await addAdminLog(req, "DATABASE_EXPORT", "database", "Admin data exported");

    res.setHeader(
      "Content-Disposition",
      'attachment; filename="ghosttalk-admin-backup.json"'
    );
    res.setHeader("Content-Type", "application/json");

    res.json(backup);
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: "Backup তৈরি করা যায়নি" });
  }
});

// ================================
// ADMIN LOGOUT
// ================================

app.post(
  "/api/admin/logout",
  sameOrigin,
  adminAuth,
  async (req, res) => {
    const token = req.cookies.ghost_admin;

    sessions.delete(token);

    res.setHeader("Set-Cookie", cookie.serialize(
      "ghost_admin",
      "",
      {
        httpOnly: true,
        secure: process.env.NODE_ENV === "production",
        sameSite: "strict",
        path: "/",
        maxAge: 0
      }
    ));

    await addAdminLog(
      req,
      "ADMIN_LOGOUT",
      "",
      "Admin logged out"
    );

    res.json({ success: true });
  }
);

// ================================
// HEALTH CHECK
// ================================

app.get("/health", async (req, res) => {
  try {
    await pool.query("SELECT 1");

    res.json({
      status: "ok",
      database: "connected",
      online: users.size
    });
  } catch {
    res.status(503).json({
      status: "error",
      database: "disconnected"
    });
  }
});

// ================================
// FIND PARTNER
// ================================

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

  if (!waiting.includes(id)) {
    waiting.push(id);
  }

  io.to(id).emit("searching");
}

// ================================
// SOCKET CONNECTION
// ================================

io.on("connection", socket => {
  broadcastOnline();

  // IDENTIFY
  socket.on("identify", async data => {
    try {
      if (!rateLimit(socket.id, "identify", 5, 60000)) {
        socket.disconnect(true);
        return;
      }

      const deviceId = clean(data?.deviceId || socket.id, 150);

      if (!deviceId) {
        socket.disconnect(true);
        return;
      } 
      if (await maintenanceEnabled()) {
  socket.emit("maintenance-mode", {
    message: "ওয়েবসাইট বর্তমানে রক্ষণাবেক্ষণের কাজে বন্ধ রয়েছে।"
  });
  return;
}

      if (adminBlocked.has(deviceId)) {
        socket.emit("admin-blocked");
        socket.disconnect(true);
        return;
      }

      const ban = await getBan(deviceId);

      if (ban) {
        socket.emit("banned", {
          reason: ban.reason,
          banType: ban.ban_type,
          expiresAt: ban.expires_at
        });

        socket.disconnect(true);
        return;
      }

      users.set(socket.id, {
        deviceId,
        name: "Guest",
        peerId: null
      });

      broadcastOnline();

    } catch (error) {
      console.error("Identify Error:", error);
    }
  });

  // FIND STRANGER
  socket.on("find-stranger", async () => {
    try {
      const user = users.get(socket.id);

      if (!user) return;
          // MAINTENANCE MODE CHECK
    if (await maintenanceEnabled()) {
      removeFromWaiting(socket.id);
      endChat(socket.id);

      socket.emit("maintenance-mode", {
        message: "বর্তমানে নতুন চ্যাট শুরু করা যাচ্ছে না।"
      });

      return;
    }

      if (!rateLimit(socket.id, "find", 10, 60000)) {
        socket.emit("chat-error", {
          message: "অনেকবার চেষ্টা হয়েছে। একটু অপেক্ষা করো।"
        });
        return;
      }

      const ban = await getBan(user.deviceId);

      if (ban) {
        socket.emit("banned", {
          reason: ban.reason,
          banType: ban.ban_type
        });
        return;
      }

      await findPartner(socket.id);

    } catch (error) {
      console.error("Find Error:", error);
    }
  });

  // TEXT MESSAGE
  socket.on("text-message", data => {
    const user = users.get(socket.id);

    if (!user?.peerId) return;

    if (!rateLimit(socket.id, "message", 30, 10000)) {
      socket.emit("chat-error", {
        message: "খুব দ্রুত মেসেজ পাঠাচ্ছো। একটু অপেক্ষা করো।"
      });
      return;
    }

    const message = clean(data?.message, 2000);

    if (message) {
      io.to(user.peerId).emit("text-message", { message });
    }
  });

  // VOICE MESSAGE
  socket.on("voice-message", data => {
    const user = users.get(socket.id);
    const audio = data?.audio;

    if (!user?.peerId ||
        !rateLimit(socket.id, "voice", 5, 60000) ||
        typeof audio !== "string" ||
        !/^data:audio\/(webm|ogg|mp4|mpeg);base64,/.test(audio) ||
        audio.length > 650000) {

      socket.emit("voice-error", {
        message: "ভয়েস পাঠানো যায়নি।"
      });

      return;
    }

    io.to(user.peerId).emit("voice-message", { audio });
    socket.emit("voice-sent");
  });

  // IMAGE MESSAGE
  socket.on("image-message", data => {
    const user = users.get(socket.id);
    const image = data?.image;

    if (!user?.peerId ||
        !rateLimit(socket.id, "image", 5, 60000) ||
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

  // LEAVE CHAT
  socket.on("leave-chat", () => {
    removeFromWaiting(socket.id);
    endChat(socket.id);
  });

  // REPORT AND BLOCK
  socket.on("report-and-block", async data => {
    try {
      const user = users.get(socket.id);

      if (!user?.peerId) return;

      if (!rateLimit(socket.id, "report", 5, 3600000)) {
        socket.emit("chat-error", {
          message: "রিপোর্ট করার সীমা অতিক্রম হয়েছে।"
        });
        return;
      }

      const peerId = user.peerId;
      const peer = users.get(peerId);

      if (!peer) return;

      const reportId = crypto.randomBytes(16).toString("hex");

      const reason = clean(data?.reason || "অন্যান্য", 300);
      const details = clean(data?.details || "", 1000);

      await pool.query(
        `INSERT INTO reports
         (id, reporter, reported, reason, details)
         VALUES($1, $2, $3, $4, $5)`,
        [
          reportId,
          user.deviceId,
          peer.deviceId,
          reason,
          details
        ]
      );

      await pool.query(
        `INSERT INTO blocks(blocker, blocked)
         VALUES($1, $2)
         ON CONFLICT(blocker, blocked) DO NOTHING`,
        [user.deviceId, peer.deviceId]
      );

      if (!blocked.has(user.deviceId)) {
        blocked.set(user.deviceId, new Set());
      }

      blocked.get(user.deviceId).add(peer.deviceId);

      io.to(peerId).emit("partner-left");

      endChat(socket.id, false);

      socket.emit("report-success", {
        message: "রিপোর্ট ও ব্লক সফল হয়েছে।"
      });

    } catch (error) {
      console.error("Report Error:", error);

      socket.emit("chat-error", {
        message: "রিপোর্ট জমা দেওয়া যায়নি।"
      });
    }
  });

  // DISCONNECT
  socket.on("disconnect", () => {
    removeFromWaiting(socket.id);
    endChat(socket.id);

    users.delete(socket.id);

    for (const key of socketLimits.keys()) {
      if (key.startsWith(socket.id + ":")) {
        socketLimits.delete(key);
      }
    }

    broadcastOnline();
  });
});

// ================================
// START SERVER
// ================================

async function startServer() {
  try {
    await initDatabase();

    const result = await pool.query(
      "SELECT device_id FROM admin_blocks"
    );

    for (const row of result.rows) {
      adminBlocked.add(row.device_id);
    }

    server.listen(PORT, "0.0.0.0", () => {
      console.log("GhostTalK BD চলছে পোর্ট " + PORT);
      console.log("Advanced Admin System Ready");
      console.log("Security Database Connected");
    });

  } catch (error) {
    console.error("Server Startup Failed:", error);
    process.exit(1);
  }
}

startServer();

// Graceful shutdown
async function shutdown() {
  console.log("Server shutting down...");

  io.close();

  await pool.end();

  process.exit(0);
}

process.on("SIGTERM", shutdown);
process.on("SIGINT", shutdown);
