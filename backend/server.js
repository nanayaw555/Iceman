
require("dotenv").config();

const express = require("express");
const session = require("express-session");
const Redis = require("ioredis");
const { RedisStore } = require("connect-redis");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const bcrypt = require("bcryptjs");
const path = require("path");

const db = require("./db");
const { requireAuth, requireOwner, hashIp } = require("./security");
const { notifyOwner } = require("../telegram-bot/notify");

const app = express();
const isProduction = process.env.NODE_ENV === "production";
const port = Number(process.env.PORT || 3000);

app.disable("x-powered-by");

if (isProduction) {
  app.set("trust proxy", 1);

  if (!process.env.SESSION_SECRET || process.env.SESSION_SECRET.length < 32) {
    throw new Error("SESSION_SECRET must be at least 32 characters in production.");
  }
}

app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: "1mb" }));
app.use(express.urlencoded({ extended: false, limit: "1mb" }));

// Redis sessions
let redis = null;

if (process.env.REDIS_URL) {
  redis = new Redis(process.env.REDIS_URL, {
    maxRetriesPerRequest: 3,
    enableReadyCheck: true,
    retryStrategy(times) {
      return Math.min(times * 500, 5000);
    }
  });

  redis.on("error", error => {
    console.error("Redis connection error:", error.message);
  });
} else if (isProduction) {
  console.warn("WARNING: REDIS_URL is missing. Express MemoryStore is not recommended for production.");
}

app.use(session({
  name: "iceman.sid",
  secret: process.env.SESSION_SECRET || "development-only-change-this-secret",
  resave: false,
  saveUninitialized: false,
  rolling: true,
  store: redis ? new RedisStore({ client: redis, prefix: "iceman:sess:" }) : undefined,
  cookie: {
    httpOnly: true,
    sameSite: "lax",
    secure: isProduction || process.env.COOKIE_SECURE === "true",
    maxAge: 1000 * 60 * 60 * 12
  }
}));

// Rate limiting
const generalLimiter = rateLimit({
  windowMs: 60 * 1000,
  limit: 120,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: "Too many requests. Please try again later." }
});

const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 10,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: "Too many sign-in attempts. Please try again later." }
});

app.use("/api/", generalLimiter);
app.use("/api/auth/login", authLimiter);
app.use("/api/auth/register", authLimiter);

// Async route handler
const asyncHandler = fn => (req, res, next) =>
  Promise.resolve(fn(req, res, next)).catch(next);

// Safe Telegram notifications
function sendNotification(message) {
  if (typeof notifyOwner !== "function") return;

  Promise.resolve()
    .then(() => notifyOwner(message))
    .catch(error => {
      console.error("Telegram notification failed:", error.message);
    });
}

const safeUser = user => ({
  id: user.id,
  email: user.email,
  displayName: user.display_name,
  role: user.role
});

function regenerateSession(req) {
  return new Promise((resolve, reject) => {
    req.session.regenerate(error => {
      if (error) return reject(error);
      resolve();
    });
  });
}

function saveSession(req) {
  return new Promise((resolve, reject) => {
    req.session.save(error => {
      if (error) return reject(error);
      resolve();
    });
  });
}

function destroySession(req) {
  return new Promise((resolve, reject) => {
    req.session.destroy(error => {
      if (error) return reject(error);
      resolve();
    });
  });
}

// Frontend
app.use(express.static(path.join(__dirname, "..", "frontend")));

// ========================================
// AUTHENTICATION
// ========================================

app.post("/api/auth/register", asyncHandler(async (req, res) => {
  const { email, password, displayName } = req.body || {};

  if (
    typeof email !== "string" ||
    !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email.trim()) ||
    typeof password !== "string" ||
    password.length < 10 ||
    typeof displayName !== "string" ||
    !displayName.trim()
  ) {
    return res.status(400).json({
      error: "Enter a valid email, display name and password of at least 10 characters."
    });
  }

  const normalizedEmail = email.trim().toLowerCase();
  const cleanName = displayName.trim().slice(0, 60);

  const hash = await bcrypt.hash(password, 12);

  let result;

  try {
    result = await db.query(
      `INSERT INTO users(email, password_hash, display_name)
       VALUES($1, $2, $3)
       RETURNING *`,
      [normalizedEmail, hash, cleanName]
    );
  } catch (error) {
    if (error.code === "23505") {
      return res.status(409).json({
        error: "An account with this email already exists."
      });
    }
    throw error;
  }

  const user = safeUser(result.rows[0]);

  await regenerateSession(req);
  req.session.user = user;
  await saveSession(req);

  sendNotification("New customer registered: " + normalizedEmail);

  res.status(201).json({ user });
}));

app.post("/api/auth/login", asyncHandler(async (req, res) => {
  const { email, password } = req.body || {};

  if (
    typeof email !== "string" ||
    typeof password !== "string" ||
    !email.trim() ||
    !password
  ) {
    return res.status(400).json({
      error: "Email and password are required."
    });
  }

  const result = await db.query(
    "SELECT * FROM users WHERE email=$1",
    [email.trim().toLowerCase()]
  );

  const user = result.rows[0];

  if (
    !user ||
    user.is_banned ||
    !(await bcrypt.compare(password, user.password_hash))
  ) {
    return res.status(401).json({
      error: "Invalid sign-in details."
    });
  }

  await regenerateSession(req);

  req.session.user = safeUser(user);
  await saveSession(req);

  await db.query(
    `INSERT INTO login_events(user_id, event, ip_hash)
     VALUES($1, 'login', $2)`,
    [user.id, hashIp(req.ip)]
  );

  sendNotification("Customer login: " + user.email);

  res.json({ user: req.session.user });
}));

app.post("/api/auth/logout", requireAuth, asyncHandler(async (req, res) => {
  const user = req.session.user;

  await db.query(
    `INSERT INTO login_events(user_id, event, ip_hash)
     VALUES($1, 'logout', $2)`,
    [user.id, hashIp(req.ip)]
  );

  sendNotification("Customer logout: " + user.email);

  await destroySession(req);

  res.clearCookie("iceman.sid", {
    httpOnly: true,
    sameSite: "lax",
    secure: isProduction || process.env.COOKIE_SECURE === "true"
  });

  res.json({ ok: true });
}));

app.get("/api/me", (req, res) => {
  res.json({ user: req.session.user || null });
}));

// ========================================
// CUSTOMER LISTINGS
// ========================================

app.get("/api/listings", asyncHandler(async (req, res) => {
  const result = await db.query(
    `SELECT
       l.id,
       l.title,
       l.description,
       l.team_strength,
       l.price_ghs,
       l.image_url,
       l.created_at,
       u.display_name AS seller
     FROM listings l
     LEFT JOIN users u ON u.id = l.seller_id
     WHERE l.status = 'approved'
     ORDER BY l.created_at DESC
     LIMIT 100`
  );

  res.json({ listings: result.rows });
}));

app.post("/api/listings", requireAuth, asyncHandler(async (req, res) => {
  const { title, description, teamStrength, price } = req.body || {};
  const amount = Number(price);

  if (
    typeof title !== "string" ||
    !title.trim() ||
    typeof description !== "string" ||
    !description.trim() ||
    !Number.isFinite(amount) ||
    amount <= 0
  ) {
    return res.status(400).json({
      error: "Provide a title, description and positive price in GHS."
    });
  }

  const strength = teamStrength === undefined || teamStrength === null || teamStrength === ""
    ? null
    : Number(teamStrength);

  if (strength !== null && (!Number.isFinite(strength) || strength < 0)) {
    return res.status(400).json({ error: "Invalid team strength." });
  }

  const result = await db.query(
    `INSERT INTO listings(
       seller_id, title, description, team_strength, price_ghs
     )
     VALUES($1, $2, $3, $4, $5)
     RETURNING id, status`,
    [
      req.session.user.id,
      title.trim().slice(0, 100),
      description.trim().slice(0, 3000),
      strength,
      amount
    ]
  );

  sendNotification("New account listing awaiting review: " + title);

  res.status(201).json({
    listing: result.rows[0],
    message: "Submitted for owner approval."
  });
}));

app.get("/api/my/listings", requireAuth, asyncHandler(async (req, res) => {
  const result = await db.query(
    "SELECT * FROM listings WHERE seller_id=$1 ORDER BY created_at DESC",
    [req.session.user.id]
  );

  res.json({ listings: result.rows });
}));

// ========================================
// PUBLIC WEBSITE CONTENT
// ========================================

app.get("/api/weekend-players", asyncHandler(async (req, res) => {
  const result = await db.query(
    `SELECT * FROM weekend_players
     WHERE status='published'
     ORDER BY created_at DESC
     LIMIT 30`
  );

  res.json({ players: result.rows });
}));

app.get("/api/announcements", asyncHandler(async (req, res) => {
  const result = await db.query(
    `SELECT id, title, body, published_at
     FROM announcements
     WHERE status='published'
     ORDER BY published_at DESC
     LIMIT 20`
  );

  res.json({ announcements: result.rows });
}));

// ========================================
// ADMIN OVERVIEW
// ========================================

app.get("/api/admin/overview", requireOwner, asyncHandler(async (req, res) => {
  const [users, listings, orders, pending] = await Promise.all([
    db.query("SELECT COUNT(*)::int AS count FROM users"),
    db.query("SELECT COUNT(*)::int AS count FROM listings WHERE status='approved'"),
    db.query("SELECT COUNT(*)::int AS count FROM orders"),
    db.query("SELECT COUNT(*)::int AS count FROM listings WHERE status='pending'")
  ]);

  res.json({
    users: users.rows[0].count,
    listings: listings.rows[0].count,
    orders: orders.rows[0].count,
    pendingListings: pending.rows[0].count
  });
}));

// ========================================
// ADMIN LISTINGS
// ========================================

app.get("/api/admin/listings", requireOwner, asyncHandler(async (req, res) => {
  const result = await db.query(
    `SELECT l.*, u.email AS seller_email
     FROM listings l
     LEFT JOIN users u ON u.id=l.seller_id
     ORDER BY l.created_at DESC
     LIMIT 200`
  );

  res.json({ listings: result.rows });
}));

app.patch("/api/admin/listings/:id", requireOwner, asyncHandler(async (req, res) => {
  const { status } = req.body || {};

  if (!["approved", "rejected", "sold", "withdrawn"].includes(status)) {
    return res.status(400).json({ error: "Invalid listing status." });
  }

  const result = await db.query(
    `UPDATE listings
     SET status=$1, updated_at=NOW()
     WHERE id=$2
     RETURNING *`,
    [status, req.params.id]
  );

  if (!result.rowCount) {
    return res.status(404).json({ error: "Listing not found." });
  }

  await db.query(
    `INSERT INTO audit_logs(actor_id, action, details)
     VALUES($1, $2, $3)`,
    [
      req.session.user.id,
      "listing_status_change",
      JSON.stringify({ id: req.params.id, status })
    ]
  );

  res.json({ listing: result.rows[0] });
}));

app.post("/api/admin/listings", requireOwner, asyncHandler(async (req, res) => {
  const { title, description, teamStrength, price, imageUrl } = req.body || {};
  const amount = Number(price);

  if (
    typeof title !== "string" ||
    !title.trim() ||
    typeof description !== "string" ||
    !description.trim() ||
    !Number.isFinite(amount) ||
    amount <= 0
  ) {
    return res.status(400).json({
      error: "Title, description and positive GHS price are required."
    });
  }

  const strength = teamStrength === undefined || teamStrength === null || teamStrength === ""
    ? null
    : Number(teamStrength);

  if (strength !== null && (!Number.isFinite(strength) || strength < 0)) {
    return res.status(400).json({ error: "Invalid team strength." });
  }

  const result = await db.query(
    `INSERT INTO listings(
       seller_id, title, description, team_strength,
       price_ghs, image_url, status
     )
     VALUES(NULL, $1, $2, $3, $4, $5, 'approved')
     RETURNING *`,
    [
      title.trim().slice(0, 100),
      description.trim().slice(0, 3000),
      strength,
      amount,
      imageUrl || null
    ]
  );

  await db.query(
    `INSERT INTO audit_logs(actor_id, action, details)
     VALUES($1, $2, $3)`,
    [
      req.session.user.id,
      "owner_listing_created",
      JSON.stringify({ listingId: result.rows[0].id })
    ]
  );

  res.status(201).json({ listing: result.rows[0] });
}));

// ========================================
// ADMIN WEEKEND PLAYERS
// ========================================

app.get("/api/admin/players", requireOwner, asyncHandler(async (req, res) => {
  const result = await db.query(
    "SELECT * FROM weekend_players ORDER BY created_at DESC LIMIT 200"
  );

  res.json({ players: result.rows });
}));

app.post("/api/admin/players", requireOwner, asyncHandler(async (req, res) => {
  const {
    playerName,
    position,
    rating,
    imageUrl,
    description,
    startsAt,
    endsAt
  } = req.body || {};

  if (typeof playerName !== "string" || !playerName.trim()) {
    return res.status(400).json({ error: "Player name required." });
  }

  const result = await db.query(
    `INSERT INTO weekend_players(
       player_name, position, rating, image_url,
       description, starts_at, ends_at, status
     )
     VALUES($1, $2, $3, $4, $5, $6, $7, 'published')
     RETURNING *`,
    [
      playerName.trim().slice(0, 100),
      position || null,
      rating || null,
      imageUrl || null,
      description || null,
      startsAt || null,
      endsAt || null
    ]
  );

  sendNotification("Weekend Player published: " + playerName);

  res.status(201).json({ player: result.rows[0] });
}));

app.patch("/api/admin/players/:id", requireOwner, asyncHandler(async (req, res) => {
  const { status } = req.body || {};

  if (!["draft", "published", "archived"].includes(status)) {
    return res.status(400).json({ error: "Invalid player status." });
  }

  const result = await db.query(
    "UPDATE weekend_players SET status=$1 WHERE id=$2 RETURNING *",
    [status, req.params.id]
  );

  if (!result.rowCount) {
    return res.status(404).json({ error: "Player not found." });
  }

  res.json({ player: result.rows[0] });
}));

// ========================================
// ADMIN ANNOUNCEMENTS
// ========================================

app.get("/api/admin/announcements", requireOwner, asyncHandler(async (req, res) => {
  const result = await db.query(
    "SELECT * FROM announcements ORDER BY created_at DESC LIMIT 200"
  );

  res.json({ announcements: result.rows });
}));

app.post("/api/admin/announcements", requireOwner, asyncHandler(async (req, res) => {
  const { title, body, status = "draft" } = req.body || {};

  if (
    typeof title !== "string" ||
    !title.trim() ||
    typeof body !== "string" ||
    !body.trim() ||
    !["draft", "published"].includes(status)
  ) {
    return res.status(400).json({
      error: "Title, body and valid status required."
    });
  }

  const result = await db.query(
    `INSERT INTO announcements(title, body, status, published_at)
     VALUES($1, $2, $3,
       CASE WHEN $3='published' THEN NOW() ELSE NULL END
     )
     RETURNING *`,
    [title.trim(), body.trim(), status]
  );

  if (status === "published") {
    sendNotification("Website announcement published: " + title);
  }

  res.status(201).json({ announcement: result.rows[0] });
}));

// ========================================
// ADMIN USERS
// ========================================

app.get("/api/admin/users", requireOwner, asyncHandler(async (req, res) => {
  const result = await db.query(
    `SELECT id, email, display_name, role, is_banned, created_at
     FROM users
     ORDER BY created_at DESC
     LIMIT 200`
  );

  res.json({ users: result.rows });
}));

app.patch("/api/admin/users/:id", requireOwner, asyncHandler(async (req, res) => {
  const { isBanned } = req.body || {};

  if (typeof isBanned !== "boolean") {
    return res.status(400).json({
      error: "isBanned must be true or false."
    });
  }

  if (String(req.params.id) === String(req.session.user.id)) {
    return res.status(400).json({
      error: "You cannot ban your own owner account."
    });
  }

  const result = await db.query(
    `UPDATE users
     SET is_banned=$1
     WHERE id=$2 AND role='customer'
     RETURNING id, email, is_banned`,
    [isBanned, req.params.id]
  );

  if (!result.rowCount) {
    return res.status(404).json({ error: "Customer not found." });
  }

  await db.query(
    `INSERT INTO audit_logs(actor_id, action, details)
     VALUES($1, $2, $3)`,
    [
      req.session.user.id,
      "customer_ban_change",
      JSON.stringify({ userId: req.params.id, isBanned })
    ]
  );

  res.json({ user: result.rows[0] });
}));

// ========================================
// ADMIN ORDERS
// ========================================

app.get("/api/admin/orders", requireOwner, asyncHandler(async (req, res) => {
  const result = await db.query(
    `SELECT
       o.*,
       u.email AS buyer_email,
       l.title AS listing_title
     FROM orders o
     JOIN users u ON u.id=o.buyer_id
     JOIN listings l ON l.id=o.listing_id
     ORDER BY o.created_at DESC
     LIMIT 200`
  );

  res.json({ orders: result.rows });
}));

app.patch("/api/admin/orders/:id", requireOwner, asyncHandler(async (req, res) => {
  const { paymentStatus, orderStatus } = req.body || {};

  const allowedPayment = [
    "awaiting_payment",
    "submitted",
    "verified",
    "rejected"
  ];

  const allowedOrder = [
    "pending",
    "processing",
    "completed",
    "cancelled",
    "disputed"
  ];

  if (
    (paymentStatus && !allowedPayment.includes(paymentStatus)) ||
    (orderStatus && !allowedOrder.includes(orderStatus)) ||
    (!paymentStatus && !orderStatus)
  ) {
    return res.status(400).json({ error: "Invalid order update." });
  }

  const result = await db.query(
    `UPDATE orders
     SET payment_status=COALESCE($1, payment_status),
         order_status=COALESCE($2, order_status)
     WHERE id=$3
     RETURNING *`,
    [paymentStatus || null, orderStatus || null, req.params.id]
  );

  if (!result.rowCount) {
    return res.status(404).json({ error: "Order not found." });
  }

  await db.query(
    `INSERT INTO audit_logs(actor_id, action, details)
     VALUES($1, $2, $3)`,
    [
      req.session.user.id,
      "order_updated",
      JSON.stringify({
        orderId: req.params.id,
        paymentStatus,
        orderStatus
      })
    ]
  );

  res.json({ order: result.rows[0] });
}));

// ========================================
// ADMIN ACTIVITY AND AUDIT
// ========================================

app.get("/api/admin/activity", requireOwner, asyncHandler(async (req, res) => {
  const result = await db.query(
    `SELECT e.event, e.created_at, u.email
     FROM login_events e
     JOIN users u ON u.id=e.user_id
     ORDER BY e.created_at DESC
     LIMIT 100`
  );

  res.json({ events: result.rows });
}));

app.get("/api/admin/audit", requireOwner, asyncHandler(async (req, res) => {
  const result = await db.query(
    `SELECT a.*, u.email AS actor_email
     FROM audit_logs a
     LEFT JOIN users u ON u.id=a.actor_id
     ORDER BY a.created_at DESC
     LIMIT 200`
  );

  res.json({ logs: result.rows });
}));

// ========================================
// HEALTH CHECK
// ========================================

app.get("/health", asyncHandler(async (req, res) => {
  await db.query("SELECT 1");

  res.json({
    status: "ok",
    database: "connected",
    redis: redis ? redis.status : "not_configured",
    telegram: Boolean(process.env.TELEGRAM_BOT_TOKEN)
  });
}));

// Unknown API routes should return JSON
app.use("/api", (req, res) => {
  res.status(404).json({ error: "API endpoint not found." });
});

// Frontend fallback
app.get("*", (req, res, next) => {
  res.sendFile(
    path.join(__dirname, "..", "frontend", "index.html"),
    error => {
      if (error) next(error);
    }
  );
});

// ========================================
// CENTRAL ERROR HANDLER
// ========================================

app.use((error, req, res, next) => {
  console.error("Server error:", error);

  if (res.headersSent) {
    return next(error);
  }

  res.status(error.status || 500).json({
    error: isProduction
      ? "An internal server error occurred."
      : error.message
  });
});

// ========================================
// START SERVER AND TELEGRAM BOT
// ========================================

const server = app.listen(port, "0.0.0.0", () => {
  console.log(`ICEMAN EFOOTBALL STORE listening on port ${port}`);

  try {
    require("../telegram-bot/bot");
    console.log("Telegram bot module loaded.");
  } catch (error) {
    console.error("Telegram bot failed to load:", error.message);
  }
});

// Graceful shutdown
async function shutdown(signal) {
  console.log(`${signal} received. Shutting down...`);

  server.close(async () => {
    try {
      if (redis) {
        await redis.quit();
      }

      if (typeof db.end === "function") {
        await db.end();
      }

      console.log("Server shutdown complete.");
      process.exit(0);
    } catch (error) {
      console.error("Shutdown error:", error);
      process.exit(1);
    }
  });

  setTimeout(() => {
    console.error("Forced shutdown.");
    process.exit(1);
  }, 10000).unref();
}

process.on("SIGTERM", () => shutdown("SIGTERM"));
process.on("SIGINT", () => shutdown("SIGINT"));

module.exports = app;
