require("dotenv").config();
const express = require("express");
const session = require("express-session");
const Redis = require("ioredis");
const RedisStore = require("connect-redis").default;
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const bcrypt = require("bcryptjs");
const path = require("path");
const db = require("./db");
const { requireAuth, requireOwner, hashIp } = require("./security");
const { notifyOwner } = require("../telegram-bot/notify");

const app = express();
app.disable("x-powered-by");
app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: "1mb" }));
app.use(express.urlencoded({ extended: false }));
const redis = process.env.REDIS_URL ? new Redis(process.env.REDIS_URL) : null;
app.use(session({
  name: "iceman.sid",
  secret: process.env.SESSION_SECRET || "development-only-change-me",
  resave: false, saveUninitialized: false,
  store: redis ? new RedisStore({ client: redis }) : undefined,
  cookie: { httpOnly: true, sameSite: "lax", secure: process.env.COOKIE_SECURE === "true", maxAge: 1000 * 60 * 60 * 12 }
}));
app.use("/api/", rateLimit({ windowMs: 60_000, limit: 120, standardHeaders: true, legacyHeaders: false }));

app.use(express.static(path.join(__dirname, "..", "frontend")));
const safeUser = u => ({ id: u.id, email: u.email, displayName: u.display_name, role: u.role });

app.post("/api/auth/register", async (req, res) => {
  try {
    const { email, password, displayName } = req.body || {};
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email || "") || !password || password.length < 10 || !displayName) {
      return res.status(400).json({ error: "Enter a valid email, display name and password of at least 10 characters." });
    }
    const hash = await bcrypt.hash(password, 12);
    const result = await db.query(
      "INSERT INTO users(email,password_hash,display_name) VALUES($1,$2,$3) RETURNING *",
      [email.toLowerCase(), hash, String(displayName).slice(0,60)]
    );
    req.session.user = safeUser(result.rows[0]);
    notifyOwner("New customer registered: " + email).catch(() => {});
    res.status(201).json({ user: req.session.user });
  } catch (e) { res.status(409).json({ error: "Account could not be created. Email may already be registered." }); }
});

app.post("/api/auth/login", async (req, res) => {
  const { email, password } = req.body || {};
  const result = await db.query("SELECT * FROM users WHERE email=$1", [(email || "").toLowerCase()]);
  const user = result.rows[0];
  if (!user || user.is_banned || !(await bcrypt.compare(password || "", user.password_hash))) {
    return res.status(401).json({ error: "Invalid sign-in details." });
  }
  req.session.user = safeUser(user);
  await db.query("INSERT INTO login_events(user_id,event,ip_hash) VALUES($1,'login',$2)", [user.id, hashIp(req.ip)]);
  notifyOwner("Customer login: " + user.email).catch(() => {});
  res.json({ user: req.session.user });
});
app.post("/api/auth/logout", requireAuth, async (req, res) => {
  const user = req.session.user;
  await db.query("INSERT INTO login_events(user_id,event,ip_hash) VALUES($1,'logout',$2)", [user.id, hashIp(req.ip)]);
  notifyOwner("Customer logout: " + user.email).catch(() => {});
  req.session.destroy(() => res.json({ ok: true }));
});
app.get("/api/me", (req,res) => res.json({ user: req.session.user || null }));

app.get("/api/listings", async (req,res) => {
  const result = await db.query(
    "SELECT l.id,l.title,l.description,l.team_strength,l.price_ghs,l.image_url,l.created_at,u.display_name AS seller FROM listings l LEFT JOIN users u ON u.id=l.seller_id WHERE l.status='approved' ORDER BY l.created_at DESC LIMIT 100"
  );
  res.json({ listings: result.rows });
});
app.post("/api/listings", requireAuth, async (req,res) => {
  const { title, description, teamStrength, price } = req.body || {};
  const amount = Number(price);
  if (!title || !description || !Number.isFinite(amount) || amount <= 0) return res.status(400).json({error:"Provide a title, description and positive price in GHS."});
  const result = await db.query(
    "INSERT INTO listings(seller_id,title,description,team_strength,price_ghs) VALUES($1,$2,$3,$4,$5) RETURNING id,status",
    [req.session.user.id, String(title).slice(0,100), String(description).slice(0,3000), teamStrength ? Number(teamStrength) : null, amount]
  );
  notifyOwner("New account listing awaiting review: " + title).catch(() => {});
  res.status(201).json({ listing: result.rows[0], message: "Submitted for owner approval." });
});
app.get("/api/my/listings", requireAuth, async (req,res) => {
  const r = await db.query("SELECT * FROM listings WHERE seller_id=$1 ORDER BY created_at DESC", [req.session.user.id]);
  res.json({ listings: r.rows });
});
app.get("/api/weekend-players", async (req,res) => {
  const r = await db.query("SELECT * FROM weekend_players WHERE status='published' ORDER BY created_at DESC LIMIT 30");
  res.json({ players: r.rows });
});
app.get("/api/announcements", async (req,res) => {
  const r = await db.query("SELECT id,title,body,published_at FROM announcements WHERE status='published' ORDER BY published_at DESC LIMIT 20");
  res.json({ announcements: r.rows });
});

app.get("/api/admin/overview", requireOwner, async (req,res) => {
  const [users,listings,orders,pending] = await Promise.all([
    db.query("SELECT COUNT(*)::int AS count FROM users"),
    db.query("SELECT COUNT(*)::int AS count FROM listings WHERE status='approved'"),
    db.query("SELECT COUNT(*)::int AS count FROM orders"),
    db.query("SELECT COUNT(*)::int AS count FROM listings WHERE status='pending'")
  ]);
  res.json({ users:users.rows[0].count, listings:listings.rows[0].count, orders:orders.rows[0].count, pendingListings:pending.rows[0].count });
});
app.get("/api/admin/listings", requireOwner, async (req,res) => {
  const r = await db.query("SELECT l.*,u.email AS seller_email FROM listings l LEFT JOIN users u ON u.id=l.seller_id ORDER BY l.created_at DESC LIMIT 200");
  res.json({ listings:r.rows });
});
app.patch("/api/admin/listings/:id", requireOwner, async (req,res) => {
  const status = req.body.status;
  if (!["approved","rejected","sold","withdrawn"].includes(status)) return res.status(400).json({error:"Invalid listing status"});
  const r = await db.query("UPDATE listings SET status=$1,updated_at=NOW() WHERE id=$2 RETURNING *",[status,req.params.id]);
  if (!r.rowCount) return res.status(404).json({error:"Listing not found"});
  await db.query("INSERT INTO audit_logs(actor_id,action,details) VALUES($1,$2,$3)",[req.session.user.id,"listing_status_change",JSON.stringify({id:req.params.id,status})]);
  res.json({ listing:r.rows[0] });
});
app.post("/api/admin/players", requireOwner, async (req,res) => {
  const {playerName,position,rating,imageUrl,description,startsAt,endsAt} = req.body || {};
  if (!playerName) return res.status(400).json({error:"Player name required"});
  const r = await db.query(
    "INSERT INTO weekend_players(player_name,position,rating,image_url,description,starts_at,ends_at,status) VALUES($1,$2,$3,$4,$5,$6,$7,'published') RETURNING *",
    [playerName,position||null,rating||null,imageUrl||null,description||null,startsAt||null,endsAt||null]
  );
  notifyOwner("Weekend Player published: " + playerName).catch(()=>{});
  res.status(201).json({player:r.rows[0]});
});
app.post("/api/admin/announcements", requireOwner, async (req,res) => {
  const {title,body,status="draft"} = req.body || {};
  if (!title || !body || !["draft","published"].includes(status)) return res.status(400).json({error:"Title, body and valid status required"});
  const r = await db.query("INSERT INTO announcements(title,body,status,published_at) VALUES($1,$2,$3,CASE WHEN $3='published' THEN NOW() ELSE NULL END) RETURNING *",[title,body,status]);
  if (status === "published") notifyOwner("Website announcement published: " + title).catch(()=>{});
  res.status(201).json({announcement:r.rows[0]});
});
app.get("/api/admin/activity", requireOwner, async (req,res) => {
  const r = await db.query("SELECT e.event,e.created_at,u.email FROM login_events e JOIN users u ON u.id=e.user_id ORDER BY e.created_at DESC LIMIT 100");
  res.json({events:r.rows});
});


app.get("/api/admin/users", requireOwner, async (req,res) => {
  const r = await db.query("SELECT id,email,display_name,role,is_banned,created_at FROM users ORDER BY created_at DESC LIMIT 200");
  res.json({users:r.rows});
});
app.patch("/api/admin/users/:id", requireOwner, async (req,res) => {
  const banned = req.body.isBanned;
  if (typeof banned !== "boolean") return res.status(400).json({error:"isBanned must be true or false"});
  if (String(req.params.id) === String(req.session.user.id)) return res.status(400).json({error:"You cannot ban your own owner account."});
  const r = await db.query("UPDATE users SET is_banned=$1 WHERE id=$2 AND role='customer' RETURNING id,email,is_banned",[banned,req.params.id]);
  if (!r.rowCount) return res.status(404).json({error:"Customer not found"});
  await db.query("INSERT INTO audit_logs(actor_id,action,details) VALUES($1,$2,$3)",[req.session.user.id,"customer_ban_change",JSON.stringify({userId:req.params.id,isBanned:banned})]);
  res.json({user:r.rows[0]});
});
app.post("/api/admin/listings", requireOwner, async (req,res) => {
  const {title,description,teamStrength,price,imageUrl} = req.body || {};
  const amount = Number(price);
  if (!title || !description || !Number.isFinite(amount) || amount <= 0) return res.status(400).json({error:"Title, description and positive GHS price are required."});
  const r = await db.query(
    "INSERT INTO listings(seller_id,title,description,team_strength,price_ghs,image_url,status) VALUES(NULL,$1,$2,$3,$4,$5,'approved') RETURNING *",
    [String(title).slice(0,100),String(description).slice(0,3000),teamStrength?Number(teamStrength):null,amount,imageUrl||null]
  );
  await db.query("INSERT INTO audit_logs(actor_id,action,details) VALUES($1,$2,$3)",[req.session.user.id,"owner_listing_created",JSON.stringify({listingId:r.rows[0].id})]);
  res.status(201).json({listing:r.rows[0]});
});
app.get("/api/admin/orders", requireOwner, async (req,res) => {
  const r = await db.query("SELECT o.*,u.email AS buyer_email,l.title AS listing_title FROM orders o JOIN users u ON u.id=o.buyer_id JOIN listings l ON l.id=o.listing_id ORDER BY o.created_at DESC LIMIT 200");
  res.json({orders:r.rows});
});
app.patch("/api/admin/orders/:id", requireOwner, async (req,res) => {
  const {paymentStatus,orderStatus} = req.body || {};
  const allowedPayment = ["awaiting_payment","submitted","verified","rejected"];
  const allowedOrder = ["pending","processing","completed","cancelled","disputed"];
  if ((paymentStatus && !allowedPayment.includes(paymentStatus)) || (orderStatus && !allowedOrder.includes(orderStatus)) || (!paymentStatus && !orderStatus)) return res.status(400).json({error:"Invalid order update"});
  const r = await db.query(
    "UPDATE orders SET payment_status=COALESCE($1,payment_status),order_status=COALESCE($2,order_status) WHERE id=$3 RETURNING *",
    [paymentStatus||null,orderStatus||null,req.params.id]
  );
  if (!r.rowCount) return res.status(404).json({error:"Order not found"});
  await db.query("INSERT INTO audit_logs(actor_id,action,details) VALUES($1,$2,$3)",[req.session.user.id,"order_updated",JSON.stringify({orderId:req.params.id,paymentStatus,orderStatus})]);
  res.json({order:r.rows[0]});
});
app.get("/api/admin/players", requireOwner, async (req,res) => {
  const r = await db.query("SELECT * FROM weekend_players ORDER BY created_at DESC LIMIT 200");
  res.json({players:r.rows});
});
app.patch("/api/admin/players/:id", requireOwner, async (req,res) => {
  const {status} = req.body || {};
  if (!["draft","published","archived"].includes(status)) return res.status(400).json({error:"Invalid player status"});
  const r = await db.query("UPDATE weekend_players SET status=$1 WHERE id=$2 RETURNING *",[status,req.params.id]);
  if (!r.rowCount) return res.status(404).json({error:"Player not found"});
  res.json({player:r.rows[0]});
});
app.get("/api/admin/announcements", requireOwner, async (req,res) => {
  const r = await db.query("SELECT * FROM announcements ORDER BY created_at DESC LIMIT 200");
  res.json({announcements:r.rows});
});
app.get("/api/admin/audit", requireOwner, async (req,res) => {
  const r = await db.query("SELECT a.*,u.email AS actor_email FROM audit_logs a LEFT JOIN users u ON u.id=a.actor_id ORDER BY a.created_at DESC LIMIT 200");
  res.json({logs:r.rows});
});

app.get("/health", async (req,res) => {
  try { await db.query("SELECT 1"); res.json({status:"ok",database:"connected",telegram:!!process.env.TELEGRAM_BOT_TOKEN}); }
  catch { res.status(503).json({status:"degraded",database:"unavailable"}); }
});
app.get("*", (req,res) => res.sendFile(path.join(__dirname,"..","frontend","index.html")));

const port = Number(process.env.PORT || 3000);
app.listen(port, () => console.log(`ICEMAN EFOOTBALL STORE listening on ${port}`));
require("../telegram-bot/bot");
