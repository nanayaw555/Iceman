const bcrypt = require("bcryptjs");
const crypto = require("crypto");
exports.hashPassword = password => bcrypt.hash(password, 12);
exports.checkPassword = (password, hash) => bcrypt.compare(password, hash);
exports.hashIp = ip => crypto.createHash("sha256").update(String(ip || "")).digest("hex");
exports.requireAuth = (req, res, next) => {
  if (!req.session.user) return res.status(401).json({ error: "Sign in required" });
  next();
};
exports.requireOwner = (req, res, next) => {
  if (!req.session.user || req.session.user.role !== "owner") return res.status(403).json({ error: "Owner access only" });
  next();
};
