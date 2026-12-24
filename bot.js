const { Telegraf, Markup } = require("telegraf");
const bcrypt = require("bcryptjs");
const db = require("../backend/db");

if (process.env.TELEGRAM_BOT_TOKEN) {
  const bot = new Telegraf(process.env.TELEGRAM_BOT_TOKEN);
  const ownerId = String(process.env.OWNER_TELEGRAM_ID || "");
  const sessions = new Map();
  const isOwner = ctx => ownerId && String(ctx.from?.id) === ownerId;
  const authorized = ctx => isOwner(ctx) && sessions.get(String(ctx.from.id))?.expires > Date.now();

  bot.start(ctx => {
    if (!isOwner(ctx)) return ctx.reply("This bot is private. Access is restricted.");
    sessions.delete(String(ctx.from.id));
    return ctx.reply("❄️ ICEMAN BOT\nEnter your owner password using /login YOUR_PASSWORD");
  });
  bot.command("login", async ctx => {
    if (!isOwner(ctx)) return ctx.reply("Access denied.");
    const password = ctx.message.text.split(" ").slice(1).join(" ");
    if (!password || !process.env.OWNER_PASSWORD) return ctx.reply("Usage: /login YOUR_PASSWORD");
    const hash = await db.query("SELECT password_hash FROM users WHERE role='owner' ORDER BY id LIMIT 1");
    if (!hash.rowCount || !(await bcrypt.compare(password, hash.rows[0].password_hash))) return ctx.reply("Incorrect password.");
    sessions.set(String(ctx.from.id), {expires:Date.now()+30*60*1000});
    return ctx.reply("Owner session active for 30 minutes.", Markup.inlineKeyboard([[Markup.button.callback("Dashboard status","status")]]));
  });
  bot.command("logout", ctx => { sessions.delete(String(ctx.from.id)); return ctx.reply("Logged out."); });
  bot.command("help", ctx => ctx.reply("Commands: /start /login /logout /help /status /pending /approve_ID /reject_ID /publish"));
  bot.command("status", ctx => authorized(ctx) ? ctx.reply("ICEMAN BOT is connected. Use /pending to review listings.") : ctx.reply("Owner login required."));
  bot.command("pending", async ctx => {
    if (!authorized(ctx)) return ctx.reply("Owner login required.");
    const r = await db.query("SELECT id,title,price_ghs FROM listings WHERE status='pending' ORDER BY created_at DESC LIMIT 20");
    if (!r.rowCount) return ctx.reply("No pending listings.");
    return ctx.reply(r.rows.map(x=>`#${x.id} ${x.title} — GHS ${x.price_ghs}\n/approve_${x.id}  /reject_${x.id}`).join("\n\n"));
  });
  bot.hears(/^\/approve_(\d+)$/, async ctx => {
    if (!authorized(ctx)) return ctx.reply("Owner login required.");
    const r = await db.query("UPDATE listings SET status='approved',updated_at=NOW() WHERE id=$1 AND status='pending' RETURNING id",[ctx.match[1]]);
    return ctx.reply(r.rowCount ? `Listing #${r.rows[0].id} approved.` : "Pending listing not found.");
  });
  bot.hears(/^\/reject_(\d+)$/, async ctx => {
    if (!authorized(ctx)) return ctx.reply("Owner login required.");
    const r = await db.query("UPDATE listings SET status='rejected',updated_at=NOW() WHERE id=$1 AND status='pending' RETURNING id",[ctx.match[1]]);
    return ctx.reply(r.rowCount ? `Listing #${r.rows[0].id} rejected.` : "Pending listing not found.");
  });
  bot.catch(err => console.error("Telegram bot error:", err.message));
  bot.launch().then(()=>console.log("ICEMAN BOT polling started")).catch(err=>console.error("Telegram bot failed:",err.message));
  process.once("SIGINT",()=>bot.stop("SIGINT"));
  process.once("SIGTERM",()=>bot.stop("SIGTERM"));
}
