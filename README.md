# ❄️ ICEMAN EFOOTBALL STORE

A single-server Node.js starter project for an eFootball-inspired account marketplace, private owner dashboard API, PostgreSQL database, Redis sessions and Telegram owner bot.

## Included in this starter
- One-page storefront (`frontend/index.html`) with embedded CSS and JavaScript.
- Customer registration, sign-in and logout.
- Public approved-listing catalogue.
- Customer listing submission with owner approval workflow.
- Weekend Players and published announcements API.
- Owner-only API endpoints for overview, listing moderation, player publishing and announcements.
- PostgreSQL schema, Redis-backed sessions (when Redis is configured), audit log and login/logout events.
- Private Telegram bot with owner Telegram ID allowlist, password login, session expiry, pending-listing review and owner notifications.
- Docker Compose for one host running app, PostgreSQL and Redis.

## Important scope
This is a functional foundation, not a finished commercial marketplace. It does not yet implement checkout/order fulfilment, file uploads, auction bidding, live trade negotiation, customer reviews, full admin graphical interface, 150 bot commands, automated MoMo verification, or production monitoring/backup automation. The dashboard/admin APIs are protected but the complete Admin HQ user interface is a next implementation stage. Do not advertise unfinished features as live.

Game account transfers may be restricted by the game publisher's terms. Check current applicable rules before operating this marketplace. Never ask sellers for passwords, OTPs, recovery codes or other account credentials.

## Requirements
- Node.js 20+
- PostgreSQL 16+
- Redis 7+
- A Telegram bot token from BotFather (optional until bot use)

## Setup
1. Copy `.env.example` to `.env`.
2. Set a strong random `SESSION_SECRET`, `DATABASE_URL`, `REDIS_URL`, `OWNER_EMAIL`, `OWNER_PASSWORD` and `OWNER_TELEGRAM_ID`.
3. Set `COOKIE_SECURE=false` only for local HTTP development. Use HTTPS and `COOKIE_SECURE=true` in production.
4. Set a new Telegram bot token and `TELEGRAM_OWNER_CHAT_ID` if using Telegram.
5. Install packages: `npm install`.
6. Create the PostgreSQL database and user, then run `npm run db:migrate`.
7. Start: `npm start`.
8. Visit `http://localhost:3000`.

## Docker single-host deployment
Set `POSTGRES_PASSWORD` in the shell or deployment environment, update `.env` with a matching database URL, then run:
`docker compose up -d --build`

For production, configure a reverse proxy with HTTPS, firewall the database and Redis ports, schedule encrypted off-server backups, monitor disk usage, and rotate secrets if they are exposed. Never commit `.env` or bot tokens to GitHub.

## Owner Telegram commands currently implemented
`/start`, `/login`, `/logout`, `/help`, `/status`, `/pending`, `/approve_ID`, `/reject_ID`.

The planned 150-command catalogue is not implemented yet; the current bot deliberately exposes only the small set above.

## Admin HQ
After the owner account is created and the server is running, open `/admin.html` and sign in with `OWNER_EMAIL` and `OWNER_PASSWORD`. The interface includes user controls, listing moderation, owner listings, Weekend Players, order/payment status, announcements, login/logout events, audit logs and basic health status. Keep the admin URL private and use HTTPS.
