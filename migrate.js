require("dotenv").config();
const fs = require("fs");
const path = require("path");
const { Pool } = require("pg");
const bcrypt = require("bcryptjs");

async function main() {
  if (!process.env.DATABASE_URL) throw new Error("DATABASE_URL is required");
  const pool = new Pool({ connectionString: process.env.DATABASE_URL });
  try {
    const schema = fs.readFileSync(path.join(__dirname, "schema.sql"), "utf8");
    await pool.query(schema);
    const email = process.env.OWNER_EMAIL;
    const password = process.env.OWNER_PASSWORD;
    if (email && password) {
      const hash = await bcrypt.hash(password, 12);
      await pool.query(
        `INSERT INTO users(email,password_hash,display_name,role)
         VALUES($1,$2,'ICEMAN Owner','owner')
         ON CONFLICT(email) DO NOTHING`, [email.toLowerCase(), hash]
      );
      console.log("Owner account ensured. Existing owner password is not overwritten.");
    }
    console.log("Database schema ready.");
  } finally { await pool.end(); }
}
main().catch(err => { console.error(err); process.exit(1); });
