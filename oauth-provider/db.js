const Database = require('better-sqlite3')
const bcrypt = require('bcrypt')

const SEED_EMAIL = 'bruce@wayne.com'
const SEED_PASSWORD = 'Batcave2026!'

const seedUser = db => {
  const existing = db.prepare('SELECT id FROM users WHERE email = ?').get(SEED_EMAIL)
  if (!existing) {
    const hash = bcrypt.hashSync(SEED_PASSWORD, 10)
    db.prepare('INSERT INTO users (email, password_hash) VALUES (?, ?)').run(SEED_EMAIL, hash)
  }
}

const createProviderDb = (path = process.env.OAUTH_DB_PATH || 'oauth-provider/oauth_provider.db') => {
  const db = new Database(path)
  db.pragma('foreign_keys = ON')

  db.prepare(`
    CREATE TABLE IF NOT EXISTS users (
      id            INTEGER PRIMARY KEY AUTOINCREMENT,
      email         TEXT UNIQUE NOT NULL,
      password_hash TEXT NOT NULL
    )
  `).run()

  db.prepare(`
    CREATE TABLE IF NOT EXISTS authorization_codes (
      code           TEXT PRIMARY KEY,
      user_id        INTEGER NOT NULL,
      client_id      TEXT NOT NULL,
      redirect_uri   TEXT NOT NULL,
      code_challenge TEXT NOT NULL,
      scope          TEXT,
      expires_at     TEXT NOT NULL,
      used           INTEGER NOT NULL DEFAULT 0,
      FOREIGN KEY (user_id) REFERENCES users(id)
    )
  `).run()

  seedUser(db)
  return db
}

module.exports = { createProviderDb, SEED_EMAIL, SEED_PASSWORD }
