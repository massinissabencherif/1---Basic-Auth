const Database = require('better-sqlite3')
const db = new Database(process.env.DB_PATH || 'auth_demo.db')

db.pragma('foreign_keys = ON')

const addColumnIfMissing = (table, column, definition) => {
  const columns = db.prepare(`PRAGMA table_info(${table})`).all()

  if (!columns.some(existingColumn => existingColumn.name === column)) {
    db.prepare(`ALTER TABLE ${table} ADD COLUMN ${column} ${definition}`).run()
  }
}

db.prepare(
  `
  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    two_factor_secret TEXT,
    two_factor_enabled INTEGER NOT NULL DEFAULT 0,
    tokens_revoked_at TEXT
  )
`
).run()

addColumnIfMissing('users', 'two_factor_secret', 'TEXT')
addColumnIfMissing('users', 'two_factor_enabled', 'INTEGER NOT NULL DEFAULT 0')
addColumnIfMissing('users', 'tokens_revoked_at', 'TEXT')

db.prepare(
  `
  CREATE TABLE IF NOT EXISTS reports (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    note TEXT NOT NULL,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id)
  )
`
).run()

db.prepare(
  `
  CREATE TABLE IF NOT EXISTS refresh_tokens (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    token TEXT UNIQUE NOT NULL,
    expires_at TEXT NOT NULL,
    is_used INTEGER NOT NULL DEFAULT 0,
    used_at TEXT,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id)
  )
`
).run()

addColumnIfMissing('refresh_tokens', 'is_used', 'INTEGER NOT NULL DEFAULT 0')
addColumnIfMissing('refresh_tokens', 'used_at', 'TEXT')

module.exports = db
