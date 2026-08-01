import Database from 'better-sqlite3';
import { existsSync, mkdirSync } from 'fs';

if (!existsSync('./data')) mkdirSync('./data');

const db = new Database('./data/nexa.db');
db.pragma('journal_mode = WAL');
db.pragma('foreign_keys = ON');

db.exec(`
  CREATE TABLE IF NOT EXISTS keys (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    key        TEXT    UNIQUE NOT NULL,
    tier       TEXT    NOT NULL DEFAULT 'free',
    created_at INTEGER NOT NULL,
    expires_at INTEGER,
    hwid       TEXT,
    used_by    TEXT,
    banned     INTEGER NOT NULL DEFAULT 0,
    ban_reason TEXT,
    note       TEXT
  );

  CREATE TABLE IF NOT EXISTS users (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    username      TEXT    UNIQUE NOT NULL,
    password_hash TEXT,
    hwid          TEXT,
    ip            TEXT,
    tier          TEXT    NOT NULL DEFAULT 'free',
    key_used      TEXT    NOT NULL,
    created_at    INTEGER NOT NULL,
    last_login    INTEGER,
    last_seen     INTEGER,
    banned        INTEGER NOT NULL DEFAULT 0,
    ban_reason    TEXT
  );
`);

// Migration: add password_hash if upgrading from old schema
try { db.exec(`ALTER TABLE users ADD COLUMN password_hash TEXT`); } catch(_) {}

export default db;
