const Database = require('better-sqlite3');
const db = new Database('cyberaudit.db');

db.exec(`
CREATE TABLE IF NOT EXISTS scans (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  target TEXT NOT NULL,
  scan_raw TEXT,
  analysis TEXT,
  risk_score INTEGER,
  created_at TEXT DEFAULT CURRENT_TIMESTAMP
)`);

function saveScan({ target, scanRaw, analysis, riskScore }) {
  const stmt = db.prepare(`INSERT INTO scans (target, scan_raw, analysis, risk_score) VALUES (?, ?, ?, ?)`);
  return stmt.run(target, scanRaw, analysis, riskScore);
}

function getHistory(target) {
  return db.prepare(`SELECT * FROM scans WHERE target = ? ORDER BY created_at DESC`).all(target);
}

function getLastScan(target) {
  return db.prepare(`SELECT * FROM scans WHERE target = ? ORDER BY created_at DESC LIMIT 1`).get(target);
}

function getAllLatest() {
  return db.prepare(`SELECT s.* FROM scans s WHERE s.id = (SELECT MAX(id) FROM scans WHERE target = s.target) ORDER BY s.created_at DESC`).all();
}

function getScanById(id) {
  return db.prepare(`SELECT * FROM scans WHERE id = ?`).get(id);
}

module.exports = { saveScan, getHistory, getLastScan, getAllLatest, getScanById };
