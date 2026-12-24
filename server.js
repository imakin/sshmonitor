import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { createInterface } from 'node:readline';
import { DatabaseSync } from 'node:sqlite';
import { parse } from './parse.js';

const PORT = Number(process.env.PORT || 3022);
const KEEP_DAYS = Number(process.env.KEEP_DAYS || 90);
const DATA_DIR = process.env.DATA_DIR || path.join(import.meta.dirname, 'data');
const DAY = 86400000;
const SAME_CONNECTION = 10 * 60000; // IP+port sama dalam 10 menit = koneksi yang sama

// ---------- database ----------
process.umask(0o077); // hanya user ini yang bisa membaca data
fs.mkdirSync(DATA_DIR, { recursive: true });
const db = new DatabaseSync(path.join(DATA_DIR, 'ssh.db'));
db.exec(`
  PRAGMA journal_mode = WAL;
  PRAGMA synchronous = NORMAL;
  CREATE TABLE IF NOT EXISTS attempts (
    id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, ip TEXT NOT NULL, port INTEGER NOT NULL,
    user TEXT, ok INTEGER NOT NULL, method TEXT
  );
  CREATE INDEX IF NOT EXISTS attempts_ts ON attempts (ts);
  CREATE INDEX IF NOT EXISTS attempts_conn ON attempts (ip, port, ts);
`);
const findRow = db.prepare('SELECT id FROM attempts WHERE ip = ? AND port = ? AND ts BETWEEN ? AND ? ORDER BY ts DESC LIMIT 1');
const insertRow = db.prepare('INSERT INTO attempts (ts, ip, port, user, ok, method) VALUES (?, ?, ?, ?, ?, ?)');
const updateRow = db.prepare('UPDATE attempts SET user = COALESCE(user, ?1), method = CASE WHEN ?2 THEN ?3 ELSE COALESCE(method, ?3) END, ok = MAX(ok, ?2) WHERE id = ?4');

function save(ts, a) {
  const old = findRow.get(a.ip, a.port, ts - SAME_CONNECTION, ts + SAME_CONNECTION);
  if (old) updateRow.run(a.user, a.ok, a.method, old.id);
  else insertRow.run(ts, a.ip, a.port, a.user, a.ok, a.method);
}

const prune = () => db.prepare('DELETE FROM attempts WHERE ts < ?').run(Date.now() - KEEP_DAYS * DAY);
prune();
setInterval(prune, DAY / 24);

// ---------- pembaca log ----------
let journal, journalError = null;
let queue = [];

function flush() {
  if (!queue.length) return;
  const lines = queue;
  queue = [];
  db.exec('BEGIN');
  for (const line of lines) {
    try {
      const e = JSON.parse(line);
      // journald mengirim MESSAGE sebagai array byte kalau isinya bukan teks biasa
      const msg = Array.isArray(e.MESSAGE) ? Buffer.from(e.MESSAGE).toString() : e.MESSAGE;
      const attempt = parse(String(msg));
      if (attempt) save(Math.floor(e.__REALTIME_TIMESTAMP / 1000), attempt);
    } catch (err) {
      console.error('baris dilewati:', err.message);
    }
  }
  db.exec('COMMIT');
}
setInterval(flush, 500);

function follow() {
  // Lanjut dari attempt terakhir. Membaca ulang baris yang sama aman karena save() tidak menggandakan data.
  const last = db.prepare('SELECT MAX(ts) AS ts FROM attempts').get().ts ?? Date.now() - KEEP_DAYS * DAY;
  // -f saja hanya membaca log sejak boot terakhir, jadi --merge wajib supaya riwayat sebelum reboot ikut
  journal = spawn('journalctl', ['-t', 'sshd', '-t', 'sshd-session', '-o', 'json', '-f', '--no-tail', '--merge', '--since', '@' + Math.floor(last / 1000)]);
  journalError = null;
  createInterface({ input: journal.stdout }).on('line', (l) => queue.push(l));
  journal.stderr.on('data', (d) => { journalError = String(d).trim().slice(0, 500); console.error(journalError); });
  journal.on('error', (e) => { journalError = e.message; });
  journal.on('close', (code) => {
    flush();
    journalError ||= `journalctl berhenti (kode ${code})`;
    console.error(journalError, '- mencoba lagi dalam 5 detik');
    setTimeout(follow, 5000);
  });
}
follow();

for (const sig of ['SIGINT', 'SIGTERM']) process.on(sig, () => { journal.kill(); flush(); db.close(); process.exit(0); });

// ---------- web ----------
function stats(q) {
  const since = Number(q.get('since')) || 0;
  const all = (sql) => db.prepare(sql).all(since);
  return {
    journalError,
    totals: all('SELECT COUNT(*) AS total, COALESCE(SUM(ok), 0) AS ok, COUNT(DISTINCT ip) AS ips FROM attempts WHERE ts >= ?')[0],
    hours: all('SELECT ts / 3600000 * 3600000 AS t, SUM(ok) AS ok, SUM(1 - ok) AS fail FROM attempts WHERE ts >= ? GROUP BY 1 ORDER BY 1'),
    users: all('SELECT user, COUNT(*) AS n, SUM(ok) AS ok FROM attempts WHERE ts >= ? GROUP BY user ORDER BY n DESC LIMIT 15'),
    // SQLite: kolom ip mengikuti baris dengan MAX(ts), jadi ini IP login terakhir
    okUsers: all('SELECT user, COUNT(*) AS n, COUNT(DISTINCT ip) AS ips, MAX(ts) AS last, ip FROM attempts WHERE ts >= ? AND ok = 1 GROUP BY user ORDER BY n DESC'),
  };
}

function attempts(q) {
  const where = ['ts >= ?'], args = [Number(q.get('since')) || 0];
  if (q.get('ok')) { where.push('ok = ?'); args.push(q.get('ok') === '1' ? 1 : 0); }
  if (q.get('q')) { where.push("(instr(lower(COALESCE(user, '')), lower(?)) OR instr(ip, ?))"); args.push(q.get('q'), q.get('q')); }
  return db.prepare(`SELECT ts, ok, user, ip, port, method FROM attempts WHERE ${where.join(' AND ')} ORDER BY ts DESC, id DESC LIMIT 100 OFFSET ?`)
    .all(...args, Math.max(0, Math.floor(Number(q.get('offset')) || 0)));
}

const HEADERS = {
  'Cache-Control': 'no-store',
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
  'Content-Security-Policy': "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; img-src data:; frame-ancestors 'none'",
};

// Password ditangani Caddy, jadi server ini hanya boleh mendengarkan di 127.0.0.1.
http.createServer((req, res) => {
  const send = (code, type, body) => res.writeHead(code, { ...HEADERS, 'Content-Type': type }).end(body);
  try {
    const url = new URL(req.url, 'http://localhost');
    if (req.method !== 'GET') return send(405, 'text/plain', 'Method not allowed');
    if (url.pathname === '/') return send(200, 'text/html; charset=utf-8', fs.readFileSync(path.join(import.meta.dirname, 'index.html')));
    const api = { '/api/stats': stats, '/api/attempts': attempts }[url.pathname];
    if (!api) return send(404, 'text/plain', 'Not found');
    send(200, 'application/json', JSON.stringify(api(url.searchParams)));
  } catch (e) {
    console.error(e);
    send(500, 'text/plain', 'Error');
  }
}).listen(PORT, '127.0.0.1', () => console.log(`sshmonitor di http://127.0.0.1:${PORT}`));
