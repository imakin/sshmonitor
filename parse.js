// Satu baris log sshd -> { ip, port, user, ok, method }, atau null kalau bukan bagian dari attempt.
// Regex memakai (.*) greedy supaya IP yang diambil selalu yang terakhir di baris:
// username dikirim oleh penyerang dan bisa saja berisi teks " from 1.2.3.4 port 5".
const ADDR = '([0-9A-Fa-f:.]+(?:%\\w+)?) port (\\d+)';
const LOGIN = new RegExp(`^(Accepted|Failed) (\\S+) for (invalid user )?(.*) from ${ADDR}`);
const INVALID = new RegExp(`^Invalid user (.*) from ${ADDR}`);
const NAMED = new RegExp(`(?:invalid|authenticating) user (.*) ${ADDR}`);
const EXCEEDED = new RegExp(`^error: maximum authentication attempts exceeded for (?:invalid user )?(.*) from ${ADDR}`);
const ANY = new RegExp(`(?:^|.* )${ADDR}`);
const DROPPED = /^drop connection #\d+ from \[([^\]]+)\]:(\d+)/;
// Baris dari sesi yang sudah login (bisa muncul berjam-jam kemudian) atau dari server sendiri.
const IGNORE = /^(Server listening|Connection from|Starting session|Close session|Disconnected from user |Connection (closed|reset) by user |Timeout, client not responding|Received disconnect (?!.*\[preauth\]))/;

export function parse(msg) {
  let m;
  const row = (ip, port, user, ok = 0, method = null) => ({ ip, port: Number(port), user: user || null, ok, method });
  if ((m = LOGIN.exec(msg))) return row(m[5], m[6], m[4], m[1] === 'Accepted' ? 1 : 0, m[2] === 'none' ? null : m[2]);
  if ((m = INVALID.exec(msg))) return row(m[2], m[3], m[1]);
  if (IGNORE.test(msg)) return null;
  if ((m = EXCEEDED.exec(msg)) || (m = NAMED.exec(msg))) return row(m[2], m[3], m[1]);
  if ((m = DROPPED.exec(msg))) return row(m[1], m[2]);
  if ((m = ANY.exec(msg))) return row(m[1], m[2]);
  return null;
}
