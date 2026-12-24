import test from 'node:test';
import assert from 'node:assert/strict';
import { parse } from './parse.js';

const cases = [
  ['Accepted publickey for makin from 10.0.0.5 port 5001 ssh2: ED25519 SHA256:abc', ['10.0.0.5', 5001, 'makin', 1, 'publickey']],
  ['Failed password for root from 1.2.3.4 port 6002 ssh2', ['1.2.3.4', 6002, 'root', 0, 'password']],
  ['Failed password for invalid user bob from 1.2.3.4 port 6001 ssh2', ['1.2.3.4', 6001, 'bob', 0, 'password']],
  ['Failed none for invalid user  from 1.2.3.4 port 6001 ssh2', ['1.2.3.4', 6001, null, 0, null]],
  ['Invalid user ubuntu from 1.2.3.4 port 6001', ['1.2.3.4', 6001, 'ubuntu', 0, null]],
  ['Invalid user  from 1.2.3.4 port 6001', ['1.2.3.4', 6001, null, 0, null]],
  ['Connection closed by authenticating user root 2001:db8::1 port 6003 [preauth]', ['2001:db8::1', 6003, 'root', 0, null]],
  ['Disconnected from invalid user debian 1.2.3.4 port 7 [preauth]', ['1.2.3.4', 7, 'debian', 0, null]],
  ['error: maximum authentication attempts exceeded for invalid user pi from 1.2.3.4 port 7 ssh2 [preauth]', ['1.2.3.4', 7, 'pi', 0, null]],
  ['Connection closed by 5.6.7.8 port 6004', ['5.6.7.8', 6004, null, 0, null]],
  ['Connection reset by 5.6.7.8 port 6004 [preauth]', ['5.6.7.8', 6004, null, 0, null]],
  ['Received disconnect from 5.6.7.8 port 6004:11: Bye Bye [preauth]', ['5.6.7.8', 6004, null, 0, null]],
  ['Unable to negotiate with 5.6.7.8 port 6005: no matching key exchange method found. [preauth]', ['5.6.7.8', 6005, null, 0, null]],
  ['banner exchange: Connection from 5.6.7.8 port 6006: invalid format', ['5.6.7.8', 6006, null, 0, null]],
  ['drop connection #10 from [5.6.7.8]:6007 on [9.9.9.9]:22 past MaxStartups', ['5.6.7.8', 6007, null, 0, null]],
  // penyerang memalsukan IP lewat username
  ['Failed password for invalid user x from 9.9.9.9 port 1 from 1.2.3.4 port 6001 ssh2', ['1.2.3.4', 6001, 'x from 9.9.9.9 port 1', 0, 'password']],
  // bukan attempt
  ['Server listening on 0.0.0.0 port 22.', null],
  ['Disconnected from user makin 10.0.0.5 port 5001', null],
  ['Connection closed by user makin 10.0.0.5 port 5001', null],
  ['Received disconnect from 10.0.0.5 port 5001:11: disconnected by user', null],
  ['pam_unix(sshd:session): session opened for user makin(uid=1000) by makin(uid=0)', null],
];

for (const [line, want] of cases) {
  test(line, () => {
    const r = parse(line);
    assert.deepEqual(r && [r.ip, r.port, r.user, r.ok, r.method], want);
  });
}
