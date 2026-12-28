import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn, spawnSync } from 'node:child_process';
import { DatabaseSync } from 'node:sqlite';
import WebSocket from 'ws';
import { hashResetCode } from '../server/security.js';

const PORT = 3987;
const BASE = `http://127.0.0.1:${PORT}`;
const TMP_ROOT = fs.mkdtempSync(path.join(os.tmpdir(), 'rs-sec-test-'));
const DATA_DIR = path.join(TMP_ROOT, 'data');
const UPLOADS_DIR = path.join(TMP_ROOT, 'uploads');
const PRIVATE_DIR = path.join(TMP_ROOT, 'private_uploads');
const SIGNING_SECRET = 'test-signing-secret-0123456789abcdef0123456789abcdef';

// Minimal valid 1x1 PNG
const VALID_PNG = Buffer.from(
  '89504e470d0a1a0a0000000d49484452000000010000000108060000001f15c4890000000a49444154789c63000100000500010d0a2db40000000049454e44ae426082',
  'hex'
);
// Minimal TTF magic header
const VALID_TTF = Buffer.from('00010000000a0080000300204f532f32000000000000000000000000', 'hex');

let proc = null;

async function waitForHealth() {
  for (let i = 0; i < 40; i++) {
    try {
      const r = await fetch(`${BASE}/api/health`);
      if (r.ok) return;
    } catch {
      // retry
    }
    await new Promise((r) => setTimeout(r, 250));
  }
  throw new Error('Test server failed to start in time');
}

async function reqJson(urlPath, { method = 'GET', token = '', body = undefined, headers = {} } = {}) {
  const isForm = body instanceof FormData;
  const resp = await fetch(`${BASE}${urlPath}`, {
    method,
    headers: {
      ...(isForm || body === undefined ? {} : { 'Content-Type': 'application/json' }),
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
      ...headers,
    },
    body: isForm ? body : body !== undefined ? JSON.stringify(body) : undefined,
  });
  const data = await resp.json().catch(() => ({}));
  return { status: resp.status, headers: resp.headers, data };
}

function connectWs(token) {
  return new Promise((resolve, reject) => {
    const ws = new WebSocket(`ws://127.0.0.1:${PORT}/ws?token=${encodeURIComponent(token)}`);
    const events = [];
    ws.on('message', (raw) => {
      try {
        events.push(JSON.parse(String(raw)));
      } catch {
        // ignore
      }
    });
    ws.once('open', () => resolve({ ws, events }));
    ws.once('error', reject);
  });
}

async function waitForEvent(events, pred, timeoutMs = 2000) {
  const end = Date.now() + timeoutMs;
  while (Date.now() < end) {
    const found = events.find(pred);
    if (found) return found;
    await new Promise((r) => setTimeout(r, 40));
  }
  return null;
}

function pass(name) {
  console.log(`✅ ${name}`);
}

try {
  // 1) Guard checks on resetClean.js (before starting server)
  const rcProd = spawnSync('node', ['server/resetClean.js', '--confirm-delete-local-db'], {
    env: { ...process.env, NODE_ENV: 'production', DATA_DIR },
    encoding: 'utf8',
  });
  assert.notEqual(rcProd.status, 0, 'resetClean must refuse production mode');
  const rcNoFlag = spawnSync('node', ['server/resetClean.js'], {
    env: { ...process.env, NODE_ENV: 'development', DATA_DIR },
    encoding: 'utf8',
  });
  assert.notEqual(rcNoFlag.status, 0, 'resetClean must refuse without explicit flag');
  pass('3.9 resetClean.js blocks production and unconfirmed runs');

  // 2) Start isolated server in production mode with explicit CORS_ORIGIN
  proc = spawn('node', ['server/index.js'], {
    env: {
      ...process.env,
      PORT: String(PORT),
      NODE_ENV: 'production',
      SEED_DEMO: 'true',
      DISABLE_NEWS_SCHEDULER: 'true',
      DATA_DIR,
      UPLOADS_DIR,
      PRIVATE_UPLOADS_DIR: PRIVATE_DIR,
      APP_SIGNING_SECRET: SIGNING_SECRET,
      CORS_ORIGIN: 'https://allowed.rappers.test',
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  let stderrBuf = '';
  proc.stderr.on('data', (d) => { stderrBuf += String(d); });

  await waitForHealth();
  pass('Server started cleanly in isolated test environment');

  // 3) Headers & CORS (3.10 & 3.11)
  const healthAllowed = await fetch(`${BASE}/api/health`, {
    headers: { Origin: 'https://allowed.rappers.test' },
  });
  assert.equal(healthAllowed.headers.get('access-control-allow-origin'), 'https://allowed.rappers.test');
  assert.equal(healthAllowed.headers.get('x-content-type-options'), 'nosniff');
  assert.equal(healthAllowed.headers.get('x-powered-by'), null);

  const healthDenied = await fetch(`${BASE}/api/health`, {
    headers: { Origin: 'https://evil.example' },
  });
  assert.equal(healthDenied.headers.get('access-control-allow-origin'), null);

  const hugeResp = await fetch(`${BASE}/api/auth/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ pad: 'a'.repeat(2_200_000) }),
  });
  assert.equal(hugeResp.status, 413);
  pass('3.10 & 3.11 CORS allowlist, security headers, and 2MB JSON limit enforced');

  // 4) Register test users A, B, C
  const regA = await reqJson('/api/auth/register', {
    method: 'POST',
    body: {
      username: 'alpha_mc',
      email: 'alpha@example.com',
      phone: '+15550001111',
      password: 'StrongPassword1!',
      display_name: 'Alpha MC',
    },
  });
  assert.equal(regA.status, 201, `regA failed: ${JSON.stringify(regA.data)}`);
  const regB = await reqJson('/api/auth/register', {
    method: 'POST',
    body: {
      username: 'beta_mc',
      email: 'beta@example.com',
      phone: '+15550002222',
      password: 'StrongPassword2!',
      display_name: 'Beta MC',
    },
  });
  assert.equal(regB.status, 201);
  const regC = await reqJson('/api/auth/register', {
    method: 'POST',
    body: {
      username: 'charlie_mc',
      email: 'charlie@example.com',
      password: 'StrongPassword3!',
      display_name: 'Charlie MC',
    },
  });
  assert.equal(regC.status, 201);

  const tokenA = regA.data.token;
  const userA = regA.data.user;
  const tokenB = regB.data.token;
  const userB = regB.data.user;
  const tokenC = regC.data.token;
  const userC = regC.data.user;

  // 5) 3.1 Allowlist checks
  assert.equal(userA.email, 'alpha@example.com');
  assert.equal(userA.password_hash, undefined);
  assert.equal(userA.oauth_id, undefined);
  assert.equal(userA.wall_theme_json, undefined);
  assert.equal(userA.about_details_json, undefined);

  const listAsB = await reqJson('/api/users', { token: tokenB });
  assert.equal(listAsB.status, 200);
  const aInList = listAsB.data.users.find((u) => u.id === userA.id);
  assert.ok(aInList, 'Alpha should appear in list');
  for (const forbidden of ['email', 'phone', 'password_hash', 'oauth_id', 'oauth_provider', 'has_password', 'wall_theme_json', 'about_details_json']) {
    assert.equal(forbidden in aInList, false, `Public user leaked field: ${forbidden}`);
  }
  const profileAsB = await reqJson(`/api/users/${userA.id}`, { token: tokenB });
  for (const forbidden of ['email', 'phone', 'password_hash', 'oauth_id', 'oauth_provider', 'has_password']) {
    assert.equal(forbidden in profileAsB.data.user, false, `Profile leaked field: ${forbidden}`);
  }
  pass('3.1 sanitizeUser() allowlist blocks all private/internal fields from public APIs');

  // 6) 3.3 Login enumeration check
  const missingUser = await reqJson('/api/auth/login', {
    method: 'POST',
    body: { identifier: 'nobody_here_999', password: 'WrongPassword1!' },
  });
  const wrongPwd = await reqJson('/api/auth/login', {
    method: 'POST',
    body: { identifier: 'alpha_mc', password: 'WrongPassword1!' },
  });
  assert.equal(missingUser.status, 401);
  assert.equal(wrongPwd.status, 401);
  assert.equal(missingUser.data.code, 'INVALID_CREDENTIALS');
  assert.equal(wrongPwd.data.code, 'INVALID_CREDENTIALS');
  assert.equal(missingUser.data.error, wrongPwd.data.error);
  pass('3.3 Unified login error prevents account enumeration');

  // 7) 3.2 Password reset hashing + brute-force lockout + single-use + session revocation
  const db = new DatabaseSync(path.join(DATA_DIR, 'rappers_socials.db'));
  const plainCode = '654321';
  process.env.APP_SIGNING_SECRET = SIGNING_SECRET;
  const hashed = hashResetCode(plainCode);
  assert.ok(!hashed.includes(plainCode), 'Reset code hash must not contain plaintext');
  db.prepare(
    'INSERT INTO password_resets (user_id, email, code, attempts, expires_at, used, created_at) VALUES (?, ?, ?, 0, ?, 0, ?)'
  ).run(userC.id, 'charlie@example.com', hashed, Date.now() + 600_000, Date.now());

  for (let i = 1; i <= 4; i++) {
    const r = await reqJson('/api/auth/reset-password', {
      method: 'POST',
      body: { email: 'charlie@example.com', code: '111111', newPassword: 'NewStrongPassword9!' },
    });
    assert.equal(r.status, 400);
  }
  const locked = await reqJson('/api/auth/reset-password', {
    method: 'POST',
    body: { email: 'charlie@example.com', code: '111111', newPassword: 'NewStrongPassword9!' },
  });
  assert.equal(locked.status, 429, '5th failed reset attempt must lock code');

  // Insert fresh valid code and confirm single-use + session revocation
  db.prepare(
    'INSERT INTO password_resets (user_id, email, code, attempts, expires_at, used, created_at) VALUES (?, ?, ?, 0, ?, 0, ?)'
  ).run(userC.id, 'charlie@example.com', hashResetCode('246810'), Date.now() + 600_000, Date.now() + 1);
  const okReset = await reqJson('/api/auth/reset-password', {
    method: 'POST',
    body: { email: 'charlie@example.com', code: '246810', newPassword: 'NewStrongPassword9!' },
  });
  assert.equal(okReset.status, 200);
  const oldSessionCheck = await reqJson('/api/auth/me', { token: tokenC });
  assert.equal(oldSessionCheck.status, 401, 'Old sessions must be revoked after password reset');
  const reuseCode = await reqJson('/api/auth/reset-password', {
    method: 'POST',
    body: { email: 'charlie@example.com', code: '246810', newPassword: 'AnotherPassword9!' },
  });
  assert.equal(reuseCode.status, 400, 'Reset code must be single-use');
  const newTokenC = okReset.data.token;
  db.close();
  pass('3.2 Password reset hashes codes, locks after 5 attempts, revokes old sessions, single-use');

  // 8) 3.4 File upload magic-bytes & extension blocking
  const fdSvg = new FormData();
  fdSvg.append('file', new Blob(['<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>'], { type: 'image/svg+xml' }), 'evil.svg');
  assert.equal((await reqJson('/api/posts', { method: 'POST', token: tokenA, body: fdSvg })).status, 400);

  const fdSpoof = new FormData();
  fdSpoof.append('file', new Blob(['<svg><script>alert(1)</script></svg>'], { type: 'image/png' }), 'fake.png');
  assert.equal((await reqJson('/api/posts', { method: 'POST', token: tokenA, body: fdSpoof })).status, 400);

  const fdGoodPng = new FormData();
  fdGoodPng.append('content', 'Real PNG test');
  fdGoodPng.append('file', new Blob([VALID_PNG], { type: 'image/png' }), 'real.png');
  const goodPngResp = await reqJson('/api/posts', { method: 'POST', token: tokenA, body: fdGoodPng });
  assert.equal(goodPngResp.status, 201);
  assert.ok(goodPngResp.data.post.media_url.startsWith('/uploads/media/'));

  const fdFakeFont = new FormData();
  fdFakeFont.append('file', new Blob(['<html>not a font</html>'], { type: 'font/ttf' }), 'fake.ttf');
  assert.equal((await reqJson('/api/chat/fonts/upload', { method: 'POST', token: tokenA, body: fdFakeFont })).status, 400);

  const fdGoodFont = new FormData();
  fdGoodFont.append('name', 'TestFont');
  fdGoodFont.append('file', new Blob([VALID_TTF], { type: 'font/ttf' }), 'good.ttf');
  assert.equal((await reqJson('/api/chat/fonts/upload', { method: 'POST', token: tokenA, body: fdGoodFont })).status, 201);
  pass('3.4 Upload validation blocks SVG/spoofed files and accepts real PNG/TTF');

  // 9) 3.5 Private chat attachments isolation
  const dm = await reqJson('/api/chat/conversations/direct', {
    method: 'POST',
    token: tokenA,
    body: { userId: userB.id },
  });
  assert.equal(dm.status, 201);
  const convId = dm.data.conversationId;

  const fdChatPng = new FormData();
  fdChatPng.append('content', 'Secret DM pic');
  fdChatPng.append('file', new Blob([VALID_PNG], { type: 'image/png' }), 'secret.png');
  const chatMsgResp = await reqJson(`/api/chat/conversations/${convId}/messages`, {
    method: 'POST',
    token: tokenA,
    body: fdChatPng,
  });
  assert.equal(chatMsgResp.status, 201);
  const signedUrl = chatMsgResp.data.message.media_url;
  assert.ok(signedUrl.startsWith(`/api/chat/attachments/${convId}/`), `Unexpected URL: ${signedUrl}`);
  assert.ok(signedUrl.includes('sig='), 'Attachment URL must be signed');
  const bareUrl = signedUrl.split('?')[0];

  assert.equal((await fetch(`${BASE}/uploads/private/chat/x.png`)).status, 403);
  assert.equal((await fetch(`${BASE}${bareUrl}`)).status, 401);
  assert.equal((await fetch(`${BASE}${bareUrl}`, { headers: { Authorization: `Bearer ${newTokenC}` } })).status, 403);
  const memberFetch = await fetch(`${BASE}${bareUrl}`, { headers: { Authorization: `Bearer ${tokenB}` } });
  assert.equal(memberFetch.status, 200);
  assert.equal(memberFetch.headers.get('x-content-type-options'), 'nosniff');
  assert.equal((await fetch(`${BASE}${signedUrl}`)).status, 200);
  pass('3.5 Private chat attachments are isolated from /uploads and authorized per member/signature');

  // 10) 3.8 Client-supplied URL validation
  for (const badUrl of ['javascript:alert(1)', 'data:text/html,hi', 'http://insecure.example/a.mp3', '//evil.example/a.png']) {
    const r = await reqJson(`/api/chat/conversations/${convId}/messages`, {
      method: 'POST',
      token: tokenA,
      body: { media_url: badUrl, media_type: 'audio' },
    });
    assert.equal(r.status, 400, `Chat should reject bad media_url: ${badUrl}`);

    const f = await reqJson('/api/chat/fonts/url', {
      method: 'POST',
      token: tokenA,
      body: { name: 'BadFont', source_url: badUrl },
    });
    assert.equal(f.status, 400, `Fonts should reject bad source_url: ${badUrl}`);
  }
  const okUrlMsg = await reqJson(`/api/chat/conversations/${convId}/messages`, {
    method: 'POST',
    token: tokenA,
    body: { media_url: 'https://example.com/safe.mp3', media_type: 'audio' },
  });
  assert.equal(okUrlMsg.status, 201);
  pass('3.8 Unsafe client-supplied media_url/source_url values rejected');

  // 11) 3.6 Group chat member validation
  const db2 = new DatabaseSync(path.join(DATA_DIR, 'rappers_socials.db'));
  db2.prepare('UPDATE users SET is_active = 0 WHERE id = ?').run(userC.id);
  const botRow = db2.prepare('SELECT id FROM users WHERE is_bot = 1 LIMIT 1').get();
  db2.close();

  const grpResp = await reqJson('/api/chat/conversations/group', {
    method: 'POST',
    token: tokenA,
    body: {
      title: 'Test Crew',
      memberIds: [userB.id, 999999, 'not-an-id', userC.id, ...(botRow ? [botRow.id] : [])],
    },
  });
  assert.equal(grpResp.status, 201);
  assert.equal(grpResp.data.membersAdded, 2, 'Only active non-bot members A and B should be added');

  const bigGrp = await reqJson('/api/chat/conversations/group', {
    method: 'POST',
    token: tokenA,
    body: { title: 'Too Big', memberIds: Array.from({ length: 60 }, (_, i) => i + 1) },
  });
  assert.equal(bigGrp.status, 400);
  pass('3.6 Group chat validates active/non-bot members and enforces max group size');

  // 12) 3.7 WebSocket & Cypher authorization
  // Reactivate C for WS intruder test
  const db3 = new DatabaseSync(path.join(DATA_DIR, 'rappers_socials.db'));
  db3.prepare('UPDATE users SET is_active = 1 WHERE id = ?').run(userC.id);
  db3.close();

  const roomResp = await reqJson('/api/cypher/rooms', {
    method: 'POST',
    token: tokenA,
    body: { title: 'Security Cypher', topic: 'Auth test', mode: 'interview' },
  });
  assert.equal(roomResp.status, 201);
  const roomId = roomResp.data.room.id;

  const connA = await connectWs(tokenA);
  const connB = await connectWs(tokenB);
  const connC = await connectWs(newTokenC);

  // C (non-member!) tries to chat / signal / grant mic
  connC.ws.send(JSON.stringify({ type: 'cypher_chat', roomId, text: 'intruder!' }));
  assert.ok(await waitForEvent(connC.events, (e) => e.type === 'cypher_error'), 'Intruder chat must be blocked');
  connC.events.length = 0;
  connC.ws.send(JSON.stringify({ type: 'cypher_signal', roomId, targetUserId: userA.id, signal: { sdp: 'fake' } }));
  assert.ok(await waitForEvent(connC.events, (e) => e.type === 'cypher_error'), 'Intruder signal must be blocked');

  // B joins, tries to grant mic (not host!)
  connB.ws.send(JSON.stringify({ type: 'cypher_join', roomId }));
  assert.ok(await waitForEvent(connB.events, (e) => e.type === 'cypher_room_state'));
  connB.ws.send(JSON.stringify({ type: 'cypher_grant_mic', roomId, targetUserId: userB.id }));
  assert.ok(await waitForEvent(connB.events, (e) => e.type === 'cypher_error'), 'Viewer cannot grant mic');

  // Host A grants mic to B & sends WebRTC signal to B
  connA.ws.send(JSON.stringify({ type: 'cypher_grant_mic', roomId, targetUserId: userB.id }));
  assert.ok(await waitForEvent(connB.events, (e) => e.type === 'cypher_mic_granted' && e.targetUserId === userB.id));
  connA.ws.send(JSON.stringify({ type: 'cypher_signal', roomId, targetUserId: userB.id, signal: { type: 'offer' } }));
  assert.ok(await waitForEvent(connB.events, (e) => e.type === 'cypher_signal' && e.fromUserId === userA.id));

  connA.ws.close();
  connB.ws.close();
  connC.ws.close();
  pass('3.7 WebSocket & Cypher enforce room membership and host-only mic controls');

  console.log('\n🎉 ALL SECURITY & REGRESSION TESTS PASSED');
  if (stderrBuf.trim()) {
    console.log('\n--- Server stderr notices ---\n' + stderrBuf.trim());
  }
} finally {
  if (proc && !proc.killed) {
    proc.kill('SIGTERM');
    await new Promise((r) => proc.once('exit', r));
  }
  fs.rmSync(TMP_ROOT, { recursive: true, force: true });
}
