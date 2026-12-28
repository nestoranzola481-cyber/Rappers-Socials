import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn, spawnSync } from 'node:child_process';

const PORT = 3988;
const BASE = `http://127.0.0.1:${PORT}`;
const TMP_ROOT = fs.mkdtempSync(path.join(os.tmpdir(), 'rs-persist-test-'));
const DATA_DIR = path.join(TMP_ROOT, 'data');
const UPLOADS_DIR = path.join(TMP_ROOT, 'uploads');
const PRIVATE_DIR = path.join(TMP_ROOT, 'private_uploads');
const SIGNING_SECRET = 'persist-test-secret-0123456789abcdef0123456789abcdef';

async function startServer() {
  const proc = spawn('node', ['server/index.js'], {
    env: {
      ...process.env,
      PORT: String(PORT),
      NODE_ENV: 'development',
      SEED_DEMO: 'false',
      DISABLE_NEWS_SCHEDULER: 'true',
      DATA_DIR,
      UPLOADS_DIR,
      PRIVATE_UPLOADS_DIR: PRIVATE_DIR,
      APP_SIGNING_SECRET: SIGNING_SECRET,
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  for (let i = 0; i < 40; i++) {
    try {
      const r = await fetch(`${BASE}/api/health`);
      if (r.ok) return proc;
    } catch {
      // retry
    }
    await new Promise((r) => setTimeout(r, 250));
  }
  proc.kill('SIGTERM');
  throw new Error('Server failed to start');
}

async function stopServer(proc) {
  if (!proc || proc.killed) return;
  proc.kill('SIGTERM');
  await new Promise((r) => proc.once('exit', r));
}

async function reqJson(urlPath, { method = 'GET', token = '', body } = {}) {
  const resp = await fetch(`${BASE}${urlPath}`, {
    method,
    headers: {
      ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}),
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
    },
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  return { status: resp.status, data: await resp.json().catch(() => ({})) };
}

try {
  // 1) Write user + post
  let proc = await startServer();
  const reg = await reqJson('/api/auth/register', {
    method: 'POST',
    body: {
      username: 'persist_mc',
      email: 'persist@example.com',
      password: 'PersistPassword1!',
      display_name: 'Persist MC',
    },
  });
  assert.equal(reg.status, 201);
  const token = reg.data.token;
  const postResp = await reqJson('/api/posts', {
    method: 'POST',
    token,
    body: { content: 'Persistence check bar #1' },
  });
  assert.equal(postResp.status, 201);
  const postId = postResp.data.post.id;
  await stopServer(proc);
  console.log('✅ Wrote user & post and stopped server cleanly');

  // 2) Restart server & verify persistence
  proc = await startServer();
  const meAfterRestart = await reqJson('/api/auth/me', { token });
  assert.equal(meAfterRestart.status, 200);
  assert.equal(meAfterRestart.data.user.username, 'persist_mc');
  const feedAfterRestart = await reqJson('/api/posts?scope=global', { token });
  assert.equal(feedAfterRestart.status, 200);
  assert.ok(feedAfterRestart.data.posts.some((p) => p.id === postId));
  await stopServer(proc);
  console.log('✅ Data survived full server restart');

  // 3) Run guarded resetClean.js --confirm-delete-local-db (auto-creates backup)
  const reset = spawnSync('node', ['server/resetClean.js', '--confirm-delete-local-db'], {
    env: { ...process.env, NODE_ENV: 'development', DATA_DIR },
    encoding: 'utf8',
  });
  assert.equal(reset.status, 0, reset.stderr);
  const backupsDir = path.join(DATA_DIR, 'backups');
  const bakFiles = fs.readdirSync(backupsDir);
  const dbBak = bakFiles.find((f) => f.startsWith('rappers_socials.db.bak-'));
  assert.ok(dbBak, 'Backup file must exist after resetClean.js');
  const stamp = dbBak.replace('rappers_socials.db.bak-', '');

  // Confirm DB is empty after reset
  proc = await startServer();
  assert.equal((await reqJson('/api/auth/me', { token })).status, 401);
  await stopServer(proc);
  console.log('✅ Guarded reset created backup and cleared local DB');

  // 4) Restore backup & verify user + post + session are back
  for (const name of ['rappers_socials.db', 'rappers_socials.db-wal', 'rappers_socials.db-shm']) {
    const target = path.join(DATA_DIR, name);
    if (fs.existsSync(target)) fs.unlinkSync(target);
    const bak = path.join(backupsDir, `${name}.bak-${stamp}`);
    if (fs.existsSync(bak)) fs.copyFileSync(bak, target);
  }
  proc = await startServer();
  const meAfterRestore = await reqJson('/api/auth/me', { token });
  assert.equal(meAfterRestore.status, 200);
  assert.equal(meAfterRestore.data.user.username, 'persist_mc');
  const feedAfterRestore = await reqJson('/api/posts?scope=global', { token });
  assert.ok(feedAfterRestore.data.posts.some((p) => p.id === postId));
  await stopServer(proc);
  console.log('✅ Backup restored and verified (user, session & post intact)');

  console.log('\n🎉 PERSISTENCE & BACKUP/RESTORE TEST PASSED');
} finally {
  fs.rmSync(TMP_ROOT, { recursive: true, force: true });
}
