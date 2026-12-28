import crypto from 'node:crypto';

let ephemeralSecret = null;

export function getSigningSecret() {
  const envSecret = (process.env.APP_SIGNING_SECRET || process.env.SESSION_SECRET || '').trim();
  if (envSecret) return envSecret;
  if (!ephemeralSecret) {
    ephemeralSecret = crypto.randomBytes(32).toString('hex');
  }
  return ephemeralSecret;
}

export function hasConfiguredSigningSecret() {
  return Boolean((process.env.APP_SIGNING_SECRET || process.env.SESSION_SECRET || '').trim());
}

export function parsePositiveInt(val) {
  const n = Number(val);
  if (!Number.isInteger(n) || n <= 0) return null;
  return n;
}

export function getClientIp(req) {
  // Respect Express req.ip (configure app.set('trust proxy', 1) only when behind a trusted proxy)
  return String(req.ip || req.socket?.remoteAddress || 'unknown').slice(0, 64);
}

/* Password Reset Code Hashing (salted HMAC-SHA256) */
export function hashResetCode(code) {
  const salt = crypto.randomBytes(16).toString('hex');
  const mac = crypto
    .createHmac('sha256', getSigningSecret())
    .update(`${salt}:${String(code)}`)
    .digest('hex');
  return `${salt}:${mac}`;
}

export function verifyResetCode(code, stored) {
  if (!code || !stored || !String(stored).includes(':')) return false;
  const [salt, expectedHex] = String(stored).split(':');
  if (!salt || !expectedHex) return false;
  const computed = crypto
    .createHmac('sha256', getSigningSecret())
    .update(`${salt}:${String(code)}`)
    .digest();
  let expected;
  try {
    expected = Buffer.from(expectedHex, 'hex');
  } catch {
    return false;
  }
  if (computed.length !== expected.length) return false;
  return crypto.timingSafeEqual(computed, expected);
}

/* Signed Short-Lived Private Chat Attachment URLs */
const SAFE_ATTACHMENT_NAME_RE = /^[0-9]{10,16}-[a-f0-9]{12}\.[a-z0-9]{2,6}$/;
const ATTACHMENT_TTL_MS = 60 * 60 * 1000; // 1 hour

export function isSafeAttachmentFilename(filename = '') {
  return SAFE_ATTACHMENT_NAME_RE.test(String(filename));
}

export function computeAttachmentSig(convId, filename, expMs) {
  return crypto
    .createHmac('sha256', getSigningSecret())
    .update(`chat-att:${Number(convId)}:${String(filename)}:${Number(expMs)}`)
    .digest('hex');
}

export function signAttachmentPath(rawUrl, ttlMs = ATTACHMENT_TTL_MS) {
  if (!rawUrl || typeof rawUrl !== 'string') return rawUrl || '';
  const match = rawUrl.match(/^\/api\/chat\/attachments\/(\d+)\/([0-9]{10,16}-[a-f0-9]{12}\.[a-z0-9]{2,6})(?:\?.*)?$/);
  if (!match) return rawUrl;
  const convId = Number(match[1]);
  const filename = match[2];
  const exp = Date.now() + ttlMs;
  const sig = computeAttachmentSig(convId, filename, exp);
  return `/api/chat/attachments/${convId}/${filename}?exp=${exp}&sig=${sig}`;
}

export function verifyAttachmentSignature(convId, filename, expRaw, sigRaw) {
  const exp = Number(expRaw);
  if (!Number.isFinite(exp) || exp < Date.now()) return false;
  if (!sigRaw || typeof sigRaw !== 'string' || !/^[a-f0-9]{64}$/.test(sigRaw)) return false;
  if (!isSafeAttachmentFilename(filename)) return false;

  const expected = Buffer.from(computeAttachmentSig(convId, filename, exp), 'hex');
  const provided = Buffer.from(sigRaw, 'hex');
  if (expected.length !== provided.length) return false;
  return crypto.timingSafeEqual(expected, provided);
}

/* URL Safety Validation */
export function sanitizeSafeUrl(raw, { allowRelative = true, allowHttp = false } = {}) {
  const value = String(raw || '').trim();
  if (!value) return { ok: true, url: '' };
  if (/[\x00-\x1f\x7f]/.test(value)) {
    return { ok: false, error: 'URL contiene caracteres inválidos' };
  }

  if (allowRelative && value.startsWith('/')) {
    if (value.startsWith('//') || value.includes('\\')) {
      return { ok: false, error: 'Ruta relativa inválida' };
    }
    return { ok: true, url: value };
  }

  let parsed;
  try {
    parsed = new URL(value);
  } catch {
    return { ok: false, error: 'URL inválida' };
  }

  const allowedProtocols = allowHttp ? ['https:', 'http:'] : ['https:'];
  if (!allowedProtocols.includes(parsed.protocol)) {
    return {
      ok: false,
      error: allowHttp
        ? 'Solo se permiten enlaces http:// o https://'
        : 'Solo se permiten enlaces seguros https://',
    };
  }
  return { ok: true, url: parsed.toString() };
}

/* Sliding-Window Rate Limiter (zero dependencies, bounded cleanup) */
export function createRateLimiter({
  windowMs = 60_000,
  max = 60,
  keyFn = getClientIp,
  message = 'Demasiadas solicitudes. Espera un momento e inténtalo de nuevo.',
} = {}) {
  const buckets = new Map();
  const cleanupInterval = setInterval(() => {
    const now = Date.now();
    for (const [k, hits] of buckets.entries()) {
      const fresh = hits.filter((ts) => now - ts < windowMs);
      if (fresh.length === 0) buckets.delete(k);
      else buckets.set(k, fresh);
    }
  }, Math.max(windowMs, 30_000));
  cleanupInterval.unref?.();

  return (req, res, next) => {
    const key = String(keyFn(req) || 'unknown');
    const now = Date.now();
    const prev = buckets.get(key) || [];
    const hits = prev.filter((ts) => now - ts < windowMs);
    if (hits.length >= max) {
      const retryAfterSec = Math.max(1, Math.ceil((windowMs - (now - hits[0])) / 1000));
      res.setHeader('Retry-After', String(retryAfterSec));
      return res.status(429).json({ error: message, retryAfterSec });
    }
    hits.push(now);
    buckets.set(key, hits);
    next();
  };
}

export function createSimpleQuota() {
  const hitsByKey = new Map();
  return function checkQuota(key, max, windowMs) {
    const now = Date.now();
    const prev = hitsByKey.get(key) || [];
    const fresh = prev.filter((ts) => now - ts < windowMs);
    if (fresh.length >= max) {
      hitsByKey.set(key, fresh);
      return false;
    }
    fresh.push(now);
    hitsByKey.set(key, fresh);
    // Occasional prune
    if (hitsByKey.size > 5000) {
      for (const [k, arr] of hitsByKey.entries()) {
        const keep = arr.filter((ts) => now - ts < 60_000);
        if (keep.length === 0) hitsByKey.delete(k);
        else hitsByKey.set(k, keep);
      }
    }
    return true;
  };
}
