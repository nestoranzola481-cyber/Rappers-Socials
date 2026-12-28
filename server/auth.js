import crypto from 'node:crypto';
import { dbGet, dbRun } from './db.js';
import { EMPTY_ABOUT_DETAILS, sanitizeAboutDetails } from '../shared/authRules.js';

const DEFAULT_WALL_THEME = {
  id: 'gold-chain',
  name: 'Gold Chain',
  accent: '#F59E0B',
  secondary: '#EF4444',
  bgGradient: 'linear-gradient(135deg, #111115 0%, #1c160c 50%, #09090b 100%)',
  cardBg: 'rgba(24, 24, 27, 0.88)',
  pattern: 'vinyl',
  textAccent: '#FBBF24',
};

const DUMMY_SALT = crypto.randomBytes(16).toString('hex');
const DUMMY_HASH = crypto.scryptSync('rappers-socials-timing-equalizer', DUMMY_SALT, 64).toString('hex');

export function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(password, salt, 64).toString('hex');
  return `${salt}:${hash}`;
}

export function verifyPassword(password, storedHash) {
  if (!storedHash || !storedHash.includes(':')) return false;
  const [salt, key] = storedHash.split(':');
  const derived = crypto.scryptSync(String(password), salt, 64);
  const keyBuf = Buffer.from(key, 'hex');
  if (derived.length !== keyBuf.length) return false;
  return crypto.timingSafeEqual(derived, keyBuf);
}

export function dummyVerifyPassword(password) {
  try {
    verifyPassword(String(password || ''), `${DUMMY_SALT}:${DUMMY_HASH}`);
  } catch {
    // ignore
  }
  return false;
}

export async function createSession(userId) {
  const token = crypto.randomBytes(32).toString('hex');
  const now = Date.now();
  const expiresAt = now + 1000 * 60 * 60 * 24 * 30; // 30 days
  await dbRun(
    'INSERT INTO sessions (token, user_id, created_at, expires_at) VALUES (?, ?, ?, ?)',
    token,
    userId,
    now,
    expiresAt
  );
  return token;
}

export async function getUserByToken(token) {
  if (!token || typeof token !== 'string') return null;
  const row = await dbGet(
    `
    SELECT u.* FROM sessions s
    JOIN users u ON u.id = s.user_id
    WHERE s.token = ? AND s.expires_at > ? AND COALESCE(u.is_active, 1) = 1
  `,
    token,
    Date.now()
  );
  return row ? sanitizeUser(row, { includePrivateDetails: true }) : null;
}

/**
 * Explicit allowlist serializer.
 * - Public callers (`includePrivateDetails: false`) NEVER receive email, phone, oauth_provider,
 *   oauth_id, password_hash, has_password, raw JSON columns, or any unknown DB column.
 * - Authenticated self (`includePrivateDetails: true`) receives their own account metadata
 *   without ever exposing password_hash, oauth_id, or raw internal JSON columns.
 */
export function sanitizeUser(row, { includePrivateDetails = false } = {}) {
  if (!row) return null;

  let wallTheme = null;
  try {
    wallTheme = row.wall_theme_json ? JSON.parse(row.wall_theme_json) : null;
  } catch {
    wallTheme = null;
  }

  const parsedAbout = sanitizeAboutDetails(row.about_details_json);
  const about_details =
    includePrivateDetails || parsedAbout.is_public
      ? parsedAbout
      : { ...EMPTY_ABOUT_DETAILS, is_public: false };

  const publicProfile = {
    id: Number(row.id),
    username: row.username,
    display_name: row.display_name,
    mc_alias: row.mc_alias || '',
    bio: row.bio || '',
    location: row.location || '',
    avatar_url: row.avatar_url || '',
    cover_url: row.cover_url || '',
    cover_type: row.cover_type || 'image',
    is_verified: Number(row.is_verified || 0),
    is_bot: Number(row.is_bot || 0),
    is_active: Number(row.is_active ?? 1) === 1,
    created_at: row.created_at,
    about_details,
    wall_theme: wallTheme || DEFAULT_WALL_THEME,
  };

  if (!includePrivateDetails) {
    return publicProfile;
  }

  return {
    ...publicProfile,
    email: row.email || null,
    phone: row.phone || null,
    oauth_provider: row.oauth_provider || null,
    has_password: Boolean(row.password_hash),
  };
}

export async function requireAuth(req, res, next) {
  try {
    const authHeader = req.headers.authorization || '';
    const token = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : req.query.token;
    const user = await getUserByToken(token);
    if (!user) {
      return res.status(401).json({ error: 'Unauthorized / Inicia sesión primero' });
    }
    req.user = user;
    req.token = token;
    next();
  } catch (err) {
    console.error('Auth error:', err);
    res.status(500).json({ error: 'Error de autenticación en base de datos' });
  }
}
