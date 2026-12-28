import crypto from 'node:crypto';
import { Router } from 'express';
import { dbGet, dbRun } from '../db.js';
import {
  createSession,
  dummyVerifyPassword,
  hashPassword,
  requireAuth,
  sanitizeUser,
  verifyPassword,
} from '../auth.js';
import {
  createRateLimiter,
  getClientIp,
  hashResetCode,
  verifyResetCode,
} from '../security.js';
import {
  isValidEmail,
  isValidPhone,
  normalizeEmail,
  normalizePhone,
  normalizeUsernameInput,
  validatePassword,
  validateUsername,
} from '../../shared/authRules.js';

const NORMALIZED_PHONE_SQL =
  "replace(replace(replace(replace(replace(COALESCE(phone,''),' ',''),'-',''),'(',''),')',''),'.','')";

const MAX_RESET_ATTEMPTS = 5;
const RESET_COOLDOWN_MS = 60 * 1000;

const registerLimiter = createRateLimiter({
  windowMs: 60 * 60 * 1000,
  max: 15,
  message: 'Demasiados intentos de registro desde esta red. Intenta más tarde.',
});

const loginIpLimiter = createRateLimiter({
  windowMs: 15 * 60 * 1000,
  max: 20,
  message: 'Demasiados intentos de inicio de sesión. Espera unos minutos.',
});

const loginIdLimiter = createRateLimiter({
  windowMs: 15 * 60 * 1000,
  max: 10,
  keyFn: (req) => `${getClientIp(req)}:${normalizeUsernameInput(req.body?.identifier || '').slice(0, 64)}`,
  message: 'Demasiados intentos para esta cuenta. Espera unos minutos.',
});

const oauthLimiter = createRateLimiter({
  windowMs: 15 * 60 * 1000,
  max: 20,
  message: 'Demasiados intentos de autenticación externa. Espera unos minutos.',
});

const forgotIpLimiter = createRateLimiter({
  windowMs: 15 * 60 * 1000,
  max: 8,
  message: 'Demasiadas solicitudes de recuperación. Espera unos minutos.',
});

const forgotEmailLimiter = createRateLimiter({
  windowMs: 15 * 60 * 1000,
  max: 3,
  keyFn: (req) => `forgot:${String(req.body?.email || '').trim().toLowerCase().slice(0, 120)}`,
  message: 'Ya enviamos varias solicitudes para este correo. Espera 15 minutos.',
});

const resetIpLimiter = createRateLimiter({
  windowMs: 15 * 60 * 1000,
  max: 12,
  message: 'Demasiados intentos de verificación de código. Espera unos minutos.',
});

const router = Router();

async function joinGlobalCypher(userId) {
  const globalRoom = await dbGet("SELECT id FROM conversations WHERE type = 'global_cypher' LIMIT 1");
  if (globalRoom) {
    await dbRun(
      'INSERT OR IGNORE INTO conversation_members (conversation_id, user_id, joined_at) VALUES (?, ?, ?)',
      globalRoom.id,
      userId,
      Date.now()
    );
  }
}

router.post('/register', registerLimiter, async (req, res) => {
  try {
    const { username, email, phone, password, display_name, mc_alias, location } = req.body || {};

    const usernameCheck = validateUsername(username);
    if (!usernameCheck.valid) {
      return res.status(400).json({ error: usernameCheck.error, field: 'username' });
    }
    const cleanUsername = usernameCheck.cleanUsername;

    const passwordCheck = validatePassword(password);
    if (!passwordCheck.valid) {
      return res.status(400).json({ error: passwordCheck.error, field: 'password' });
    }

    const cleanEmail = normalizeEmail(email);
    const cleanPhone = normalizePhone(phone);

    if (cleanEmail && !isValidEmail(cleanEmail)) {
      return res.status(400).json({ error: 'El correo electrónico no tiene un formato válido', field: 'email' });
    }
    if (cleanPhone && !isValidPhone(cleanPhone)) {
      return res.status(400).json({ error: 'El teléfono debe tener entre 7 y 15 dígitos (puedes incluir + al inicio)', field: 'phone' });
    }
    if (!cleanEmail && !cleanPhone) {
      return res.status(400).json({ error: 'Ingresa un correo electrónico o número de teléfono' });
    }

    const existingUser = await dbGet('SELECT id FROM users WHERE lower(username) = ?', cleanUsername);
    if (existingUser) {
      return res.status(409).json({ error: 'Este @usuario ya está registrado. Elige otro.', field: 'username' });
    }

    if (cleanEmail) {
      const existingEmail = await dbGet('SELECT id FROM users WHERE email IS NOT NULL AND lower(email) = ?', cleanEmail);
      if (existingEmail) {
        return res.status(409).json({
          error: 'Este correo electrónico ya está asociado a otra cuenta. Solo se permite una cuenta por correo.',
          field: 'email',
        });
      }
    }

    if (cleanPhone) {
      const existingPhone = await dbGet(
        `SELECT id FROM users WHERE phone IS NOT NULL AND (phone = ? OR ${NORMALIZED_PHONE_SQL} = ?)`,
        cleanPhone,
        cleanPhone
      );
      if (existingPhone) {
        return res.status(409).json({
          error: 'Este número de teléfono ya está asociado a otra cuenta. Solo se permite una cuenta por número.',
          field: 'phone',
        });
      }
    }

    const now = Date.now();
    const initials = (display_name || cleanUsername).slice(0, 2).toUpperCase();
    const avatarSvg = `data:image/svg+xml;utf8,${encodeURIComponent(
      `<svg xmlns="http://www.w3.org/2000/svg" width="240" height="240" viewBox="0 0 240 240"><rect width="240" height="240" rx="32" fill="#f59e0b"/><text x="50%" y="54%" dominant-baseline="middle" text-anchor="middle" fill="#09090b" font-family="Arial Black" font-size="88" font-weight="900">${initials}</text></svg>`
    )}`;

    const result = await dbRun(
      `
      INSERT INTO users (username, email, phone, password_hash, display_name, mc_alias, bio, location, avatar_url, cover_type, created_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'image', ?)
    `,
      cleanUsername,
      cleanEmail,
      cleanPhone,
      hashPassword(password),
      (display_name || cleanUsername).trim(),
      (mc_alias || '').trim(),
      'Nuevo miembro en Rappers Socials 🎤🔥',
      (location || 'Underground Worldwide').trim(),
      avatarSvg,
      now
    );

    const userId = result.lastInsertRowid;
    await joinGlobalCypher(userId);
    const token = await createSession(userId);
    const user = await dbGet('SELECT * FROM users WHERE id = ?', userId);

    res.status(201).json({ token, user: sanitizeUser(user, { includePrivateDetails: true }) });
  } catch (err) {
    console.error('POST /auth/register error:', err);
    res.status(500).json({ error: 'Error al registrar usuario' });
  }
});

router.post('/login', loginIpLimiter, loginIdLimiter, async (req, res) => {
  try {
    const { identifier, password, reactivate } = req.body || {};
    const idClean = normalizeUsernameInput(identifier);
    const idPhone = normalizePhone(idClean) || idClean;
    if (!idClean || !password) {
      return res.status(400).json({ error: 'Ingresa usuario/correo/teléfono y contraseña' });
    }

    const user = await dbGet(
      `
      SELECT * FROM users
      WHERE lower(username) = lower(?)
         OR lower(email) = lower(?)
         OR phone = ?
         OR (phone IS NOT NULL AND ${NORMALIZED_PHONE_SQL} = ?)
      LIMIT 1
    `,
      idClean,
      idClean,
      idClean,
      idPhone
    );

    const invalidCredentials = () =>
      res.status(401).json({
        code: 'INVALID_CREDENTIALS',
        error: 'Credenciales inválidas. Verifica tu usuario, correo o teléfono y contraseña.',
      });

    if (!user) {
      dummyVerifyPassword(password);
      return invalidCredentials();
    }

    if (!user.password_hash) {
      dummyVerifyPassword(password);
      return invalidCredentials();
    }

    if (!verifyPassword(password, user.password_hash)) {
      return invalidCredentials();
    }

    if (Number(user.is_active ?? 1) === 0) {
      if (reactivate === true) {
        await dbRun('UPDATE users SET is_active = 1 WHERE id = ?', user.id);
        user.is_active = 1;
      } else {
        return res.status(403).json({
          code: 'ACCOUNT_DEACTIVATED',
          error: 'Tu cuenta está desactivada temporalmente. ¿Quieres reactivarla ahora?',
        });
      }
    }

    await joinGlobalCypher(user.id);
    const token = await createSession(user.id);
    res.json({ token, user: sanitizeUser(user, { includePrivateDetails: true }) });
  } catch (err) {
    console.error('POST /auth/login error:', err);
    res.status(500).json({ error: 'Error al iniciar sesión' });
  }
});

router.post('/oauth', oauthLimiter, async (req, res) => {
  try {
    const { provider, email, displayName, username } = req.body || {};
    const allowedProviders = ['google', 'spotify', 'apple'];
    if (!allowedProviders.includes(provider)) {
      return res.status(400).json({ error: 'Proveedor no soportado' });
    }

    const cleanEmail = (email || `${provider}_mc@rapperssocials.com`).trim().toLowerCase();
    let user = await dbGet(
      'SELECT * FROM users WHERE lower(email) = ? OR (oauth_provider = ? AND oauth_id = ?)',
      cleanEmail,
      provider,
      cleanEmail
    );

    if (!user) {
      const baseName = (username || displayName || cleanEmail.split('@')[0])
        .toLowerCase()
        .replace(/[^a-z0-9_]/g, '_')
        .slice(0, 20);
      let candidate = baseName || `${provider}_mc`;
      let suffix = 1;
      while (await dbGet('SELECT id FROM users WHERE username = ?', candidate)) {
        candidate = `${baseName}_${suffix++}`;
      }

      const name = (displayName || candidate).trim();
      const initials = name.slice(0, 2).toUpperCase();
      const colorMap = { google: '#ef4444', spotify: '#22c55e', apple: '#a855f7' };
      const avatarSvg = `data:image/svg+xml;utf8,${encodeURIComponent(
        `<svg xmlns="http://www.w3.org/2000/svg" width="240" height="240" viewBox="0 0 240 240"><rect width="240" height="240" rx="32" fill="${colorMap[provider]}"/><text x="50%" y="54%" dominant-baseline="middle" text-anchor="middle" fill="#ffffff" font-family="Arial Black" font-size="88" font-weight="900">${initials}</text></svg>`
      )}`;

      const resInsert = await dbRun(
        `
        INSERT INTO users (username, email, oauth_provider, oauth_id, display_name, mc_alias, bio, location, avatar_url, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      `,
        candidate,
        cleanEmail,
        provider,
        cleanEmail,
        name,
        `${provider.toUpperCase()} Verified MC`,
        `Conectado vía ${provider.toUpperCase()} en Rappers Socials 🎧🎤`,
        'Global Hip-Hop Network',
        avatarSvg,
        Date.now()
      );
      user = await dbGet('SELECT * FROM users WHERE id = ?', resInsert.lastInsertRowid);
    } else if (Number(user.is_active ?? 1) === 0) {
      if (req.body?.reactivate === true) {
        await dbRun('UPDATE users SET is_active = 1 WHERE id = ?', user.id);
        user.is_active = 1;
      } else {
        return res.status(403).json({
          code: 'ACCOUNT_DEACTIVATED',
          error: 'Tu cuenta está desactivada temporalmente. Puedes reactivarla ahora.',
        });
      }
    }

    await joinGlobalCypher(user.id);
    const token = await createSession(user.id);
    res.json({ token, user: sanitizeUser(user, { includePrivateDetails: true }) });
  } catch (err) {
    console.error('POST /auth/oauth error:', err);
    res.status(500).json({ error: 'Error al autenticar con proveedor' });
  }
});

router.post('/forgot-password', forgotIpLimiter, forgotEmailLimiter, async (req, res) => {
  try {
    const email = (req.body?.email || '').trim().toLowerCase();
    if (!email || !email.includes('@')) {
      return res.status(400).json({ error: 'Ingresa un correo electrónico válido' });
    }

    const mailWebhookUrl = (process.env.MAIL_WEBHOOK_URL || '').trim();
    const mailWebhookSecret = (process.env.MAIL_WEBHOOK_SECRET || '').trim();
    const brevoKey = (process.env.BREVO_API_KEY || '').trim();
    const resendKey = (process.env.RESEND_API_KEY || '').trim();
    const emailFrom = (process.env.EMAIL_FROM || '').trim();

    if (!mailWebhookUrl && !brevoKey && !resendKey) {
      return res.status(503).json({
        emailConfigured: false,
        error:
          'Falta configurar el envío de correos en Blitz.cloud (MAIL_WEBHOOK_URL gratis con tu Gmail vía Google Apps Script). Mientras tanto puedes iniciar sesión usando tu correo electrónico.',
      });
    }

    if (!mailWebhookUrl && brevoKey && !emailFrom) {
      return res.status(503).json({
        emailConfigured: false,
        error: 'Falta configurar EMAIL_FROM en Blitz.cloud con tu correo remitente verificado.',
      });
    }

    const user = await dbGet('SELECT id, username, display_name, email FROM users WHERE lower(email) = ? LIMIT 1', email);
    if (!user) {
      // Do not enumerate whether the email exists
      return res.json({
        ok: true,
        emailConfigured: true,
        message: 'Si ese correo está registrado, enviamos tu @usuario y un código de 6 dígitos (válido por 15 min).',
      });
    }

    const now = Date.now();
    const recentReset = await dbGet(
      'SELECT created_at FROM password_resets WHERE user_id = ? AND created_at > ? ORDER BY created_at DESC LIMIT 1',
      user.id,
      now - RESET_COOLDOWN_MS
    );
    if (recentReset) {
      return res.json({
        ok: true,
        emailConfigured: true,
        message: 'Si ese correo está registrado, enviamos tu @usuario y un código de 6 dígitos (válido por 15 min).',
      });
    }

    const code = String(crypto.randomInt(100000, 999999));
    const hashedCode = hashResetCode(code);
    const expiresAt = now + 15 * 60 * 1000;

    await dbRun('DELETE FROM password_resets WHERE user_id = ? AND used = 0', user.id);
    await dbRun(
      'INSERT INTO password_resets (user_id, email, code, attempts, expires_at, used, created_at) VALUES (?, ?, ?, 0, ?, 0, ?)',
      user.id,
      email,
      hashedCode,
      expiresAt,
      now
    );

    const html = `
      <div style="font-family:sans-serif;background:#0b0a12;color:#f5f5f5;padding:24px;border-radius:12px;">
        <h2 style="color:#FFC400;margin:0 0 12px;">Rappers Socials — Recuperación de cuenta</h2>
        <p>Hola <strong>${user.display_name}</strong>,</p>
        <p>Tu nombre de usuario es: <strong style="color:#00D9F5;">@${user.username}</strong></p>
        <p>Tu código de recuperación (válido por 15 minutos) es:</p>
        <div style="font-size:28px;font-weight:800;letter-spacing:6px;color:#FFC400;background:#1a1728;padding:12px 18px;border-radius:10px;display:inline-block;">${code}</div>
        <p style="color:#9a96ae;font-size:12px;margin-top:18px;">Si no solicitaste esto, ignora este correo.</p>
      </div>
    `;

    if (mailWebhookUrl) {
      const resp = await fetch(mailWebhookUrl, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          secret: mailWebhookSecret,
          to: user.email,
          subject: 'Recupera tu usuario y contraseña — Rappers Socials',
          html,
          text: `Hola ${user.display_name}. Tu usuario es @${user.username}. Tu código de recuperación es: ${code} (válido 15 min).`,
        }),
        signal: AbortSignal.timeout(15000),
      });

      if (!resp.ok) {
        throw new Error(`Error del webhook de correo (HTTP ${resp.status})`);
      }
      const data = await resp.json().catch(() => ({}));
      if (data?.error) {
        throw new Error(data.error);
      }
    } else if (brevoKey) {
      const fromMatch = emailFrom.match(/^(.*)<([^>]+)>$/);
      const sender = fromMatch
        ? { name: fromMatch[1].trim() || 'Rappers Socials', email: fromMatch[2].trim() }
        : { name: 'Rappers Socials', email: emailFrom };

      const resp = await fetch('https://api.brevo.com/v3/smtp/email', {
        method: 'POST',
        headers: {
          'api-key': brevoKey,
          'Content-Type': 'application/json',
          Accept: 'application/json',
        },
        body: JSON.stringify({
          sender,
          to: [{ email: user.email, name: user.display_name }],
          subject: 'Recupera tu usuario y contraseña — Rappers Socials',
          htmlContent: html,
        }),
        signal: AbortSignal.timeout(10000),
      });

      if (!resp.ok) {
        const errData = await resp.json().catch(() => ({}));
        throw new Error(errData?.message || `Error Brevo (HTTP ${resp.status})`);
      }
    } else {
      const resp = await fetch('https://api.resend.com/emails', {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${resendKey}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          from: emailFrom || 'Rappers Socials <onboarding@resend.dev>',
          to: [user.email],
          subject: 'Recupera tu usuario y contraseña — Rappers Socials',
          html,
        }),
        signal: AbortSignal.timeout(10000),
      });

      if (!resp.ok) {
        const errData = await resp.json().catch(() => ({}));
        throw new Error(errData?.message || `Error Resend (HTTP ${resp.status})`);
      }
    }

    res.json({
      ok: true,
      emailConfigured: true,
      message: 'Si ese correo está registrado, enviamos tu @usuario y un código de 6 dígitos (válido por 15 min).',
    });
  } catch (err) {
    console.error('POST /auth/forgot-password error:', err);
    res.status(500).json({ error: err.message || 'No se pudo enviar el correo de recuperación' });
  }
});

router.post('/reset-password', resetIpLimiter, async (req, res) => {
  try {
    const email = (req.body?.email || '').trim().toLowerCase();
    const code = String(req.body?.code || '').trim();
    const newPassword = String(req.body?.newPassword || '');

    const pwdCheck = validatePassword(newPassword);
    if (!email || !/^\d{6}$/.test(code) || !pwdCheck.valid) {
      return res.status(400).json({
        error: !email || !/^\d{6}$/.test(code)
          ? 'Ingresa tu correo y el código de 6 dígitos.'
          : pwdCheck.error,
      });
    }

    const row = await dbGet(
      `
      SELECT * FROM password_resets
      WHERE lower(email) = ? AND used = 0 AND expires_at > ?
      ORDER BY created_at DESC LIMIT 1
    `,
      email,
      Date.now()
    );

    if (!row) {
      return res.status(400).json({ error: 'Código inválido o expirado. Solicita uno nuevo.' });
    }

    const currentAttempts = Number(row.attempts || 0);
    if (currentAttempts >= MAX_RESET_ATTEMPTS) {
      await dbRun('UPDATE password_resets SET used = 1 WHERE id = ?', row.id);
      return res.status(429).json({ error: 'Demasiados intentos fallidos. Solicita un nuevo código.' });
    }

    if (!verifyResetCode(code, row.code)) {
      const nextAttempts = currentAttempts + 1;
      if (nextAttempts >= MAX_RESET_ATTEMPTS) {
        await dbRun('UPDATE password_resets SET attempts = ?, used = 1 WHERE id = ?', nextAttempts, row.id);
        console.warn(`[security] password_reset locked after ${nextAttempts} failed attempts (user_id=${row.user_id})`);
        return res.status(429).json({ error: 'Demasiados intentos fallidos. Solicita un nuevo código.' });
      }
      await dbRun('UPDATE password_resets SET attempts = ? WHERE id = ?', nextAttempts, row.id);
      return res.status(400).json({ error: 'Código inválido o expirado. Solicita uno nuevo.' });
    }

    await dbRun('UPDATE users SET password_hash = ? WHERE id = ?', hashPassword(newPassword), row.user_id);
    await dbRun('UPDATE password_resets SET used = 1 WHERE user_id = ?', row.user_id);
    await dbRun('DELETE FROM sessions WHERE user_id = ?', row.user_id);

    const user = await dbGet('SELECT * FROM users WHERE id = ?', row.user_id);
    const token = await createSession(row.user_id);
    res.json({ ok: true, token, user: sanitizeUser(user, { includePrivateDetails: true }) });
  } catch (err) {
    console.error('POST /auth/reset-password error:', err);
    res.status(500).json({ error: 'Error al restablecer la contraseña' });
  }
});

router.get('/me', requireAuth, (req, res) => {
  res.json({ user: req.user });
});

router.post('/logout', requireAuth, async (req, res) => {
  try {
    await dbRun('DELETE FROM sessions WHERE token = ?', req.token);
    res.json({ ok: true });
  } catch (err) {
    console.error('POST /auth/logout error:', err);
    res.status(500).json({ error: 'Error al cerrar sesión' });
  }
});

export default router;
