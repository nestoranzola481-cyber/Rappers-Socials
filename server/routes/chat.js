import fs from 'node:fs';
import path from 'node:path';
import { Router } from 'express';
import { dbAll, dbGet, dbRun, PRIVATE_UPLOADS_DIR } from '../db.js';
import { getUserByToken, requireAuth } from '../auth.js';
import {
  chatMediaUpload,
  fontUpload,
  inferMediaType,
  storePrivateChatFile,
  storeUploadedFile,
  UploadValidationError,
} from '../upload.js';
import {
  isSafeAttachmentFilename,
  parsePositiveInt,
  sanitizeSafeUrl,
  signAttachmentPath,
  verifyAttachmentSignature,
} from '../security.js';

const MAX_GROUP_MEMBERS = 50;

function signMessage(msg) {
  if (!msg) return msg;
  return {
    ...msg,
    media_url: signAttachmentPath(msg.media_url),
  };
}

export function createChatRouter(broadcastToUsers) {
  const router = Router();

  // Protected private chat attachment download/streaming endpoint
  router.get('/attachments/:convId/:filename', async (req, res) => {
    try {
      const convId = parsePositiveInt(req.params.convId);
      const filename = String(req.params.filename || '');
      if (!convId || !isSafeAttachmentFilename(filename)) {
        return res.status(400).json({ error: 'Adjunto inválido' });
      }

      const hasValidSig = verifyAttachmentSignature(convId, filename, req.query.exp, req.query.sig);
      if (!hasValidSig) {
        const authHeader = req.headers.authorization || '';
        const token = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : req.query.token;
        const user = await getUserByToken(token);
        if (!user) {
          return res.status(401).json({ error: 'No autorizado' });
        }
        const isMember = await dbGet(
          'SELECT 1 FROM conversation_members WHERE conversation_id = ? AND user_id = ?',
          convId,
          user.id
        );
        if (!isMember) {
          return res.status(403).json({ error: 'No perteneces a esta conversación' });
        }
      }

      const chatDir = path.resolve(PRIVATE_UPLOADS_DIR, 'chat');
      const fullPath = path.resolve(chatDir, filename);
      if (!fullPath.startsWith(chatDir + path.sep) || !fs.existsSync(fullPath)) {
        return res.status(404).json({ error: 'Archivo no encontrado' });
      }

      res.setHeader('X-Content-Type-Options', 'nosniff');
      res.setHeader('Cache-Control', 'private, max-age=300');
      if (req.query.download === '1') {
        res.setHeader('Content-Disposition', `attachment; filename="${filename}"`);
      } else {
        res.setHeader('Content-Disposition', 'inline');
      }
      res.sendFile(fullPath);
    } catch (err) {
      console.error('GET /chat/attachments error:', err);
      res.status(500).json({ error: 'Error al leer adjunto' });
    }
  });

  router.get('/conversations', requireAuth, async (req, res) => {
    try {
      const convs = await dbAll(
        `
        SELECT c.*,
          (SELECT content FROM messages m WHERE m.conversation_id = c.id ORDER BY m.created_at DESC LIMIT 1) as last_message,
          (SELECT media_type FROM messages m WHERE m.conversation_id = c.id ORDER BY m.created_at DESC LIMIT 1) as last_media_type,
          (SELECT created_at FROM messages m WHERE m.conversation_id = c.id ORDER BY m.created_at DESC LIMIT 1) as last_message_at,
          (SELECT COUNT(*) FROM messages m WHERE m.conversation_id = c.id) as message_count
        FROM conversations c
        JOIN conversation_members cm ON cm.conversation_id = c.id
        WHERE cm.user_id = ?
        ORDER BY COALESCE(last_message_at, c.created_at) DESC
      `,
        req.user.id
      );

      const enriched = await Promise.all(
        convs.map(async (c) => {
          const members = await dbAll(
            `
            SELECT u.id, u.username, u.display_name, u.avatar_url, u.is_verified
            FROM conversation_members cm
            JOIN users u ON u.id = cm.user_id
            WHERE cm.conversation_id = ?
          `,
            c.id
          );

          const peer = c.type === 'direct' ? members.find((m) => m.id !== req.user.id) || members[0] : null;
          return {
            ...c,
            display_title: c.title || peer?.display_name || 'Cypher Chat',
            display_avatar: c.avatar_url || peer?.avatar_url || '',
            members,
          };
        })
      );

      res.json({ conversations: enriched });
    } catch (err) {
      console.error('GET /chat/conversations error:', err);
      res.status(500).json({ error: 'Error al cargar conversaciones' });
    }
  });

  router.post('/conversations/direct', requireAuth, async (req, res) => {
    try {
      const targetUserId = parsePositiveInt(req.body?.userId);
      if (!targetUserId || targetUserId === Number(req.user.id)) {
        return res.status(400).json({ error: 'Usuario destino inválido' });
      }

      const targetUser = await dbGet(
        'SELECT id FROM users WHERE id = ? AND COALESCE(is_active, 1) = 1 AND COALESCE(is_bot, 0) = 0',
        targetUserId
      );
      if (!targetUser) {
        return res.status(404).json({ error: 'Usuario no disponible para chat privado' });
      }

      const existing = await dbGet(
        `
        SELECT c.id FROM conversations c
        JOIN conversation_members cm1 ON cm1.conversation_id = c.id AND cm1.user_id = ?
        JOIN conversation_members cm2 ON cm2.conversation_id = c.id AND cm2.user_id = ?
        WHERE c.type = 'direct'
        LIMIT 1
      `,
        req.user.id,
        targetUserId
      );

      if (existing) {
        return res.json({ conversationId: existing.id });
      }

      const now = Date.now();
      const info = await dbRun("INSERT INTO conversations (type, title, created_at) VALUES ('direct', '', ?)", now);
      await dbRun('INSERT INTO conversation_members (conversation_id, user_id, joined_at) VALUES (?, ?, ?)', info.lastInsertRowid, req.user.id, now);
      await dbRun('INSERT INTO conversation_members (conversation_id, user_id, joined_at) VALUES (?, ?, ?)', info.lastInsertRowid, targetUserId, now);

      res.status(201).json({ conversationId: info.lastInsertRowid });
    } catch (err) {
      console.error('POST /chat/conversations/direct error:', err);
      res.status(500).json({ error: 'Error al iniciar chat directo' });
    }
  });

  router.post('/conversations/group', requireAuth, async (req, res) => {
    try {
      const { title, memberIds = [] } = req.body || {};
      const cleanTitle = String(title || '').trim();
      if (!cleanTitle) return res.status(400).json({ error: 'Título requerido' });
      if (cleanTitle.length > 80) return res.status(400).json({ error: 'El título no puede superar 80 caracteres' });
      if (!Array.isArray(memberIds)) return res.status(400).json({ error: 'Lista de miembros inválida' });

      const requestedIds = [...new Set(memberIds.map(parsePositiveInt).filter((id) => id && id !== Number(req.user.id)))];
      if (requestedIds.length + 1 > MAX_GROUP_MEMBERS) {
        return res.status(400).json({ error: `Máximo ${MAX_GROUP_MEMBERS} miembros por sala grupal` });
      }

      const validMemberIds = [Number(req.user.id)];
      if (requestedIds.length > 0) {
        const placeholders = requestedIds.map(() => '?').join(',');
        const validRows = await dbAll(
          `SELECT id FROM users WHERE id IN (${placeholders}) AND COALESCE(is_active, 1) = 1 AND COALESCE(is_bot, 0) = 0`,
          ...requestedIds
        );
        for (const r of validRows) validMemberIds.push(Number(r.id));
      }

      const now = Date.now();
      const info = await dbRun("INSERT INTO conversations (type, title, created_at) VALUES ('group', ?, ?)", cleanTitle, now);
      for (const uid of validMemberIds) {
        await dbRun(
          'INSERT OR IGNORE INTO conversation_members (conversation_id, user_id, joined_at) VALUES (?, ?, ?)',
          info.lastInsertRowid,
          uid,
          now
        );
      }

      res.status(201).json({
        conversationId: info.lastInsertRowid,
        membersAdded: validMemberIds.length,
        ignoredCount: Math.max(0, requestedIds.length - (validMemberIds.length - 1)),
      });
    } catch (err) {
      console.error('POST /chat/conversations/group error:', err);
      res.status(500).json({ error: 'Error al crear sala grupal' });
    }
  });

  router.get('/conversations/:id/messages', requireAuth, async (req, res) => {
    try {
      const convId = parsePositiveInt(req.params.id);
      if (!convId) return res.status(400).json({ error: 'Conversación inválida' });
      const isMember = await dbGet('SELECT 1 FROM conversation_members WHERE conversation_id = ? AND user_id = ?', convId, req.user.id);
      if (!isMember) return res.status(403).json({ error: 'No perteneces a esta conversación' });

      const q = (req.query.q || '').trim().toLowerCase();
      const limit = Math.min(Math.max(Number(req.query.limit) || 500, 1), 2000);

      let rows = await dbAll(
        `
        SELECT m.*, u.username, u.display_name, u.avatar_url, u.is_verified
        FROM messages m
        JOIN users u ON u.id = m.sender_id
        WHERE m.conversation_id = ?
        ORDER BY m.created_at ASC
        LIMIT ?
      `,
        convId,
        limit
      );

      if (q) {
        rows = rows.filter(
          (m) =>
            (m.content || '').toLowerCase().includes(q) ||
            (m.display_name || '').toLowerCase().includes(q)
        );
      }

      res.json({ messages: rows.map(signMessage) });
    } catch (err) {
      console.error('GET /chat/conversations/:id/messages error:', err);
      res.status(500).json({ error: 'Error al cargar mensajes' });
    }
  });

  router.post('/conversations/:id/messages', requireAuth, chatMediaUpload.single('file'), async (req, res, next) => {
    try {
      const convId = parsePositiveInt(req.params.id);
      if (!convId) return res.status(400).json({ error: 'Conversación inválida' });
      const isMember = await dbGet('SELECT 1 FROM conversation_members WHERE conversation_id = ? AND user_id = ?', convId, req.user.id);
      if (!isMember) {
        if (req.file?.path) fs.promises.unlink(req.file.path).catch(() => {});
        return res.status(403).json({ error: 'No perteneces a esta conversación' });
      }

      const {
        content = '',
        media_url = '',
        media_type = 'none',
        font_family = 'Space Grotesk',
        font_color = '#f4f4f5',
      } = req.body || {};

      let finalMediaUrl = '';
      let finalMediaType = 'none';

      if (req.file) {
        finalMediaUrl = await storePrivateChatFile(req.file, convId);
        finalMediaType = req.file.detectedMediaType || inferMediaType(req.file.mimetype, req.file.originalname);
      } else if (String(media_url || '').trim()) {
        const safeUrl = sanitizeSafeUrl(media_url, { allowRelative: true, allowHttp: false });
        if (!safeUrl.ok) {
          return res.status(400).json({ error: `URL multimedia rechazada: ${safeUrl.error}` });
        }
        finalMediaUrl = safeUrl.url;
        const allowedTypes = ['image', 'video', 'audio'];
        finalMediaType = allowedTypes.includes(media_type) ? media_type : 'audio';
      }

      const cleanContent = String(content || '').trim().slice(0, 4000);
      if (!cleanContent && !finalMediaUrl) {
        return res.status(400).json({ error: 'Mensaje vacío' });
      }

      const safeFontColor = /^#[0-9a-fA-F]{3,8}$/.test(String(font_color)) ? String(font_color) : '#f4f4f5';
      const safeFontFamily = String(font_family || 'Space Grotesk').replace(/[;"'<>]/g, '').slice(0, 64) || 'Space Grotesk';

      const now = Date.now();
      const info = await dbRun(
        `
        INSERT INTO messages (conversation_id, sender_id, content, media_url, media_type, font_family, font_color, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
      `,
        convId,
        req.user.id,
        cleanContent,
        finalMediaUrl,
        finalMediaType === 'gif' ? 'image' : finalMediaType,
        safeFontFamily,
        safeFontColor,
        now
      );

      const rawMsg = await dbGet(
        `
        SELECT m.*, u.username, u.display_name, u.avatar_url, u.is_verified
        FROM messages m JOIN users u ON u.id = m.sender_id WHERE m.id = ?
      `,
        info.lastInsertRowid
      );
      const msg = signMessage(rawMsg);

      const members = await dbAll('SELECT user_id FROM conversation_members WHERE conversation_id = ?', convId);
      const memberIds = members.map((m) => m.user_id);

      broadcastToUsers(memberIds, {
        type: 'chat_message',
        conversationId: convId,
        message: msg,
      });

      const conv = await dbGet('SELECT type FROM conversations WHERE id = ?', convId);
      if (conv?.type === 'direct') {
        for (const uid of memberIds) {
          if (uid !== req.user.id) {
            await dbRun(
              `
              INSERT INTO notifications (user_id, actor_id, type, title, body, link_tab, target_id, created_at)
              VALUES (?, ?, 'message', ?, ?, 'chat', ?, ?)
            `,
              uid,
              req.user.id,
              `Mensaje nuevo de ${req.user.display_name}`,
              cleanContent.slice(0, 90) || `Envió un archivo (${finalMediaType})`,
              convId,
              now
            );
          }
        }
      }

      res.status(201).json({ message: msg });
    } catch (err) {
      if (err instanceof UploadValidationError) return next(err);
      console.error('POST /chat/conversations/:id/messages error:', err);
      res.status(500).json({ error: 'Error al enviar mensaje' });
    }
  });

  router.put('/conversations/:id/messages/:messageId', requireAuth, async (req, res) => {
    try {
      const convId = parsePositiveInt(req.params.id);
      const messageId = parsePositiveInt(req.params.messageId);
      if (!convId || !messageId) return res.status(400).json({ error: 'ID inválido' });
      const content = String(req.body?.content || '').trim().slice(0, 4000);

      const existing = await dbGet(
        'SELECT * FROM messages WHERE id = ? AND conversation_id = ? AND sender_id = ?',
        messageId,
        convId,
        req.user.id
      );
      if (!existing) {
        return res.status(404).json({ error: 'Mensaje no encontrado o no te pertenece' });
      }
      if (!content && (!existing.media_url || existing.media_type === 'none')) {
        return res.status(400).json({ error: 'El mensaje no puede quedar vacío' });
      }

      await dbRun(
        'UPDATE messages SET content = ?, edited_at = ? WHERE id = ? AND sender_id = ?',
        content,
        Date.now(),
        messageId,
        req.user.id
      );

      const updatedRaw = await dbGet(
        `
        SELECT m.*, u.username, u.display_name, u.avatar_url, u.is_verified
        FROM messages m JOIN users u ON u.id = m.sender_id WHERE m.id = ?
      `,
        messageId
      );
      const updated = signMessage(updatedRaw);

      const members = await dbAll('SELECT user_id FROM conversation_members WHERE conversation_id = ?', convId);
      broadcastToUsers(
        members.map((m) => m.user_id),
        {
          type: 'chat_message_updated',
          conversationId: convId,
          message: updated,
        }
      );

      res.json({ message: updated });
    } catch (err) {
      console.error('PUT /chat/conversations/:id/messages/:messageId error:', err);
      res.status(500).json({ error: 'Error al editar mensaje' });
    }
  });

  router.delete('/conversations/:id/messages/:messageId', requireAuth, async (req, res) => {
    try {
      const convId = parsePositiveInt(req.params.id);
      const messageId = parsePositiveInt(req.params.messageId);
      if (!convId || !messageId) return res.status(400).json({ error: 'ID inválido' });

      const existing = await dbGet(
        'SELECT id FROM messages WHERE id = ? AND conversation_id = ? AND sender_id = ?',
        messageId,
        convId,
        req.user.id
      );
      if (!existing) {
        return res.status(404).json({ error: 'Mensaje no encontrado o no te pertenece' });
      }

      await dbRun('DELETE FROM messages WHERE id = ? AND sender_id = ?', messageId, req.user.id);

      const members = await dbAll('SELECT user_id FROM conversation_members WHERE conversation_id = ?', convId);
      broadcastToUsers(
        members.map((m) => m.user_id),
        {
          type: 'chat_message_deleted',
          conversationId: convId,
          messageId,
        }
      );

      res.json({ ok: true, messageId });
    } catch (err) {
      console.error('DELETE /chat/conversations/:id/messages/:messageId error:', err);
      res.status(500).json({ error: 'Error al eliminar mensaje' });
    }
  });

  router.get('/conversations/:id/export', requireAuth, async (req, res) => {
    try {
      const convId = parsePositiveInt(req.params.id);
      if (!convId) return res.status(400).json({ error: 'Conversación inválida' });
      const isMember = await dbGet('SELECT 1 FROM conversation_members WHERE conversation_id = ? AND user_id = ?', convId, req.user.id);
      if (!isMember) return res.status(403).json({ error: 'No autorizado' });

      const conv = await dbGet('SELECT * FROM conversations WHERE id = ?', convId);
      const messages = await dbAll(
        `
        SELECT m.id, m.content, m.media_url, m.media_type, m.font_family, m.created_at, u.username, u.display_name
        FROM messages m JOIN users u ON u.id = m.sender_id
        WHERE m.conversation_id = ?
        ORDER BY m.created_at ASC
      `,
        convId
      );

      res.setHeader('Content-Disposition', `attachment; filename="rappers-chat-${convId}-history.json"`);
      res.json({
        exportedAt: new Date().toISOString(),
        conversation: conv,
        totalMessages: messages.length,
        messages: messages.map(signMessage),
      });
    } catch (err) {
      console.error('GET /chat/conversations/:id/export error:', err);
      res.status(500).json({ error: 'Error al exportar historial' });
    }
  });

  // Custom External Fonts (URL or downloaded .ttf/.otf/.woff2 file)
  router.get('/fonts', requireAuth, async (req, res) => {
    try {
      const fonts = await dbAll('SELECT * FROM custom_fonts WHERE user_id = ? ORDER BY created_at DESC', req.user.id);
      res.json({ fonts });
    } catch (err) {
      console.error('GET /chat/fonts error:', err);
      res.status(500).json({ error: 'Error al cargar fuentes' });
    }
  });

  router.post('/fonts/url', requireAuth, async (req, res) => {
    try {
      const { name, source_url, font_family } = req.body || {};
      if (!name?.trim() || !source_url?.trim()) {
        return res.status(400).json({ error: 'Nombre y URL de fuente requeridos' });
      }
      const safeUrl = sanitizeSafeUrl(source_url, { allowRelative: false, allowHttp: false });
      if (!safeUrl.ok) {
        return res.status(400).json({ error: `URL de fuente rechazada: ${safeUrl.error}` });
      }
      const family = String(font_family || name).replace(/[;"'<>]/g, '').trim().slice(0, 64);
      const info = await dbRun(
        `
        INSERT INTO custom_fonts (user_id, name, source_type, source_url, font_family, created_at)
        VALUES (?, ?, 'url', ?, ?, ?)
      `,
        req.user.id,
        name.trim().slice(0, 64),
        safeUrl.url,
        family,
        Date.now()
      );

      const font = await dbGet('SELECT * FROM custom_fonts WHERE id = ?', info.lastInsertRowid);
      res.status(201).json({ font });
    } catch (err) {
      console.error('POST /chat/fonts/url error:', err);
      res.status(500).json({ error: 'Error al agregar fuente' });
    }
  });

  router.post('/fonts/upload', requireAuth, fontUpload.single('file'), async (req, res, next) => {
    try {
      if (!req.file) return res.status(400).json({ error: 'Sube un archivo .ttf, .otf, .woff o .woff2' });
      const rawName = (req.body?.name || req.file.originalname.replace(/\.[^.]+$/, '')).trim().slice(0, 64);
      const fontFamily = `Custom_${rawName.replace(/[^a-zA-Z0-9]/g, '_')}_${Date.now()}`;
      const sourceUrl = await storeUploadedFile(req.file, 'fonts');

      const info = await dbRun(
        `
        INSERT INTO custom_fonts (user_id, name, source_type, source_url, font_family, created_at)
        VALUES (?, ?, 'file', ?, ?, ?)
      `,
        req.user.id,
        rawName,
        sourceUrl,
        fontFamily,
        Date.now()
      );

      const font = await dbGet('SELECT * FROM custom_fonts WHERE id = ?', info.lastInsertRowid);
      res.status(201).json({ font });
    } catch (err) {
      if (err instanceof UploadValidationError) return next(err);
      console.error('POST /chat/fonts/upload error:', err);
      res.status(500).json({ error: 'Error al subir fuente' });
    }
  });

  router.delete('/fonts/:id', requireAuth, async (req, res) => {
    try {
      await dbRun('DELETE FROM custom_fonts WHERE id = ? AND user_id = ?', Number(req.params.id), req.user.id);
      res.json({ ok: true });
    } catch (err) {
      console.error('DELETE /chat/fonts/:id error:', err);
      res.status(500).json({ error: 'Error al eliminar fuente' });
    }
  });

  return router;
}
