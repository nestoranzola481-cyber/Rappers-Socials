import http from 'node:http';
import path from 'node:path';
import fs from 'node:fs';
import { fileURLToPath } from 'node:url';
import express from 'express';
import cors from 'cors';
import multer from 'multer';
import { WebSocketServer } from 'ws';
import { initDatabase, isTursoEnabled, UPLOADS_DIR } from './db.js';
import { getStorageMode, UploadValidationError } from './upload.js';
import { getUserByToken } from './auth.js';
import {
  createRateLimiter,
  createSimpleQuota,
  hasConfiguredSigningSecret,
  parsePositiveInt,
} from './security.js';
import { startNewsScheduler } from './newsFetcher.js';
import authRoutes from './routes/auth.js';
import usersRoutes from './routes/users.js';
import postsRoutes from './routes/posts.js';
import socialRoutes from './routes/social.js';
import { createChatRouter } from './routes/chat.js';
import { createNewsRouter } from './routes/news.js';
import musicRoutes from './routes/music.js';
import { createCypherRouter } from './routes/cypher.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PORT = Number(process.env.PORT || 3001);
const IS_PROD = process.env.NODE_ENV === 'production';

// Non-secret startup readiness warnings
if (IS_PROD) {
  if (!isTursoEnabled) {
    console.warn('⚠️  [config] NODE_ENV=production sin TURSO_DATABASE_URL/TURSO_AUTH_TOKEN: usando SQLite local.');
  }
  if (getStorageMode() !== 'cloudinary') {
    console.warn('⚠️  [config] NODE_ENV=production sin Cloudinary: archivos guardados en disco local.');
  }
  if (!hasConfiguredSigningSecret()) {
    console.warn('⚠️  [config] APP_SIGNING_SECRET/SESSION_SECRET no configurado: se generó clave efímera para esta sesión.');
  }
}

await initDatabase();

const app = express();
app.disable('x-powered-by');
if (process.env.TRUST_PROXY === '1' || IS_PROD) {
  app.set('trust proxy', 1);
}

// Baseline security headers
app.use((_req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'SAMEORIGIN');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  next();
});

// Strict CORS configuration (in production, empty CORS_ORIGIN allows same-origin only)
const allowedOrigins = (process.env.CORS_ORIGIN || '')
  .split(',')
  .map((s) => s.trim())
  .filter(Boolean);

if (IS_PROD && allowedOrigins.length === 0) {
  console.warn('⚠️  [config] CORS_ORIGIN vacío en producción: solo se permitirán peticiones same-origin.');
}

app.use(
  cors({
    origin(origin, callback) {
      // Allow non-browser / same-origin requests without Origin header
      if (!origin) return callback(null, true);
      if (allowedOrigins.length > 0) {
        return callback(null, allowedOrigins.includes(origin));
      }
      if (!IS_PROD) {
        return callback(null, true);
      }
      // Production with empty CORS_ORIGIN: deny cross-origin CORS headers
      return callback(null, false);
    },
    credentials: true,
  })
);

app.use(express.json({ limit: '2mb' }));

// Global API rate limiter
const apiRateLimiter = createRateLimiter({
  windowMs: 60 * 1000,
  max: 300,
  message: 'Demasiadas peticiones a la API. Espera un momento.',
});
app.use('/api', apiRateLimiter);

// Block any accidental access to private directories under /uploads
app.use('/uploads', (req, res, next) => {
  const reqPath = String(req.path || '').toLowerCase();
  if (reqPath.startsWith('/private') || reqPath.includes('..')) {
    return res.status(403).json({ error: 'Acceso denegado' });
  }
  res.setHeader('X-Content-Type-Options', 'nosniff');
  next();
});
app.use(
  '/uploads',
  express.static(UPLOADS_DIR, {
    dotfiles: 'deny',
    index: false,
    setHeaders(res) {
      res.setHeader('X-Content-Type-Options', 'nosniff');
    },
  })
);

const server = http.createServer(app);
server.headersTimeout = 20_000;
server.requestTimeout = 120_000;
server.keepAliveTimeout = 65_000;

const wss = new WebSocketServer({
  server,
  path: '/ws',
  maxPayload: 64 * 1024, // 64 KB max frame size
});

// Map userId -> Set<WebSocket>
const clientsByUser = new Map();
// Active Cypher Social live rooms: roomId -> room state
const cypherRooms = new Map();

function broadcastAll(payload) {
  const serialized = JSON.stringify(payload);
  for (const set of clientsByUser.values()) {
    for (const client of set) {
      if (client.readyState === 1) {
        client.send(serialized);
      }
    }
  }
}

function broadcastToUsers(userIds, payload) {
  const serialized = JSON.stringify(payload);
  for (const uid of userIds) {
    const set = clientsByUser.get(Number(uid));
    if (!set) continue;
    for (const client of set) {
      if (client.readyState === 1) {
        client.send(serialized);
      }
    }
  }
}

function serializeCypherRoom(room) {
  return {
    id: room.id,
    hostId: room.hostId,
    hostName: room.hostName,
    hostUsername: room.hostUsername,
    hostAvatar: room.hostAvatar,
    title: room.title,
    topic: room.topic,
    mode: room.mode,
    maxPeers: room.maxPeers,
    startedAt: room.startedAt,
    viewerCount: room.viewers.size,
    viewers: [...room.viewers.values()],
    micRequests: [...room.micRequests.values()],
    guests: [...room.guests],
  };
}

function getRoomParticipantIds(room) {
  const ids = new Set([Number(room.hostId)]);
  for (const uid of room.viewers.keys()) ids.add(Number(uid));
  return [...ids];
}

function isUserInRoom(room, userId) {
  const uid = Number(userId);
  return Number(room.hostId) === uid || room.viewers.has(uid);
}

function endCypherRoom(roomId) {
  const room = cypherRooms.get(roomId);
  if (!room) return;
  if (room.hostCloseTimer) {
    clearTimeout(room.hostCloseTimer);
    room.hostCloseTimer = null;
  }
  cypherRooms.delete(roomId);
  broadcastAll({ type: 'cypher_room_ended', roomId });
}

function removeParticipantFromCypher(room, userId) {
  const uid = Number(userId);
  const hadViewer = room.viewers.delete(uid);
  const hadReq = room.micRequests.delete(uid);
  const hadGuest = room.guests.delete(uid);
  if (hadViewer || hadReq || hadGuest) {
    broadcastToUsers(getRoomParticipantIds(room), {
      type: 'cypher_peer_left',
      roomId: room.id,
      userId: uid,
      viewerCount: room.viewers.size,
      room: serializeCypherRoom(room),
    });
  }
}

wss.on('connection', async (ws, req) => {
  try {
    const url = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
    const token = url.searchParams.get('token');
    const user = await getUserByToken(token);

    if (!user) {
      ws.close(4001, 'Unauthorized');
      return;
    }

    const uid = Number(user.id);
    const checkQuota = createSimpleQuota();
    ws.userId = uid;
    ws.userMeta = { id: uid, display_name: user.display_name, username: user.username, avatar_url: user.avatar_url };
    if (!clientsByUser.has(uid)) clientsByUser.set(uid, new Set());
    clientsByUser.get(uid).add(ws);

    // Cancel pending host auto-close timer if host reconnected quickly
    for (const room of cypherRooms.values()) {
      if (Number(room.hostId) === uid && room.hostCloseTimer) {
        clearTimeout(room.hostCloseTimer);
        room.hostCloseTimer = null;
      }
    }

    ws.send(JSON.stringify({ type: 'connected', userId: uid }));

    ws.on('message', (raw) => {
      if (!checkQuota(`all:${uid}`, 80, 5000)) {
        ws.send(JSON.stringify({ type: 'cypher_error', error: 'Demasiados mensajes. Reduce la frecuencia.' }));
        return;
      }

      let msg;
      try {
        msg = JSON.parse(String(raw));
      } catch {
        return;
      }
      if (!msg || typeof msg !== 'object' || typeof msg.type !== 'string') return;
      if (msg.roomId !== undefined && typeof msg.roomId !== 'string') return;

      const room = msg.roomId ? cypherRooms.get(msg.roomId) : null;
      if (!room) {
        if (msg.type.startsWith('cypher_')) {
          ws.send(JSON.stringify({ type: 'cypher_error', error: 'Sala no encontrada o finalizada.' }));
        }
        return;
      }

      if (msg.type === 'cypher_join') {
        if (Number(room.hostId) === uid) {
          ws.send(JSON.stringify({ type: 'cypher_room_state', room: serializeCypherRoom(room) }));
          return;
        }
        if (room.viewers.size >= room.maxPeers && !room.viewers.has(uid)) {
          ws.send(JSON.stringify({ type: 'cypher_error', roomId: room.id, error: `Sala llena (máx. ${room.maxPeers} en vivo)` }));
          return;
        }
        room.viewers.set(uid, ws.userMeta);
        const serialized = serializeCypherRoom(room);
        ws.send(JSON.stringify({ type: 'cypher_room_state', room: serialized }));
        broadcastToUsers(getRoomParticipantIds(room), {
          type: 'cypher_peer_joined',
          roomId: room.id,
          user: ws.userMeta,
          viewerCount: room.viewers.size,
          room: serialized,
        });
      } else if (msg.type === 'cypher_leave') {
        if (!isUserInRoom(room, uid)) return;
        removeParticipantFromCypher(room, uid);
      } else if (msg.type === 'cypher_signal') {
        if (!checkQuota(`sig:${uid}`, 60, 5000)) return;
        const targetId = parsePositiveInt(msg.targetUserId);
        if (!targetId || targetId === uid) return;
        if (!isUserInRoom(room, uid) || !isUserInRoom(room, targetId)) {
          ws.send(JSON.stringify({ type: 'cypher_error', roomId: room.id, error: 'No autorizado para enviar señal en esta sala.' }));
          return;
        }
        if (!msg.signal || typeof msg.signal !== 'object') return;
        broadcastToUsers([targetId], {
          type: 'cypher_signal',
          roomId: room.id,
          fromUserId: uid,
          fromUser: ws.userMeta,
          signal: msg.signal,
        });
      } else if (msg.type === 'cypher_chat') {
        if (!isUserInRoom(room, uid)) {
          ws.send(JSON.stringify({ type: 'cypher_error', roomId: room.id, error: 'Únete a la sala antes de comentar.' }));
          return;
        }
        if (!checkQuota(`chat:${uid}`, 10, 10_000)) {
          ws.send(JSON.stringify({ type: 'cypher_error', roomId: room.id, error: 'Estás enviando mensajes demasiado rápido.' }));
          return;
        }
        const cleanText = String(msg.text || '').trim().slice(0, 400);
        if (!cleanText) return;
        broadcastToUsers(getRoomParticipantIds(room), {
          type: 'cypher_chat',
          roomId: room.id,
          message: {
            id: `${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
            userId: uid,
            display_name: ws.userMeta.display_name,
            avatar_url: ws.userMeta.avatar_url,
            text: cleanText,
            created_at: Date.now(),
          },
        });
      } else if (msg.type === 'cypher_request_mic') {
        if (Number(room.hostId) === uid || !room.viewers.has(uid) || room.guests.has(uid)) return;
        if (!checkQuota(`mic:${uid}`, 5, 15_000)) return;
        room.micRequests.set(uid, ws.userMeta);
        broadcastToUsers(getRoomParticipantIds(room), {
          type: 'cypher_mic_requested',
          roomId: room.id,
          user: ws.userMeta,
          room: serializeCypherRoom(room),
        });
      } else if (msg.type === 'cypher_grant_mic') {
        const targetId = parsePositiveInt(msg.targetUserId);
        if (Number(room.hostId) !== uid || !targetId || !room.viewers.has(targetId)) {
          ws.send(JSON.stringify({ type: 'cypher_error', roomId: room.id, error: 'No autorizado para otorgar micrófono.' }));
          return;
        }
        room.micRequests.delete(targetId);
        room.guests.add(targetId);
        broadcastToUsers(getRoomParticipantIds(room), {
          type: 'cypher_mic_granted',
          roomId: room.id,
          targetUserId: targetId,
          room: serializeCypherRoom(room),
        });
      } else if (msg.type === 'cypher_revoke_mic') {
        const targetId = parsePositiveInt(msg.targetUserId);
        if (!targetId || !isUserInRoom(room, uid)) return;
        if (Number(room.hostId) !== uid && targetId !== uid) {
          ws.send(JSON.stringify({ type: 'cypher_error', roomId: room.id, error: 'No autorizado para revocar micrófono.' }));
          return;
        }
        room.micRequests.delete(targetId);
        room.guests.delete(targetId);
        broadcastToUsers(getRoomParticipantIds(room), {
          type: 'cypher_mic_revoked',
          roomId: room.id,
          targetUserId: targetId,
          room: serializeCypherRoom(room),
        });
      }
    });

    ws.on('close', () => {
      const set = clientsByUser.get(uid);
      if (set) {
        set.delete(ws);
        if (set.size === 0) {
          clientsByUser.delete(uid);
          for (const room of cypherRooms.values()) {
            removeParticipantFromCypher(room, uid);
            if (Number(room.hostId) === uid && !room.hostCloseTimer) {
              room.hostCloseTimer = setTimeout(() => {
                if (!clientsByUser.has(uid)) {
                  endCypherRoom(room.id);
                }
              }, 15000);
            }
          }
        }
      }
    });
  } catch {
    ws.close(1011, 'Server error');
  }
});

app.get('/api/health', (_req, res) => {
  res.json({
    ok: true,
    app: 'Rappers Socials',
    database: isTursoEnabled ? 'turso-cloud' : 'sqlite-local',
    storage: getStorageMode(),
    timestamp: Date.now(),
  });
});

app.use('/api/auth', authRoutes);
app.use('/api/users', usersRoutes);
app.use('/api/posts', postsRoutes);
app.use('/api/social', socialRoutes);
app.use('/api/chat', createChatRouter(broadcastToUsers));
app.use('/api/news', createNewsRouter(broadcastAll));
app.use('/api/music', musicRoutes);
app.use('/api/cypher', createCypherRouter({ cypherRooms, serializeCypherRoom, broadcastAll, endCypherRoom }));

// Serve built Vite frontend in production if dist exists
const distDir = path.resolve(__dirname, '..', 'dist');
if (fs.existsSync(distDir)) {
  app.use(express.static(distDir));
  app.get('*', (req, res, next) => {
    if (req.path.startsWith('/api') || req.path.startsWith('/uploads')) return next();
    res.sendFile(path.join(distDir, 'index.html'));
  });
}

// Structured error handler (no stack traces leaked to clients)
app.use((err, _req, res, _next) => {
  if (err instanceof UploadValidationError) {
    return res.status(err.status || 400).json({ error: err.message });
  }
  if (err instanceof multer.MulterError) {
    if (err.code === 'LIMIT_FILE_SIZE') {
      return res.status(413).json({ error: 'El archivo excede el tamaño máximo permitido.' });
    }
    return res.status(400).json({ error: `Error al subir archivo: ${err.code}` });
  }
  if (err?.type === 'entity.too.large') {
    return res.status(413).json({ error: 'La solicitud excede el límite permitido.' });
  }
  if (err?.type === 'entity.parse.failed') {
    return res.status(400).json({ error: 'JSON inválido.' });
  }
  console.error('Unhandled server error:', err);
  return res.status(500).json({ error: 'Error interno del servidor.' });
});

if (process.env.DISABLE_NEWS_SCHEDULER !== 'true') {
  startNewsScheduler(broadcastAll);
}

server.on('error', (err) => {
  if (err.code === 'EADDRINUSE') {
    console.error(`❌ El puerto ${PORT} ya está en uso. Detén la instancia anterior o usa PORT=<otro>.`);
    process.exit(1);
  }
  console.error('❌ Error del servidor:', err);
  process.exit(1);
});

server.listen(PORT, '0.0.0.0', () => {
  const mode = isTursoEnabled ? 'Turso Cloud (libSQL)' : 'SQLite Local';
  console.log(`🎤 Rappers Socials API + WebSocket running on http://localhost:${PORT} [DB: ${mode} | Storage: ${getStorageMode()}]`);
});
