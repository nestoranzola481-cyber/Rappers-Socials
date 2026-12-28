import multer from 'multer';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { PRIVATE_UPLOADS_DIR, UPLOADS_DIR } from './db.js';

export class UploadValidationError extends Error {
  constructor(message, status = 400) {
    super(message);
    this.name = 'UploadValidationError';
    this.status = status;
  }
}

const ALLOWED_MEDIA_EXTENSIONS = new Set([
  '.png', '.jpg', '.jpeg', '.gif', '.webp', '.avif',
  '.mp4', '.webm', '.mov', '.mkv',
  '.mp3', '.wav', '.ogg', '.m4a', '.flac', '.aac', '.opus',
]);

const ALLOWED_IMAGE_EXT = new Set(['.png', '.jpg', '.jpeg', '.gif', '.webp', '.avif']);
const ALLOWED_VIDEO_EXT = new Set(['.mp4', '.webm', '.mov', '.mkv']);
const ALLOWED_AUDIO_EXT = new Set(['.mp3', '.wav', '.ogg', '.m4a', '.flac', '.aac', '.opus', '.webm']);
const ALLOWED_FONT_EXTENSIONS = new Set(['.ttf', '.otf', '.woff', '.woff2']);

const BLOCKED_EXTENSIONS = new Set([
  '.svg', '.svgz', '.html', '.htm', '.xhtml', '.xml', '.js', '.mjs', '.cjs',
  '.php', '.phtml', '.sh', '.bash', '.exe', '.bat', '.cmd', '.msi', '.dll',
  '.ps1', '.py', '.rb', '.pl', '.jsp', '.asp', '.aspx',
]);

const ALLOWED_MEDIA_MIME_PREFIXES = ['image/', 'video/', 'audio/'];
const BLOCKED_MIME_SUBSTRINGS = ['svg', 'html', 'xml', 'javascript', 'ecmascript', 'php', 'x-sh'];

const ALLOWED_FONT_MIMES = new Set([
  'font/ttf', 'font/otf', 'font/woff', 'font/woff2',
  'application/font-sfnt', 'application/font-woff', 'application/font-woff2',
  'application/x-font-ttf', 'application/x-font-otf', 'application/x-font-truetype',
  'application/x-font-opentype', 'application/vnd.ms-fontobject', 'application/octet-stream',
]);

function stripBrackets(val = '') {
  let out = String(val).trim();
  if ((out.startsWith('"') && out.endsWith('"')) || (out.startsWith("'") && out.endsWith("'"))) {
    out = out.slice(1, -1).trim();
  }
  try {
    out = decodeURIComponent(out);
  } catch {
    // keep raw
  }
  while (out.startsWith('<') && out.endsWith('>')) {
    out = out.slice(1, -1).trim();
  }
  return out.replace(/^[<>]+|[<>]+$/g, '').trim();
}

function getCloudinaryConfig() {
  let cloudName = stripBrackets(process.env.CLOUDINARY_CLOUD_NAME || '');
  let apiKey = stripBrackets(process.env.CLOUDINARY_API_KEY || '');
  let apiSecret = stripBrackets(process.env.CLOUDINARY_API_SECRET || '');

  if ((!cloudName || !apiKey || !apiSecret) && process.env.CLOUDINARY_URL) {
    let rawUrl = String(process.env.CLOUDINARY_URL).trim();
    rawUrl = rawUrl.replace(/^['"]+|['"]+$/g, '').replace(/^CLOUDINARY_URL=/i, '').trim();
    rawUrl = rawUrl.replace(/[<>]/g, '');

    try {
      const parsed = new URL(rawUrl);
      if (parsed.protocol === 'cloudinary:') {
        cloudName = stripBrackets(parsed.hostname || '') || cloudName;
        apiKey = stripBrackets(parsed.username || '') || apiKey;
        apiSecret = stripBrackets(parsed.password || '') || apiSecret;
      }
    } catch {
      // ignore malformed CLOUDINARY_URL
    }
  }

  const folder = (process.env.CLOUDINARY_FOLDER || 'rappers-socials').trim().replace(/^\/+|\/+$/g, '');
  if (!cloudName || !apiKey || !apiSecret) return null;
  return { cloudName, apiKey, apiSecret, folder };
}

export function isCloudinaryEnabled() {
  return !!getCloudinaryConfig();
}

export function getStorageMode() {
  return isCloudinaryEnabled() ? 'cloudinary' : 'local-disk';
}

export function getCloudinaryResourceType(file, subfolder = 'media') {
  if (subfolder === 'fonts') return 'raw';
  const mt = inferMediaType(file?.mimetype || '', file?.originalname || '');
  if (mt === 'video' || mt === 'audio') return 'video';
  if (mt === 'image' || mt === 'gif') return 'image';
  return 'auto';
}

export function signCloudinaryParams(params, apiSecret) {
  const payload = Object.keys(params)
    .sort()
    .filter((k) => params[k] !== undefined && params[k] !== null && params[k] !== '')
    .map((k) => `${k}=${params[k]}`)
    .join('&');
  return crypto.createHash('sha1').update(`${payload}${apiSecret}`).digest('hex');
}

async function readMagicBytes(filePath, length = 32) {
  const fd = await fs.promises.open(filePath, 'r');
  try {
    const buf = Buffer.alloc(length);
    const { bytesRead } = await fd.read(buf, 0, length, 0);
    return buf.subarray(0, bytesRead);
  } finally {
    await fd.close();
  }
}

export function detectFileKindFromBytes(buf) {
  if (!buf || buf.length < 4) return null;

  // Reject obvious text/active payloads immediately
  const asciiHead = buf.subarray(0, Math.min(buf.length, 32)).toString('utf8').trimStart().toLowerCase();
  if (
    asciiHead.startsWith('<svg') ||
    asciiHead.startsWith('<?xml') ||
    asciiHead.startsWith('<!doctype') ||
    asciiHead.startsWith('<html') ||
    asciiHead.startsWith('<script') ||
    asciiHead.startsWith('<?php')
  ) {
    return 'dangerous';
  }

  // Fonts
  if (buf[0] === 0x00 && buf[1] === 0x01 && buf[2] === 0x00 && buf[3] === 0x00) return 'font'; // TTF
  if (buf.subarray(0, 4).toString('ascii') === 'true') return 'font'; // Apple TTF
  if (buf.subarray(0, 4).toString('ascii') === 'OTTO') return 'font'; // OTF
  if (buf.subarray(0, 4).toString('ascii') === 'wOFF') return 'font'; // WOFF
  if (buf.subarray(0, 4).toString('ascii') === 'wOF2') return 'font'; // WOFF2

  // Images
  if (
    buf.length >= 8 &&
    buf[0] === 0x89 && buf[1] === 0x50 && buf[2] === 0x4e && buf[3] === 0x47 &&
    buf[4] === 0x0d && buf[5] === 0x0a && buf[6] === 0x1a && buf[7] === 0x0a
  ) return 'image'; // PNG
  if (buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff) return 'image'; // JPEG
  if (buf.length >= 6) {
    const gifSig = buf.subarray(0, 6).toString('ascii');
    if (gifSig === 'GIF87a' || gifSig === 'GIF89a') return 'gif';
  }
  if (buf.length >= 12 && buf.subarray(0, 4).toString('ascii') === 'RIFF') {
    const form = buf.subarray(8, 12).toString('ascii');
    if (form === 'WEBP') return 'image';
    if (form === 'WAVE') return 'audio';
  }

  // ISOBMFF (MP4 / MOV / M4A / AVIF)
  if (buf.length >= 12 && buf.subarray(4, 8).toString('ascii') === 'ftyp') {
    const brand = buf.subarray(8, 12).toString('ascii').toLowerCase();
    if (brand === 'avif' || brand === 'avis' || brand === 'mif1' || brand === 'msf1') return 'image';
    if (brand.startsWith('m4a') || brand.startsWith('m4b') || brand.startsWith('m4p')) return 'audio';
    return 'video';
  }

  // Matroska / WebM (can be video or audio-only voice note)
  if (buf[0] === 0x1a && buf[1] === 0x45 && buf[2] === 0xdf && buf[3] === 0xa3) {
    return 'webm';
  }

  // Audio
  if (buf.subarray(0, 3).toString('ascii') === 'ID3') return 'audio'; // MP3 ID3
  if (buf[0] === 0xff && (buf[1] & 0xe0) === 0xe0) return 'audio'; // MP3 / ADTS AAC frame sync
  if (buf.subarray(0, 4).toString('ascii') === 'OggS') return 'audio'; // OGG / Opus
  if (buf.subarray(0, 4).toString('ascii') === 'fLaC') return 'audio'; // FLAC

  return null;
}

async function safeUnlink(filePath) {
  if (!filePath) return;
  await fs.promises.unlink(filePath).catch(() => {});
}

export async function validateUploadedFile(file, category = 'media', { allowedMediaTypes = null } = {}) {
  if (!file) return null;
  const ext = path.extname(file.originalname || '').toLowerCase();
  const mime = String(file.mimetype || '').toLowerCase();

  if (BLOCKED_EXTENSIONS.has(ext) || BLOCKED_MIME_SUBSTRINGS.some((s) => mime.includes(s))) {
    await safeUnlink(file.path);
    throw new UploadValidationError('Tipo de archivo no permitido por seguridad.');
  }

  const head = await readMagicBytes(file.path, 32);
  const detected = detectFileKindFromBytes(head);

  if (detected === 'dangerous' || !detected) {
    await safeUnlink(file.path);
    throw new UploadValidationError('El contenido del archivo no coincide con un formato válido.');
  }

  if (category === 'font') {
    if (!ALLOWED_FONT_EXTENSIONS.has(ext) || detected !== 'font') {
      await safeUnlink(file.path);
      throw new UploadValidationError('Fuente inválida. Sube un archivo real .ttf, .otf, .woff o .woff2.');
    }
    return 'font';
  }

  if (!ALLOWED_MEDIA_EXTENSIONS.has(ext)) {
    await safeUnlink(file.path);
    throw new UploadValidationError('Extensión multimedia no permitida.');
  }

  let resolvedType = detected;
  if (detected === 'webm') {
    resolvedType = mime.startsWith('audio/') || ext === '.opus' ? 'audio' : 'video';
  } else if (detected === 'video' && ALLOWED_AUDIO_EXT.has(ext) && mime.startsWith('audio/')) {
    // Some MP4 containers carry audio-only tracks (.m4a)
    resolvedType = 'audio';
  }

  // Verify extension family matches magic bytes
  if ((resolvedType === 'image' || resolvedType === 'gif') && !ALLOWED_IMAGE_EXT.has(ext)) {
    await safeUnlink(file.path);
    throw new UploadValidationError('La extensión no coincide con el contenido de la imagen.');
  }
  if (resolvedType === 'video' && !ALLOWED_VIDEO_EXT.has(ext)) {
    await safeUnlink(file.path);
    throw new UploadValidationError('La extensión no coincide con el contenido del video.');
  }
  if (resolvedType === 'audio' && !ALLOWED_AUDIO_EXT.has(ext)) {
    await safeUnlink(file.path);
    throw new UploadValidationError('La extensión no coincide con el contenido del audio.');
  }
  if (resolvedType === 'font') {
    await safeUnlink(file.path);
    throw new UploadValidationError('Usa la sección de fuentes para subir tipografías.');
  }

  if (allowedMediaTypes && !allowedMediaTypes.includes(resolvedType)) {
    await safeUnlink(file.path);
    throw new UploadValidationError(`Formato no permitido aquí. Permitidos: ${allowedMediaTypes.join(', ')}.`);
  }

  file.detectedMediaType = resolvedType;
  return resolvedType;
}

async function uploadToCloudinary(file, subfolder = 'media') {
  const cfg = getCloudinaryConfig();
  if (!cfg) return null;

  const resourceType = getCloudinaryResourceType(file, subfolder);
  const timestamp = Math.floor(Date.now() / 1000);
  const folder = `${cfg.folder}/${subfolder}`;
  const signature = signCloudinaryParams({ folder, timestamp }, cfg.apiSecret);

  try {
    const buffer = await fs.promises.readFile(file.path);
    const blob = new Blob([buffer], { type: file.mimetype || 'application/octet-stream' });

    const form = new FormData();
    form.append('file', blob, file.originalname || file.filename);
    form.append('api_key', cfg.apiKey);
    form.append('timestamp', String(timestamp));
    form.append('folder', folder);
    form.append('signature', signature);

    const endpoint = `https://api.cloudinary.com/v1_1/${encodeURIComponent(cfg.cloudName)}/${resourceType}/upload`;
    const resp = await fetch(endpoint, {
      method: 'POST',
      body: form,
      signal: AbortSignal.timeout(120000),
    });

    const data = await resp.json().catch(() => ({}));
    if (!resp.ok || !data?.secure_url) {
      throw new Error(data?.error?.message || `Cloudinary respondió HTTP ${resp.status}`);
    }

    return data.secure_url;
  } finally {
    await safeUnlink(file.path);
  }
}

export async function storeUploadedFile(file, subfolder = 'media', options = {}) {
  if (!file) return '';
  const category = subfolder === 'fonts' ? 'font' : 'media';
  await validateUploadedFile(file, category, options);

  const cloudUrl = await uploadToCloudinary(file, subfolder);
  if (cloudUrl) return cloudUrl;
  return `/uploads/${subfolder}/${file.filename}`;
}

export async function storePrivateChatFile(file, conversationId) {
  if (!file) return '';
  await validateUploadedFile(file, 'media');

  const cloudUrl = await uploadToCloudinary(file, 'chat-private');
  if (cloudUrl) return cloudUrl;

  // Keep local chat attachments strictly outside /uploads public static dir
  return `/api/chat/attachments/${Number(conversationId)}/${file.filename}`;
}

function createDiskStorage(baseDir, subfolder, allowedExts) {
  return multer.diskStorage({
    destination: (_req, _file, cb) => {
      const dir = path.join(baseDir, subfolder);
      fs.mkdirSync(dir, { recursive: true });
      cb(null, dir);
    },
    filename: (_req, file, cb) => {
      const rawExt = path.extname(file.originalname || '').toLowerCase();
      const safeExt = allowedExts.has(rawExt) ? rawExt : '.bin';
      cb(null, `${Date.now()}-${crypto.randomBytes(6).toString('hex')}${safeExt}`);
    },
  });
}

function mediaFileFilter(_req, file, cb) {
  const ext = path.extname(file.originalname || '').toLowerCase();
  const mime = String(file.mimetype || '').toLowerCase();

  if (BLOCKED_EXTENSIONS.has(ext) || BLOCKED_MIME_SUBSTRINGS.some((s) => mime.includes(s))) {
    return cb(new UploadValidationError('Tipo de archivo no permitido por seguridad.'));
  }
  if (!ALLOWED_MEDIA_EXTENSIONS.has(ext)) {
    return cb(new UploadValidationError('Solo se permiten imágenes (PNG/JPG/GIF/WEBP/AVIF), videos o audios.'));
  }
  if (mime && !ALLOWED_MEDIA_MIME_PREFIXES.some((p) => mime.startsWith(p)) && mime !== 'application/octet-stream') {
    return cb(new UploadValidationError('MIME multimedia no válido.'));
  }
  cb(null, true);
}

function fontFileFilter(_req, file, cb) {
  const ext = path.extname(file.originalname || '').toLowerCase();
  const mime = String(file.mimetype || '').toLowerCase();

  if (BLOCKED_EXTENSIONS.has(ext) || !ALLOWED_FONT_EXTENSIONS.has(ext)) {
    return cb(new UploadValidationError('Solo se permiten fuentes .ttf, .otf, .woff o .woff2.'));
  }
  if (mime && !ALLOWED_FONT_MIMES.has(mime)) {
    return cb(new UploadValidationError('MIME de fuente no válido.'));
  }
  cb(null, true);
}

export const mediaUpload = multer({
  storage: createDiskStorage(UPLOADS_DIR, 'media', ALLOWED_MEDIA_EXTENSIONS),
  fileFilter: mediaFileFilter,
  limits: { fileSize: 50 * 1024 * 1024, files: 1 }, // 50 MB
});

export const chatMediaUpload = multer({
  storage: createDiskStorage(PRIVATE_UPLOADS_DIR, 'chat', ALLOWED_MEDIA_EXTENSIONS),
  fileFilter: mediaFileFilter,
  limits: { fileSize: 25 * 1024 * 1024, files: 1 }, // 25 MB for private chat media
});

export const fontUpload = multer({
  storage: createDiskStorage(UPLOADS_DIR, 'fonts', ALLOWED_FONT_EXTENSIONS),
  fileFilter: fontFileFilter,
  limits: { fileSize: 10 * 1024 * 1024, files: 1 }, // 10 MB
});

export function inferMediaType(mimetype = '', filename = '') {
  const lower = `${mimetype} ${filename}`.toLowerCase();
  if (lower.includes('gif') || lower.endsWith('.gif')) return 'gif';
  if (lower.startsWith('image/') || /\.(png|jpe?g|webp|avif)$/.test(lower)) return 'image';
  if (lower.startsWith('video/') || /\.(mp4|webm|mov|mkv)$/.test(lower)) return 'video';
  if (lower.startsWith('audio/') || /\.(mp3|wav|ogg|m4a|flac|aac|opus)$/.test(lower)) return 'audio';
  return 'none';
}
