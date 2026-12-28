import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const dataDir = process.env.DATA_DIR || path.join(__dirname, 'data');
const backupsDir = path.join(dataDir, 'backups');

if (process.env.NODE_ENV === 'production') {
  console.error('❌ Bloqueado: resetClean.js no puede ejecutarse con NODE_ENV=production.');
  process.exit(1);
}

const confirmed =
  process.argv.includes('--confirm-delete-local-db') ||
  process.env.ALLOW_DESTRUCTIVE_RESET === 'YES';

if (!confirmed) {
  console.error('⚠️  Operación destructiva cancelada.');
  console.error('Este script BORRA la base SQLite local completa (rappers_socials.db y WAL/SHM).');
  console.error('Si estás en desarrollo y realmente quieres hacerlo (se creará un respaldo primero), ejecuta:');
  console.error('  node server/resetClean.js --confirm-delete-local-db');
  process.exit(1);
}

const targets = ['rappers_socials.db', 'rappers_socials.db-wal', 'rappers_socials.db-shm'];
const existing = targets.filter((name) => fs.existsSync(path.join(dataDir, name)));

if (existing.length === 0) {
  console.log('ℹ️  No hay archivos SQLite locales para eliminar.');
  process.exit(0);
}

fs.mkdirSync(backupsDir, { recursive: true });
const stamp = new Date().toISOString().replace(/[:.]/g, '-');
for (const name of existing) {
  const src = path.join(dataDir, name);
  const dst = path.join(backupsDir, `${name}.bak-${stamp}`);
  fs.copyFileSync(src, dst);
}
console.log(`💾 Copia de seguridad creada en ${backupsDir} (sufijo .bak-${stamp}).`);

for (const name of existing) {
  fs.unlinkSync(path.join(dataDir, name));
}

console.log('✅ Base de datos SQLite local limpiada (sin usuarios ficticios). Inicia con SEED_DEMO=false.');
