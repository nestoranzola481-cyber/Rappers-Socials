# Política de Privacidad — Rappers Socials

**Última actualización:** 1 de enero de 2027  
**Aplicación:** Rappers Socials (`com.rapperssocials.app`)  
**Operador:** Néstor Anzola  
**Contacto:** [nestoranzola481@gmail.com](mailto:nestoranzola481@gmail.com) · [GitHub Issues](https://github.com/nestoranzola481-cyber/Rappers-Socials/issues)  
**Web / Código fuente:** [https://rapperssocials.prod.page](https://rapperssocials.prod.page) · [github.com/nestoranzola481-cyber/Rappers-Socials](https://github.com/nestoranzola481-cyber/Rappers-Socials)

*(English version below / Versión en inglés más abajo)*

---

## Español

En **Rappers Socials** respetamos tu privacidad. Esta política describe qué datos recopilamos, cómo los usamos, qué permisos utiliza la app Android y cómo puedes controlar o eliminar tu cuenta.

### 1. Información que recopilamos
- **Cuenta y perfil:** `@usuario`, nombre artístico, alias/crew, biografía, ubicación, correo electrónico y/o teléfono, contraseña cifrada (`scrypt` con *salt*; nunca en texto plano), avatar y portada (imagen, GIF o video).
- **Ficha Personal opcional:** campos voluntarios que solo se muestran al público si tú lo activas.
- **Contenido generado por el usuario:** publicaciones, comentarios, reacciones, Historias & Reels, galería (con control de visibilidad: Público, Solo amigos, Privado u Oculto), pistas/beats, fuentes personalizadas, notificaciones y mensajes de chat (privado, global y grupal, incluidas notas de voz y archivos adjuntos).
- **Salas en vivo (`Cypher Social`):** flujos de audio/video en tiempo real (WebRTC) entre participantes y mensajes del chat en vivo. La transmisión no se almacena de forma permanente salvo que el anfitrión decida grabarla y publicarla.
- **Datos técnicos y de sesión:** token de sesión (vigencia de hasta 30 días), preferencias locales (idioma y estado del reproductor) y registros técnicos básicos (como límites por IP para prevenir abuso y fallos de red).

### 2. Permisos de Android
La aplicación solicita únicamente los permisos necesarios para las funciones que eliges usar:
- **`RECORD_AUDIO` / `MODIFY_AUDIO_SETTINGS`:** notas de voz en el chat y micrófono en salas Cypher en vivo.
- **`CAMERA`:** fotos/videos desde la cámara para publicaciones, Historias/Reels, galería, chat y transmisiones Cypher.
- **`READ_MEDIA_IMAGES` / `READ_MEDIA_VIDEO` / `READ_MEDIA_AUDIO`** (y `READ/WRITE_EXTERNAL_STORAGE` en versiones antiguas de Android): seleccionar, subir o descargar archivos multimedia que tú elijas.

### 3. Cómo usamos la información
- Operar, mantener y mejorar la red social y sus funciones en tiempo real.
- Mostrar tu perfil y publicaciones según la visibilidad que configures.
- Proteger la plataforma frente a spam, abuso, intentos automatizados o accesos no autorizados.
- Enviar tu código de recuperación únicamente cuando solicitas restablecer usuario o contraseña.
- Atender consultas de soporte y privacidad.

### 4. Servicios de terceros e integraciones
**No vendemos tus datos personales**, ni incluimos **anuncios, rastreadores publicitarios, Firebase ni Google Play Services**. Para operar el servicio utilizamos:
- **Blitz.cloud:** alojamiento del servidor API y WebSocket.
- **Turso Cloud (libSQL):** persistencia de base de datos.
- **Cloudinary:** almacenamiento de imágenes, GIF, videos, audios y fuentes.
- **Proveedor de correo (solo en recuperación de cuenta):** webhook de Gmail (Google Apps Script), Brevo o Resend, únicamente cuando solicitas recuperar acceso.
- **Noticias y multimedia externa:** fuentes RSS públicas de Hip-Hop, traducción bajo demanda y enlaces o búsquedas externas hacia plataformas como YouTube o Spotify (sujetas a sus propias políticas cuando las abres o reproduces).

### 5. Seguridad
- Tráfico cifrado mediante **HTTPS** en producción.
- Contraseñas protegidas con **`scrypt` + *salt*** aleatorio.
- Códigos de recuperación de 6 dígitos guardados como **hash HMAC-SHA256**, válidos por 15 minutos, con bloqueo tras 5 intentos fallidos y revocación de sesiones previas al cambiar la clave.
- La API pública aplica una **lista permitida (*allowlist*)**: correo, teléfono y datos internos no se devuelven en perfiles públicos de otros usuarios.
- Los adjuntos privados del chat se aíslan fuera del directorio público estático y requieren verificación de membresía o URL firmada temporalmente.
- Validación de contenido real (*magic bytes*) al subir archivos multimedia y fuentes.

### 6. Conservación y eliminación de datos
Conservamos tus datos mientras tu cuenta esté activa. Puedes:
- **Desactivar temporalmente** o **eliminar permanentemente** tu cuenta directamente dentro de la app (**Editar Perfil → Desactivar / Eliminar cuenta**).
- Solicitar corrección o eliminación escribiendo a **[nestoranzola481@gmail.com](mailto:nestoranzola481@gmail.com)**.

### 7. Menores de edad
Rappers Socials **no está dirigida a menores de 13 años**. Si tienes menos de 13 años no debes crear una cuenta sin autorización de tu madre, padre o tutor legal. Si detectamos una cuenta creada en incumplimiento, la eliminaremos tras verificarlo.

### 8. Cambios y contacto
Podemos actualizar esta política cuando la app incorpore nuevas funciones. La fecha de última actualización siempre aparecerá arriba.  
Contacto de privacidad: **[nestoranzola481@gmail.com](mailto:nestoranzola481@gmail.com)**

---

## English

**Last updated:** January 1, 2027  
**App:** Rappers Socials (`com.rapperssocials.app`)  
**Operator:** Néstor Anzola  
**Contact:** [nestoranzola481@gmail.com](mailto:nestoranzola481@gmail.com) · [GitHub Issues](https://github.com/nestoranzola481-cyber/Rappers-Socials/issues)

At **Rappers Socials**, we respect your privacy. This policy explains what data we collect, how we use it, what Android permissions the app requests, and how you can manage or delete your account.

### 1. Information We Collect
- **Account & Profile:** `@username`, display name, MC alias/crew, bio, location, email and/or phone number, salted `scrypt` password hash (never stored in plain text), avatar, and cover media (image, GIF, or video).
- **Optional Personal Bio Card:** voluntary fields shown publicly only if you enable public visibility.
- **User-Generated Content:** posts, comments, reactions, Stories & Reels, gallery items (with Public, Friends Only, Private, or Hidden visibility), audio tracks/beats, custom chat fonts, notifications, and chat messages (private, global, and group, including voice notes and attachments).
- **Live Rooms (`Cypher Social`):** real-time WebRTC audio/video streams between room participants and live room chat messages. Live broadcasts are not permanently stored unless the host chooses to record and publish them.
- **Technical & Session Data:** session tokens (valid up to 30 days), local preferences (language and player state), and minimal server logs/IP rate-limiting counters used to prevent abuse.

### 2. Android Permissions
- **`RECORD_AUDIO` / `MODIFY_AUDIO_SETTINGS`:** chat voice notes and live Cypher microphone audio.
- **`CAMERA`:** capturing photos/videos for posts, Stories/Reels, gallery, chat, and live Cypher rooms.
- **`READ_MEDIA_IMAGES` / `READ_MEDIA_VIDEO` / `READ_MEDIA_AUDIO`** (and legacy `READ/WRITE_EXTERNAL_STORAGE` on older Android versions): selecting, uploading, or saving media files you choose.

### 3. How We Use Information
- Operate, maintain, and improve the social network and real-time features.
- Display your profile and content according to your chosen visibility settings.
- Prevent spam, abuse, automated brute-force attempts, and unauthorized access.
- Send password/username recovery codes only when requested.
- Respond to support and privacy requests.

### 4. Third-Party Services
**We do not sell personal data.** The app contains **no ads, no ad trackers, no Firebase, and no Google Play Services**. We rely on the following infrastructure:
- **Blitz.cloud:** API and WebSocket hosting.
- **Turso Cloud (libSQL):** persistent database.
- **Cloudinary:** storage for images, GIFs, videos, audio, and fonts.
- **Email provider (recovery only):** Gmail (Google Apps Script webhook), Brevo, or Resend, triggered solely when you request account recovery.
- **News & External Links:** public Hip-Hop RSS feeds, on-demand translation, and external links/search to services like YouTube or Spotify (governed by their own policies when opened).

### 5. Security
- Encrypted transport over **HTTPS** in production.
- Password hashing using salted **`scrypt`**.
- 6-digit password reset codes stored as salted **HMAC-SHA256 hashes** (15-minute expiry, 5-attempt lockout, old sessions revoked on reset).
- Strict public API **allowlist** so emails, phone numbers, and internal fields are never leaked in other users' public profiles.
- Private chat attachments stored outside `/uploads` and served only after membership checks or via short-lived HMAC-signed URLs.
- File content validation (*magic bytes*) on uploaded media and fonts.

### 6. Data Retention & Account Deletion
We keep your data while your account remains active. You can **temporarily deactivate** or **permanently delete** your account directly inside the app (**Edit Profile → Deactivate / Delete Account**), or request correction/deletion by emailing **[nestoranzola481@gmail.com](mailto:nestoranzola481@gmail.com)**.

### 7. Children's Privacy
Rappers Socials is **not intended for children under 13 years of age** without verifiable permission from a parent or legal guardian. Accounts found to violate this policy will be removed upon review.

### 8. Changes & Contact
We may update this policy as features evolve; the updated date will always appear at the top.  
Privacy contact: **[nestoranzola481@gmail.com](mailto:nestoranzola481@gmail.com)**
