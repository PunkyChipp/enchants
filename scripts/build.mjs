#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, '..');
const srcDir = path.join(rootDir, 'src');
const outPath = path.join(rootDir, 'index.html');

const rawPassphrase = process.env.SITE_PASSPHRASE;
if (!rawPassphrase || rawPassphrase.trim().length < 8) {
  console.error('Error: SITE_PASSPHRASE env var must be set (minimum 8 characters).');
  process.exit(1);
}
const passphrase = rawPassphrase.trim().toLowerCase();

// Assemble modular source files into a single self-contained HTML bundle before encryption
const shellHtml = fs.readFileSync(path.join(srcDir, 'index.html'), 'utf8');
const cssContent = fs.readFileSync(path.join(srcDir, 'styles.css'), 'utf8');
const jsFiles = [
  'api.js',
  'ps99-mechanics.js',
  'analyzer.js',
  'views-hotstart.js',
  'views-war.js',
  'views-scouting.js',
  'views-optimizer.js',
  'views-leagues.js',
  'app.js',
];
const jsBundle = jsFiles
  .map(f => `/* === ${f} === */\n` + fs.readFileSync(path.join(srcDir, 'js', f), 'utf8'))
  .join('\n\n');

const plaintext = shellHtml
  .replace('<!--INLINE_CSS-->', () => `<style>\n${cssContent}\n</style>`)
  .replace('<!--INLINE_JS-->', () => `<script>\n${jsBundle}\n</script>`);

const ITERATIONS = 600000;
const salt = crypto.randomBytes(16);
const iv = crypto.randomBytes(12);

const key = crypto.pbkdf2Sync(passphrase, salt, ITERATIONS, 32, 'sha256');
const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
const encrypted = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
const authTag = cipher.getAuthTag();
// Web Crypto AES-GCM expects ciphertext + 16-byte authTag concatenated
const combined = Buffer.concat([encrypted, authTag]);

const payload = {
  v: 5,
  alg: 'AES-256-GCM',
  kdf: 'PBKDF2-SHA256',
  iter: ITERATIONS,
  salt: salt.toString('base64'),
  iv: iv.toString('base64'),
  ct: combined.toString('base64'),
};

const gateHtml = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <meta name="robots" content="noindex, nofollow" />
  <link rel="icon" href="data:image/svg+xml,<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 64 64'><rect width='64' height='64' rx='14' fill='%23111622'/><text x='50%25' y='54%25' dominant-baseline='middle' text-anchor='middle' font-size='34' fill='%2338bdf8'>🔒</text></svg>" />
  <title>Protected Access</title>
  <style>
    :root {
      --bg: #080b11;
      --panel: #111622;
      --border: #232c40;
      --text: #e6edf7;
      --muted: #8b98b1;
      --accent: #38bdf8;
      --accent-hover: #0ea5e9;
      --danger: #f87171;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      min-height: 100vh;
      display: grid;
      place-items: center;
      background:
        radial-gradient(circle at 20% 20%, rgba(56, 189, 248, 0.12), transparent 45%),
        radial-gradient(circle at 80% 80%, rgba(167, 139, 250, 0.12), transparent 45%),
        var(--bg);
      color: var(--text);
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Inter, sans-serif;
      padding: 20px;
    }
    .card {
      width: 100%;
      max-width: 390px;
      background: rgba(17, 22, 34, 0.92);
      border: 1px solid var(--border);
      border-radius: 16px;
      padding: 28px;
      box-shadow: 0 24px 60px rgba(0, 0, 0, 0.55);
      backdrop-filter: blur(12px);
    }
    .lock-badge {
      width: 44px;
      height: 44px;
      border-radius: 12px;
      background: rgba(56, 189, 248, 0.12);
      border: 1px solid rgba(56, 189, 248, 0.3);
      display: grid;
      place-items: center;
      margin-bottom: 16px;
      color: var(--accent);
    }
    h1 {
      margin: 0 0 6px;
      font-size: 1.25rem;
      font-weight: 600;
      letter-spacing: -0.01em;
    }
    p {
      margin: 0 0 20px;
      font-size: 0.875rem;
      color: var(--muted);
      line-height: 1.5;
    }
    label {
      display: block;
      font-size: 0.78rem;
      color: var(--muted);
      margin-bottom: 6px;
      font-weight: 500;
    }
    input[type="password"] {
      width: 100%;
      padding: 11px 13px;
      border-radius: 10px;
      border: 1px solid var(--border);
      background: #0a0e17;
      color: var(--text);
      font-size: 0.95rem;
      outline: none;
      transition: border-color 0.15s;
    }
    input[type="password"]:focus {
      border-color: var(--accent);
    }
    .row {
      display: flex;
      align-items: center;
      gap: 8px;
      margin: 12px 0 18px;
      font-size: 0.82rem;
      color: var(--muted);
      user-select: none;
    }
    button {
      width: 100%;
      padding: 11px 16px;
      border: 0;
      border-radius: 10px;
      background: var(--accent);
      color: #06131f;
      font-weight: 600;
      font-size: 0.95rem;
      cursor: pointer;
      transition: background 0.15s, opacity 0.15s;
    }
    button:hover { background: var(--accent-hover); }
    button:disabled { opacity: 0.6; cursor: wait; }
    .error {
      margin-top: 12px;
      font-size: 0.84rem;
      color: var(--danger);
      min-height: 1.2em;
    }
    .meta {
      margin-top: 14px;
      font-size: 0.72rem;
      color: #5b6780;
      text-align: center;
    }
  </style>
</head>
<body>
  <main class="card">
    <div class="lock-badge" aria-hidden="true">
      <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
        <rect x="3" y="11" width="18" height="11" rx="2" ry="2"></rect>
        <path d="M7 11V7a5 5 0 0 1 10 0v4"></path>
      </svg>
    </div>
    <h1>Restricted Dashboard</h1>
    <p>This page is encrypted with AES-256-GCM. Enter your access passphrase to decrypt locally in your browser.</p>
    <form id="unlock-form" autocomplete="off">
      <label for="passphrase">Passphrase</label>
      <input id="passphrase" type="password" placeholder="Enter passphrase" required autofocus />
      <label class="row">
        <input id="remember" type="checkbox" checked />
        <span>Keep unlocked for this browser tab</span>
      </label>
      <button id="submit-btn" type="submit">Unlock</button>
      <div id="error" class="error" role="alert"></div>
    </form>
    <div class="meta">PBKDF2-SHA256 (${ITERATIONS.toLocaleString()} iterations) · AES-256-GCM</div>
  </main>

  <script id="encrypted-payload" type="application/json">${JSON.stringify(payload)}</script>
  <script>
    (function () {
      const SESSION_KEY = 'vault_session_key_v4';
      const payload = JSON.parse(document.getElementById('encrypted-payload').textContent);
      const form = document.getElementById('unlock-form');
      const input = document.getElementById('passphrase');
      const remember = document.getElementById('remember');
      const btn = document.getElementById('submit-btn');
      const errEl = document.getElementById('error');

      function b64ToBytes(b64) {
        const bin = atob(b64);
        const bytes = new Uint8Array(bin.length);
        for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
        return bytes;
      }

      async function decryptWith(pass) {
        const normalized = String(pass || '').trim().toLowerCase();
        const enc = new TextEncoder();
        const keyMaterial = await crypto.subtle.importKey(
          'raw',
          enc.encode(normalized),
          { name: 'PBKDF2' },
          false,
          ['deriveKey']
        );
        const aesKey = await crypto.subtle.deriveKey(
          {
            name: 'PBKDF2',
            salt: b64ToBytes(payload.salt),
            iterations: payload.iter,
            hash: 'SHA-256'
          },
          keyMaterial,
          { name: 'AES-GCM', length: 256 },
          false,
          ['decrypt']
        );
        const plainBuf = await crypto.subtle.decrypt(
          { name: 'AES-GCM', iv: b64ToBytes(payload.iv) },
          aesKey,
          b64ToBytes(payload.ct)
        );
        return new TextDecoder().decode(plainBuf);
      }

      function mountHtml(html) {
        document.open();
        document.write(html);
        document.close();
      }

      async function attemptUnlock(pass, saveSession) {
        errEl.textContent = '';
        btn.disabled = true;
        btn.textContent = 'Decrypting...';
        try {
          const html = await decryptWith(pass);
          if (saveSession) {
            try { sessionStorage.setItem(SESSION_KEY, pass); } catch (_) {}
          } else {
            try { sessionStorage.removeItem(SESSION_KEY); } catch (_) {}
          }
          mountHtml(html);
        } catch (e) {
          try { sessionStorage.removeItem(SESSION_KEY); } catch (_) {}
          errEl.textContent = 'Invalid passphrase.';
          btn.disabled = false;
          btn.textContent = 'Unlock';
          input.select();
        }
      }

      form.addEventListener('submit', function (e) {
        e.preventDefault();
        const pass = input.value;
        if (!pass) return;
        attemptUnlock(pass, remember.checked);
      });

      try {
        const saved = sessionStorage.getItem(SESSION_KEY);
        if (saved) {
          attemptUnlock(saved, true);
        }
      } catch (_) {}
    })();
  </script>
</body>
</html>
`;

fs.writeFileSync(outPath, gateHtml, 'utf8');
console.log(`Bundled & encrypted ${jsFiles.length} JS modules + CSS (${plaintext.length} bytes) -> ${outPath} (${gateHtml.length} bytes)`);
