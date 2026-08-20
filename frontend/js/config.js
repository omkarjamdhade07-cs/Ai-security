/**
 * config.js — Environment configuration for Team Mavericks AI Security Platform
 *
 * This file is loaded FIRST on every page (before dashboard.js / main.js).
 * It sets window.API_BASE to the correct backend URL for the current environment.
 *
 * How it works:
 *   - On Vercel (production):  VITE_API_URL is injected at build time, or
 *     the hostname detection falls back to the Railway URL below.
 *   - On localhost (dev):      Both frontend and backend run on :8000 together,
 *     so API_BASE stays '' (same-origin).
 *
 * TO DEPLOY:
 *   1. After Railway gives you a backend URL (e.g. https://your-app.up.railway.app)
 *      replace the RAILWAY_BACKEND_URL value below.
 *   2. Commit and push — Vercel will pick up the change automatically.
 *
 * You can also set this via a Vercel Environment Variable:
 *   Name:  VITE_API_URL
 *   Value: https://your-app.up.railway.app
 *   (Vercel injects it at build time if you add a build step, or use the
 *    runtime detection below without a build step.)
 */

(function () {
  'use strict';

  // ── 1. Injected at Vercel build time (if you use a build step) ──────────
  // If using Vite or a build tool, this would be: const injected = import.meta.env.VITE_API_URL;
  // For plain static HTML (no build step), we use runtime detection instead.

  // ── 2. Your Railway backend URL — UPDATE THIS after Railway deployment ──
  //    Example: 'https://team-mavericks.up.railway.app'
  //    Leave as empty string and it will be auto-detected or fallback to same-origin.
  const RAILWAY_BACKEND_URL = 'https://ai-security-production-ca75.up.railway.app';

  // ── 3. Runtime environment detection ───────────────────────────────────
  const hostname = window.location.hostname;

  let apiBase = '';

  if (RAILWAY_BACKEND_URL) {
    // Explicit override always wins
    apiBase = RAILWAY_BACKEND_URL.replace(/\/$/, ''); // strip trailing slash

  } else if (hostname === 'localhost' || hostname === '127.0.0.1') {
    // Local dev — backend and frontend on same origin (:8000)
    apiBase = '';

  } else {
    // Deployed on Vercel — check for a stored backend URL
    // (User can set this once via Settings page or we read from meta tag)
    const stored = localStorage.getItem('aisec-api-base');
    if (stored) {
      apiBase = stored;
    } else {
      // Last resort: show a one-time prompt to configure backend URL
      // (only on first load, not on every page)
      const alreadyPrompted = sessionStorage.getItem('aisec-url-prompted');
      if (!alreadyPrompted) {
        sessionStorage.setItem('aisec-url-prompted', '1');
        const entered = prompt(
          'Enter your Railway backend URL to connect the frontend:\n' +
          '(e.g. https://team-mavericks.up.railway.app)\n\n' +
          'Tip: Set RAILWAY_BACKEND_URL in frontend/js/config.js to skip this prompt.'
        );
        if (entered && entered.startsWith('http')) {
          apiBase = entered.replace(/\/$/, '');
          localStorage.setItem('aisec-api-base', apiBase);
        }
      } else {
        apiBase = localStorage.getItem('aisec-api-base') || '';
      }
    }
  }

  // ── Expose globally ──────────────────────────────────────────────────────
  window.API_BASE = apiBase;

  // Debug log in dev only
  if (hostname === 'localhost' || hostname === '127.0.0.1') {
    console.info('[AISec] API_BASE =', window.API_BASE || '(same origin)');
  }
})();
