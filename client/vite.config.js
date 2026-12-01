import { defineConfig, loadEnv } from "vite";
import react from "@vitejs/plugin-react";

/**
 * Content Security Policy, generated per environment.
 *
 * - Production build: no 'unsafe-inline' / 'unsafe-eval' for scripts. Vite's
 *   build output has no inline scripts, so XSS payloads can't execute.
 * - Dev server: allows inline scripts only because React Fast Refresh injects
 *   an inline preamble, plus ws: for HMR.
 *
 * Third parties (official docs):
 * - Cloudflare Turnstile: script-src + frame-src https://challenges.cloudflare.com
 * - Google Identity Services: script/frame/connect/style on https://accounts.google.com
 *
 * style-src keeps 'unsafe-inline': react-hot-toast and the Google button inject
 * <style> elements. Inline styles can't execute script.
 */
function buildCsp({ dev, apiOrigin, includeFrameAncestors }) {
  const directives = {
    "default-src": ["'self'"],
    "script-src": [
      "'self'",
      "https://accounts.google.com",
      "https://challenges.cloudflare.com",
      ...(dev ? ["'unsafe-inline'"] : []),
    ],
    "style-src": ["'self'", "'unsafe-inline'", "https://accounts.google.com"],
    "img-src": ["'self'", "data:", "https://*.googleusercontent.com"],
    "connect-src": [
      "'self'",
      apiOrigin,
      "https://accounts.google.com",
      ...(dev ? ["ws:"] : []),
    ],
    "frame-src": ["https://accounts.google.com", "https://challenges.cloudflare.com"],
    "object-src": ["'none'"],
    "base-uri": ["'self'"],
    "form-action": ["'self'"],
    // Only valid as an HTTP header; browsers ignore it in a <meta> tag
    ...(includeFrameAncestors ? { "frame-ancestors": ["'none'"] } : {}),
  };
  return Object.entries(directives)
    .map(([name, values]) => `${name} ${[...new Set(values.filter(Boolean))].join(" ")}`)
    .join("; ");
}

const securityHeaders = (csp) => ({
  "Content-Security-Policy": csp,
  "X-Frame-Options": "DENY",
  "X-Content-Type-Options": "nosniff",
  "Referrer-Policy": "strict-origin-when-cross-origin",
  "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=()",
});

/**
 * Production build:
 * - injects the CSP as a <meta> tag (works on any static host), and
 * - writes dist/_headers with the full header set, including
 *   frame-ancestors / X-Frame-Options, which browsers ignore in <meta>.
 *   Netlify and Cloudflare Pages apply _headers automatically; for nginx,
 *   Vercel, etc. copy the same values from dist/_headers into the host config.
 */
function productionSecurityPlugin(metaCsp, headers) {
  return {
    name: "production-security-headers",
    apply: "build",
    transformIndexHtml() {
      return [
        {
          tag: "meta",
          attrs: { "http-equiv": "Content-Security-Policy", content: metaCsp },
          injectTo: "head-prepend",
        },
      ];
    },
    generateBundle() {
      const lines = Object.entries(headers).map(([k, v]) => `  ${k}: ${v}`);
      this.emitFile({
        type: "asset",
        fileName: "_headers",
        source: `/*\n${lines.join("\n")}\n  Strict-Transport-Security: max-age=31536000; includeSubDomains\n`,
      });
    },
  };
}

// https://vite.dev/config/
export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, import.meta.dirname, "VITE_");
  const apiOrigin = new URL(env.VITE_API_URL || "http://localhost:8000/api").origin;

  const devCsp = buildCsp({ dev: true, apiOrigin, includeFrameAncestors: true });
  const prodMetaCsp = buildCsp({ dev: false, apiOrigin, includeFrameAncestors: false });
  const prodHeaderCsp = buildCsp({ dev: false, apiOrigin, includeFrameAncestors: true });

  return {
    plugins: [react(), productionSecurityPlugin(prodMetaCsp, securityHeaders(prodHeaderCsp))],
    server: {
      port: 5173,
      headers: securityHeaders(devCsp),
    },
    preview: {
      port: 5173,
      // Same policy production hosting should send as headers (see README)
      headers: securityHeaders(prodHeaderCsp),
    },
    build: {
      // Optimize chunk splitting for better caching
      rollupOptions: {
        output: {
          manualChunks: {
            // Vendor chunks for better caching
            "react-vendor": ["react", "react-dom", "react-router-dom"],
            "ui-vendor": ["lucide-react", "react-hot-toast"],
            "auth-vendor": ["@react-oauth/google", "axios", "zustand"],
          },
        },
      },
      // Optimize chunk size warnings
      chunkSizeWarningLimit: 1000,
    },
  };
});
