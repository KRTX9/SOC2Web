import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { GoogleOAuthProvider } from "@react-oauth/google";
import "./utils/suppressConsole";
import "./index.css";
import App from "./App.jsx";

import { GOOGLE_CLIENT_ID, GOOGLE_ENABLED } from "./utils/googleAuth";

// This app has no service worker. A worker left on this origin by another
// project (e.g. a PWA previously served on localhost:5173) intercepts API
// requests and can break them, including the CSRF token fetch. Remove any.
// (public/sw.js is a self-destructing replacement for workers at /sw.js.)
if ("serviceWorker" in navigator) {
  navigator.serviceWorker.getRegistrations().then((registrations) => {
    registrations.forEach((registration) => {
      // Worker at /sw.js: the update installs the kill-switch, which removes
      // itself and reloads the tab. Any other script URL: the update 404s,
      // so unregister (takes effect once this tab is closed).
      registration.update().catch(() => registration.unregister());
    });
    if (registrations.length) {
      console.warn("Removing a stray service worker from this origin (not part of SecureAuth).");
    }
  });
}

createRoot(document.getElementById("root")).render(
  <StrictMode>
    {GOOGLE_ENABLED ? (
      <GoogleOAuthProvider clientId={GOOGLE_CLIENT_ID}>
        <App />
      </GoogleOAuthProvider>
    ) : (
      <App />
    )}
  </StrictMode>,
);
