/*
 * Kill-switch service worker. SecureAuth does not use a service worker.
 *
 * A worker registered at /sw.js by another project that ran on this origin
 * (e.g. a PWA on localhost:5173) keeps intercepting this app's requests and
 * broke the CSRF token fetch. Browsers re-download /sw.js on navigation to
 * check for updates; when they find this file they install it, and it
 * unregisters itself and reloads open tabs so they run without any worker.
 *
 * There is deliberately no "fetch" handler: nothing is intercepted or cached.
 */
self.addEventListener("install", () => {
  self.skipWaiting();
});

self.addEventListener("activate", (event) => {
  event.waitUntil(
    (async () => {
      await self.registration.unregister();
      const windows = await self.clients.matchAll({ type: "window" });
      windows.forEach((client) => client.navigate(client.url));
    })(),
  );
});
