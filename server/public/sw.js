'use strict';
// SBS Beacon's service worker: makes the app installable, opens the last-loaded screens when the network is
// down, and (later) shows push notifications. It never stores /api answers: those always come fresh.
const CACHE = 'beacon-shell-v1';
const SHELL = ['/', '/app.js', '/style.css', '/qr.js', '/manifest.webmanifest', '/icon-192.png', '/logo-64.png'];

self.addEventListener('install', (e) => {
  e.waitUntil(caches.open(CACHE).then((c) => c.addAll(SHELL)).then(() => self.skipWaiting()));
});
self.addEventListener('activate', (e) => {
  e.waitUntil(caches.keys().then((keys) => Promise.all(keys.filter((k) => k !== CACHE).map((k) => caches.delete(k)))).then(() => self.clients.claim()));
});
// Network first (so a deploy shows up at once), the saved copy only when offline.
self.addEventListener('fetch', (e) => {
  const url = new URL(e.request.url);
  if (e.request.method !== 'GET' || url.origin !== location.origin || url.pathname.startsWith('/api/') || url.pathname.startsWith('/agent/')) return;
  const key = e.request.mode === 'navigate' ? '/' : url.pathname;
  if (e.request.mode !== 'navigate' && !SHELL.includes(key)) return;
  e.respondWith(fetch(e.request).then((res) => {
    if (res.ok) { const copy = res.clone(); caches.open(CACHE).then((c) => c.put(key, copy)); }
    return res;
  }).catch(() => caches.match(key).then((hit) => hit || new Response('Offline', { status: 503, headers: { 'content-type': 'text/plain' } }))));
});
