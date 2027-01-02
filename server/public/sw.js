'use strict';
// SBS Beacon's service worker: makes the app installable, opens the last-loaded screens when the network is
// down, and (later) shows push notifications. It never stores /api answers: those always come fresh.
const CACHE = 'beacon-shell-v2';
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

// Push notifications: show them, and open the ticket or alert when tapped.
self.addEventListener('push', (e) => {
  let m = {};
  try { m = e.data ? e.data.json() : {}; } catch { m = { title: 'SBS Beacon', body: e.data ? e.data.text() : '' }; }
  e.waitUntil(self.registration.showNotification(m.title || 'SBS Beacon', {
    body: m.body || '', icon: '/icon-192.png', badge: '/icon-192.png', tag: m.tag, renotify: !!m.tag, data: { url: m.url || '/' },
  }));
});
self.addEventListener('notificationclick', (e) => {
  e.notification.close();
  const url = new URL(e.notification.data?.url || '/', self.location.origin).href;
  e.waitUntil(self.clients.matchAll({ type: 'window', includeUncontrolled: true }).then((list) => {
    for (const c of list) if (new URL(c.url).origin === self.location.origin && 'focus' in c) { c.navigate(url).catch(() => {}); return c.focus(); }
    return self.clients.openWindow(url);
  }));
});
