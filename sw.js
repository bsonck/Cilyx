// Service worker : notifications d'alerte uniquement (pas de cache : chaque mise à jour de l'app est prise en compte tout de suite).
self.addEventListener('install', () => self.skipWaiting());
self.addEventListener('activate', e => e.waitUntil(self.clients.claim()));
self.addEventListener('push', e => {
  let d = {};
  try { d = e.data ? e.data.json() : {}; } catch (x) { d = {title: 'Évacuation', body: e.data ? e.data.text() : ''}; }
  e.waitUntil(self.registration.showNotification(d.title || 'Évacuation', {
    body: d.body || '', tag: d.tag || 'evac', renotify: true, requireInteraction: !!d.alert,
    vibrate: d.alert ? [500, 200, 500, 200, 1000] : [200], icon: 'icon.svg', badge: 'icon.svg',
  }));
});
self.addEventListener('notificationclick', e => {
  e.notification.close();
  e.waitUntil(self.clients.matchAll({type: 'window', includeUncontrolled: true}).then(cs => (cs[0] ? cs[0].focus() : self.clients.openWindow('./'))));
});
