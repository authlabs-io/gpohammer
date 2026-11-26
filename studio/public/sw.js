// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Matthew Shortland

// The Studio's service worker (B4): what makes it installable and lets it open with no network.
// It caches only the app itself, from its own origin. The policy repo is read through the folder
// the admin picks (the File System Access API), never fetched, so no domain data is ever cached here.
const CACHE = 'gpohammer-studio'

self.addEventListener('install', () => self.skipWaiting())
self.addEventListener('activate', (event) => event.waitUntil(self.clients.claim()))

self.addEventListener('fetch', (event) => {
  const request = event.request
  const url = new URL(request.url)
  if (request.method !== 'GET' || url.origin !== self.location.origin) return
  // A file under assets/ is named by its hash, so it never changes: the cache first. Anything else
  // (the page, the manifest, the icons): the network first, so a new build is seen at once.
  event.respondWith(url.pathname.includes('/assets/') ? cacheFirst(request) : networkFirst(request))
})

async function cacheFirst(request) {
  const cached = await caches.match(request)
  if (cached) return cached
  const response = await fetch(request)
  if (response.ok) await (await caches.open(CACHE)).put(request, response.clone())
  return response
}

async function networkFirst(request) {
  try {
    const response = await fetch(request)
    if (response.ok) {
      const cache = await caches.open(CACHE)
      // A changed page is a new build: the last build's assets go, and are fetched again as needed.
      if (request.mode === 'navigate') {
        const before = await cache.match(request)
        if (before && (await before.text()) !== (await response.clone().text())) await dropAssets(cache)
      }
      await cache.put(request, response.clone())
    }
    return response
  } catch (e) {
    const cached = await caches.match(request)
    if (cached) return cached
    throw e
  }
}

async function dropAssets(cache) {
  for (const request of await cache.keys())
    if (new URL(request.url).pathname.includes('/assets/')) await cache.delete(request)
}
