// Lets the app on your iPhone or iPad open without the Mac. The Mac always comes first; its own copy is only used when it does not answer.
const FILES = ["/", "/start.js", "/last.js", "/app.js", "/globe.js", "/tree.js", "/style.css", "/land.bin", "/land.txt", "/app.webmanifest", "/icon-180.png", "/icon-192.png"];
let down = 0;          // when the Mac last did not answer: the rest of that page then comes from the copy at once
const sets = async () => (await caches.keys()).filter(k => k.startsWith("page-")).sort().reverse();
async function keep() {          // all files or none, so an old and a new version never mix
  const name = "page-" + Date.now(), c = await caches.open(name);
  try { await c.addAll(FILES.map(f => new Request(f, { cache: "reload" }))); } catch (e) { await caches.delete(name); throw e; }
  for (const k of await sets()) if (k !== name) await caches.delete(k);
}
async function copy(path) { for (const k of await sets()) { const r = await (await caches.open(k)).match(path); if (r) return r; } }
async function answer(req, path) {          // only the real page counts: a Mac without it can answer with Tailscale's own "not found"
  if (Date.now() - down > 15000) {
    try { const r = await fetch(req, { signal: AbortSignal.timeout(3500) }); if (r.ok) { down = 0; return r; } } catch { }
    down = Date.now();
  }
  return await copy(path) || fetch(req);
}
self.addEventListener("install", e => { e.waitUntil(keep()); self.skipWaiting(); });
self.addEventListener("activate", e => e.waitUntil(self.clients.claim()));
self.addEventListener("message", e => { if (e.data === "keep") e.waitUntil(keep().catch(() => { })); });
self.addEventListener("fetch", e => {
  const u = new URL(e.request.url); if (e.request.method !== "GET" || u.origin !== location.origin) return;
  if (u.search === "?now") down = 0;          // the page has just seen that the Mac answers again
  if (u.pathname === "/ping") return e.respondWith(Date.now() - down < 15000 ? new Response("", { status: 503 }) : fetch("/favicon.ico?" + Date.now(), { cache: "no-store", signal: AbortSignal.timeout(3500) }).catch(() => new Response("", { status: 503 })));
  if (FILES.includes(u.pathname)) e.respondWith(answer(e.request, u.pathname));
});
