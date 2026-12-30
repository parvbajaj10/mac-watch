// The first thing the page runs. The globe turns at once. When the Mac answers it is the live page. When it does not, or when Mac Watcher is switched off, it shows the last view and says why.
import { open } from "/globe.js";
import { play } from "/last.js";
const back = location.search === "?now", asked = fetch("/api/state", { cache: "no-store", signal: AbortSignal.timeout(back ? 9000 : 2500) }).then(async r => ({ code: r.status, S: r.ok ? await r.json() : null })).catch(() => ({ code: 0, S: null }));          // one question tells whether the Mac is there, and brings the first data
open();
const here = ["127.0.0.1", "localhost"].includes(location.hostname), able = !here && isSecureContext && "serviceWorker" in navigator && "caches" in window, own = able && !!navigator.serviceWorker.controller, fresh = location.search === "?new";
if (location.search) history.replaceState(null, "", "/");
const { code, S } = await asked, live = ![0, 502, 503, 504].includes(code);
if (S && own && !fresh) {          // the page came from this device's own copy: is that still the newest one?
  const set = (await caches.keys()).filter(k => k.startsWith("page-")).sort().pop(), mark = set && await (await caches.open(set)).match("/edition");
  if (!mark || await mark.text() !== String(S.edition)) { location.replace("/?new"); await new Promise(() => { }); }
}
if (S) window.FIRST = S;
if (!live) {
  const box = able ? await caches.open("last") : null; let r = null;
  if (code === 503 || !own) try { r = await fetch("/api/last", { signal: AbortSignal.timeout(4000) }); if (r.ok) { if (box) await box.put("/api/last", r.clone()); } else r = null; } catch { r = null; }          // switched off: the Mac still gives the last view of that moment
  r ||= box && await box.match("/api/last").catch(() => null);
  play({ ...(r ? await r.json() : { at: Date.now() / 1000, api: {}, live: [], replay: { t: [] } }), door: location.origin, own: true, empty: !r });
}
await import("/app.js");
if (able && live) {
  const kept = navigator.serviceWorker.register("/sw.js").then(() => navigator.serviceWorker.ready); let at = 0;
  const keep = async () => {          // the page's files as one set, and the newest data, at most every ten minutes and only while you look
    if (document.hidden || performance.now() - at < 600000 && at) return; const was = at; at = performance.now();
    try { const r = await fetch("/api/last"); if (!r.ok) throw r.status; await (await caches.open("last")).put("/api/last", r); (await kept).active.postMessage("keep"); } catch { at = was; }
  };
  setTimeout(keep, 3000); setInterval(keep, 60000); document.addEventListener("visibilitychange", keep);
}
