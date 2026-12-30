// The first thing the page runs. When the Mac answers it is the live page. When it does not, or when Mac Watcher is switched off, it shows the last view and says why.
import { play } from "/last.js";
const here = ["127.0.0.1", "localhost"].includes(location.hostname), able = !here && isSecureContext && "serviceWorker" in navigator && "caches" in window;
if (location.search === "?now") history.replaceState(null, "", "/");
let live = true;
try { live = (await fetch(able && navigator.serviceWorker.controller ? "/ping" : "/favicon.ico?" + Date.now(), { cache: "no-store" })).ok; } catch { live = false; }
if (!live) {
  const box = able ? await caches.open("last") : null; let r = null;
  try { r = await fetch("/api/last", { signal: AbortSignal.timeout(4000) }); if (r.ok) { if (box) await box.put("/api/last", r.clone()); } else r = null; } catch { r = null; }          // switched off: the Mac still gives the last view of that moment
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
