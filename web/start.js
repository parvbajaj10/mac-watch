// The first thing the page runs. When the Mac answers it is the live page. When it does not, the app on your iPhone or iPad shows its own last copy and says why.
import { play } from "/last.js";
const here = ["127.0.0.1", "localhost"].includes(location.hostname), able = !here && isSecureContext && "serviceWorker" in navigator && "caches" in window;
if (location.search === "?now") history.replaceState(null, "", "/");
let live = true;
if (able && navigator.serviceWorker.controller) {
  try { live = (await fetch("/ping", { cache: "no-store" })).ok; } catch { live = false; }
  if (!live) { const r = await (await caches.open("last")).match("/api/last").catch(() => null); if (r) play({ ...await r.json(), door: location.origin, own: true }); }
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
