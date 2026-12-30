// Plays the last data this Mac gave instead of asking it. Used by the page saved to iCloud and by the app's own copy.
export function play(D) {
  const ask = window.fetch.bind(window), bytes = s => Uint8Array.from(atob(s), c => c.charCodeAt(0)), say = (x, status = 200) => new Response(JSON.stringify(x), { status }), rows = c => c.t.map((_, i) => Object.fromEntries(Object.keys(c).map(k => [k, c[k][i]])));
  window.LAST = { at: D.at, door: D.door, own: !!D.own, ask }; document.documentElement.classList.add("still");
  window.fetch = async (u, o) => {
    u = String(u); if (u.startsWith("/land.")) return D.land ? new Response(u === "/land.bin" ? bytes(D.land) : D.files["land.txt"]) : ask(u); if (o && o.method === "POST") return say({}, 503);
    if (u.startsWith("/api/replay")) { const at = +(u.split("at=")[1] || 0); return say(rows(D.replay).filter(r => r.t >= at)); }
    const k = u.replace(/&after=\d+/, ""), x = D.api[k]; return x == null ? say({}, 404) : say(k === u ? x : { ...x, new: [] });
  };
  window.EventSource = class { constructor() { const E = D.live; let i = 0; const go = () => { if (!E.length) return; const [t, m] = E[i]; if (this.onmessage) this.onmessage({ data: JSON.stringify(m) }); i = (i + 1) % E.length; this.next = setTimeout(go, i ? Math.min(8000, Math.max(200, 1000 * (E[i][0] - t))) : 2000); }; this.next = setTimeout(go, 600); } close() { clearTimeout(this.next); } };
}
