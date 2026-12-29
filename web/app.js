import { Globe, flat, GREEN, RED, WHITE, vec } from "/globe.js";
const $ = id => document.getElementById(id), el = (t, c, x) => { const e = document.createElement(t); if (c) e.className = c; if (x != null) e.textContent = x; return e; };
const size = n => { const u = ["B", "KB", "MB", "GB", "TB"]; let i = 0; while (n >= 1000 && i < 4) { n /= 1000; i++; } return (i && n < 100 ? n.toFixed(1) : Math.round(n)) + " " + u[i]; };
const names = new Intl.DisplayNames(["en"], { type: "region" }), country = c => c === "~near" ? "Near you" : names.of(c);
const when = t => { const d = new Date(t * 1000), n = new Date(), y = new Date(n - 864e5), same = x => d.toDateString() === x.toDateString(); return same(n) ? hm(t) : same(y) ? `yesterday ${hm(t)}` : `${d.toLocaleDateString("en-GB", { day: "numeric", month: "short", ...(d.getFullYear() === n.getFullYear() ? {} : { year: "numeric" }) })}, ${hm(t)}`; };
const tip = (b, t) => { b.title = t; return b; };
const hm = (t, s) => new Date(t * 1000).toLocaleTimeString("en-GB", { hour: "2-digit", minute: "2-digit", ...(s ? { second: "2-digit" } : {}) });
const get = u => fetch(u).then(r => { if (!r.ok) throw new Error(r.status); return r.json(); });
const post = (u, b) => fetch(u, { method: "POST", headers: { "X-Mac-Watch": "1", "Content-Type": "application/json" }, body: JSON.stringify(b) }).then(r => { if (!r.ok) throw new Error(r.status); });
const put = (n, ...k) => n.replaceChildren(...k);

let panels = []; const measure = () => { panels = [...document.querySelectorAll('#live section')].map(s => s.getBoundingClientRect()).filter(r => r.width && r.height); upright(); };
function upright() { const B = s => document.querySelector("#live " + s).getBoundingClientRect(); const r = B(".tr"), low = r.top > innerHeight / 2; globe.frame(Math.max(B(".tl").bottom, low ? 0 : r.bottom), Math.min(B(".br").top, low ? r.top : innerHeight, B(".bl").height ? B(".bl").top : innerHeight)); }
// The activity list: newest at the bottom, older lines fade towards the top. While you read older ones it holds still, and returns to the newest after half a minute.
let reading; const LOG = $("log"), fade = () => { const up = -LOG.scrollTop / (LOG.firstChild && LOG.firstChild.getBoundingClientRect().height || 20); [...LOG.children].forEach((li, i) => li.style.opacity = Math.max(.2, Math.min(1, 1 - (i - up) * .085))); };
const feed = rows => { if (Math.abs(LOG.scrollTop) > 2) return; put(LOG, ...rows); LOG.scrollTop = 0; fade(); };
LOG.addEventListener("scroll", () => { fade(); clearTimeout(reading); if (Math.abs(LOG.scrollTop) > 2) reading = setTimeout(() => LOG.scrollTo({ top: 0, behavior: "smooth" }), 30000); }, { passive: true });
let S = null, replay = null, shown = 0, mouse = null;
const places = new Map(), globe = (() => { try { return new Globe($("globe")); } catch (e) { console.warn(e); return flat(); } })(); if (globe.flat) document.body.append(el("p", "noglobe", "This browser cannot draw the globe. Everything else works.")); globe.land("/land.bin"); window.globe = globe;
const phone = matchMedia("(max-width:699px),(max-height:500px)"); globe.tight = phone.matches; phone.addEventListener("change", () => { globe.tight = phone.matches; if (S) refresh(); }); if (phone.matches && !globe.still) globe.zoom = .5;      // the globe rises into place

// ---- traffic to light ----
function show(items, spread = 1.9) {
  const T = globe.now();
  for (const f of items) {
    const bad = f.bad || f.denied > 0, color = bad ? RED : f.first ? WHITE : GREEN;
    if (f.near) { const sat = globe.sats.find(s => s.name === f.app), d = () => Math.random() * spread; if (!sat) { if (f.out + f.in > 0) globe.ripple(globe.home, color, T + d(), .05); continue; }
      if (f.out > 0) globe.link(sat, true, { color, delay: d(), width: .8 + Math.min(.8, Math.log10(f.out + 1) / 8) }); if (f.in > 0) globe.link(sat, false, { color, delay: d(), width: .8, bright: .45 }); continue; }
    if (f.lat == null) continue;
    const key = f.lat.toFixed(1) + "," + f.lon.toFixed(1), p = places.get(key) || { lat: f.lat, lon: f.lon, v: vec(f.lat, f.lon), bytes: 0, apps: new Set() };
    Object.assign(p, { city: f.city, cc: f.cc, org: f.org, host: f.host || p.host, rtt: f.rtt, color, at: T }); p.bytes += f.out + f.in; p.looked = !!f.looked; p.apps.add(f.looked ? f.host : f.app); places.set(key, p);
    const n = b => b > 0 ? Math.min(phone.matches ? 1 : 3, 1 + Math.floor(Math.log10(b) / 3)) : 0, w = b => .8 + Math.min(1, Math.log10(b + 1) / 8);
    const go = (a, b, k, by, bright) => { for (let i = 0; i < k; i++) globe.streak(a, b, { color, delay: (i + Math.random()) / k * spread, width: w(by) * (f.first || bad ? 1.35 : 1), life: 2.2 + Math.random() * .7, bright }); };
    go(globe.home, f, Math.max(n(f.out), f.denied || f.first || f.looked ? 1 : 0), f.out, 1); go(f, globe.home, f.denied ? 0 : n(f.in), f.in, .5);
  }
}
const here = ["127.0.0.1", "localhost"].includes(location.hostname); let live;
function listen() { live && live.close(); live = new EventSource("/api/live"); live.onmessage = heard; }
const heard = e => { const m = JSON.parse(e.data); if (m.type === "flows" && !replay && !focus && !document.hidden) show(m.items); if (m.type === "finding") refresh(); };
listen();
// iOS drops the connection while the app is in the background, so pick it up again on return.
document.addEventListener("visibilitychange", () => { if (!document.hidden) { if (live.readyState === 2 || !here) listen(); refresh(); } });

// ---- one device at a time ----
let focus = null, R = null;
const count = n => n.toLocaleString("en-GB"), dayOf = t => new Date(t * 1000).toLocaleDateString("en-GB", { day: "numeric", month: "short" });
async function look(name) {      // null is this Mac
  if (replay) stop(); focus = name; R = null; $("log").scrollTop = 0; places.clear(); globe.arcs = []; globe.sats = []; $("live").classList.toggle("device", !!name);
  $("name").textContent = name ? `Your ${name}` : "Mac Watcher"; say(name ? "Back to Mac" : "Replay the day"); $("open").textContent = name ? "Details" : "Open board";
  $("appsh").textContent = name ? "Busiest apps, today" : "Busiest apps, 15 minutes"; $("mode").classList.toggle("off", !!name); $("mode").textContent = name ? "Connecting" : "Live";
  await refresh(); if (name) await follow();
}
// The Mac reads the device only while this keeps asking.
async function follow() {
  const name = focus; if (!name || document.hidden || follow.busy) return; follow.busy = true;
  try { const r = await get(`/api/device?name=${encodeURIComponent(name)}` + (R ? `&after=${R.seq}` : "")); if (focus === name) { R = r; drawDevice(); show(r.new, 1.8); } } catch { if (focus === name && !R) { $("mode").textContent = "Offline"; } } finally { follow.busy = false; }
  if (focus && focus !== name) follow();
}
setInterval(follow, 2000);
const WHY = { setup: ["Set it up once", "Plug it into this Mac to start"], trust: ["Tap Trust on it", "Unlock it and allow this Mac"], locked: ["Unlock it", "It was restarted and is still locked"], away: ["Not on this Wi-Fi", "Join the Mac's Wi-Fi or plug it in"], wait: ["Connecting", "Unlock it if this takes long"] };
const LOG_WHY = { key: "NextDNS refused the key", gone: "The NextDNS profile is gone", odd: "NextDNS answers strangely", busy: "NextDNS is busy, trying again soon", offline: "Cannot reach NextDNS right now" }, sure = a => a.replace(/, probably$/, ""), at = t => new Date(t * 1000).toDateString() === new Date().toDateString() ? hm(t) : `${dayOf(t)}, ${hm(t)}`;
function drawDevice() {
  const m = R.live.mode, places_ = m === "cable" || m === "mac", why = WHY[R.live.why] || WHY.wait, D = R.dns, alone = D && !m, halt = D ? D.stopped || LOG_WHY[D.why] || "" : "", bad = Math.max(R.bad, D ? D.bad : 0);      // alone: only the site log, which needs no connection to the device
  $("mode").textContent = m || alone && !halt ? "Live" : alone ? "Not live" : R.live.why === "wait" ? "Connecting" : "Not live"; $("mode").classList.toggle("off", !(m || alone && !halt));
  $("status").textContent = m === "cable" ? "Live by cable" : m === "mac" ? "Live through this Mac" : m ? "Live over Wi-Fi" : alone ? halt || "Site log on, day and night" : why[0]; $("status").className = m || alone && !halt ? "ok" : alone ? "warn" : "dim"; put($("using"), ...(S.open.bad ? [el("div", "remote", `${S.open.bad} urgent ${S.open.bad > 1 ? "findings" : "finding"} on your Mac`)] : []), ...(m === "mac" ? [el("div", "", `Your ${focus} uses this Mac for its internet. When you are done, set Exit Node to None in Tailscale on it.`)] : []), ...(S.health.length ? [el("div", "", "On your Mac, Mac Watcher cannot see everything right now.")] : [])); $("card").classList.toggle("bad", !!bad);
  if (alone) { $("big").textContent = count(D.sites); $("bigsub").textContent = `${D.sites === 1 ? "site" : "sites"} your ${focus} looked up today`; $("bigsub2").textContent = `${count(D.n)} lookups` + (D.last ? `, the last at ${at(D.last)}` : ""); }
  else { $("big").textContent = size(R.o); $("bigsub").textContent = `sent from your ${focus} today, while open here`; $("bigsub2").textContent = `${size(R.i)} received` + (R.sites ? `, ${count(R.sites)} sites` : D ? `, ${count(D.sites)} sites looked up` : ""); }
  const tops = D && !R.where.length || alone; $("whereh").textContent = tops ? D.top.length ? "Most looked up, today" : "" : R.where.length ? "Where it went, today" : "";
  const list = tops ? D.top.map(x => [x.site, count(x.n), x.n, x.bad]) : R.where.map(w => [country(w.cc), size(w.o), w.o]), top = Math.max(1, ...list.map(x => x[2])); put($("where"), ...list.map(x => bar(x[0], x[1], x[2] / top, x[3])));
  $("appsh").textContent = alone ? D.apps.length ? "Lookups by app, a guess" : "" : "Busiest apps, today";
  put($("apps"), ...(alone ? D.apps.map(a => [sure(a.app), count(a.n)]) : R.apps.slice(0, 6).map(a => [a.app, size(a.o + a.i)])).map(([a, n]) => { const d = el("div"); d.append(el("span", "", a), el("span", "", n)); return d; }));
  $("cardt").textContent = bad ? `${bad} known malware ${bad > 1 ? "sites" : "site"}` : places_ || D && !D.stopped ? "No known malware sites" : D ? "The site log has stopped" : m ? "Apps and amounts only" : why[0];
  $("cards").textContent = bad ? "Tap to see which" : places_ ? "Checked as it happens" : D && D.stopped ? "Tap to see why" : alone ? "Checked against malware lists" : D ? "Amounts live, sites from its site log" : m ? "Plug it in to see places live" : why[1];
  feed((D && !places_ ? D.recent : R.recent).map(r => { const li = el("li", r.bad ? "danger" : "look"); li.append(el("time", "", hm(r.t)), (r.app ? `${r.app}: ` : "") + r.site); return li; }));
  const old = new Map(globe.sats.map(s => [s.name, s])), busy = alone ? D.apps.map(a => [sure(a.app), 0]) : R.busy.length ? R.busy.map(b => [b.app, b.n]) : R.apps.map(a => [a.app, 0]); globe.sats = busy.slice(0, phone.matches ? 2 : 5).map(([n, v]) => Object.assign(old.get(n) || { name: n }, { rate: v }));
  const T = globe.now(); for (const k of [...places.keys()]) if (k[0] === "r") places.delete(k);
  if (!places_) (D && D.places.length ? D.places : R.places).forEach((p, i) => places.set("r" + i, { lat: p.lat, lon: p.lon, v: vec(p.lat, p.lon), bytes: p.bytes || p.n, looked: !p.bytes, apps: new Set(p.apps), city: p.city, cc: p.cc, org: p.org, color: p.bad ? RED : GREEN, at: T }));      // the last week
  measure();
}
function dialog(title, text, steps, ...acts) { const D = $("why"), ol = el("ol"), row = el("div", "acts"); steps.forEach(t => ol.append(el("li", "", t))); row.append(...acts.filter(a => a.tagName === "BUTTON"), btn("Close", () => D.close())); put($("whybody"), el("h2", "", title), el("p", "", text), ol, ...acts.filter(a => a.tagName !== "BUTTON"), row); if (!D.open) D.showModal(); }
const setup = name => dialog(`See your ${name} live`, "Do this once. After that it connects by itself whenever you open this view.", [`Connect the ${name} to this Mac with a cable and unlock it.`, "Tap Trust on it and enter its passcode.", `In Finder on the Mac, click the ${name} in the sidebar, turn on "Show this ${name === "phone" ? "iPhone" : name} when on Wi-Fi" and click Apply.`]);
async function anywhere(name) {
  const ask = on => fetch("/api/exit", { method: "POST", headers: { "X-Mac-Watch": "1", "Content-Type": "application/json" }, body: JSON.stringify({ on }) }).then(r => r.json()).catch(() => ({ error: "Mac Watcher did not reply." }));
  const show = X => dialog(`Watch your ${name} away from home`, `Works on any Wi-Fi and on mobile data, without a cable. The ${name} then uses this Mac for its internet, so you see sites, places and amounts. App names are guesses from what the cable showed. If this Mac is shut or off meanwhile, the ${name} has no internet until you set Exit Node back to None.` + (X.error ? " " + X.error : ""),
    X.ready ? [`On the ${name}, open Tailscale, tap Exit Node and choose this Mac. Then open this view.`, "When you are done, set Exit Node back to None."]
      : [X.offered ? "This Mac is ready." : "Once: tap Set up this Mac below.", "Once: open Tailscale's page below, find this Mac, choose Edit route settings, tick Use as exit node and save. Only you can allow this.", "Come back here."],
    ...(X.ready ? [] : [X.offered ? btn("Check again", async () => show(await ask(false)), "primary") : btn("Set up this Mac", async () => show(await ask(true)), "primary"), btn("Open Tailscale's page", () => window.open("https://login.tailscale.com/admin/machines", "_blank", "noopener"))]));
  show(await ask(false));
}
function addReport(name) {
  const pick = el("input"), note = el("p", "dim"); pick.type = "file"; pick.hidden = true;
  pick.onchange = async () => { const f = pick.files[0]; if (!f) return; note.className = "dim"; note.textContent = "Reading the report..."; let r; try { r = await fetch("/api/device?name=" + encodeURIComponent(name), { method: "POST", headers: { "X-Mac-Watch": "1" }, body: f }).then(r => r.json()); } catch { r = { error: "Mac Watcher did not reply." }; }
    if (r.ok) { $("why").close(); pane("device"); } else { note.className = "warn"; note.textContent = r.error; } };
  dialog("Add the last 7 days", `Optional. Apple keeps a list of which app contacted which site on your ${name}, also away from home. The file stays on this Mac.`, [`On your ${name}, open Settings, Privacy & Security, App Privacy Report.`, "Tap the share button and choose Save to Files.", "Come back here and choose that file."], btn("Choose file", () => pick.click(), "primary"), note, pick);
}
// A tap on a device's light or its name opens that device. A drag still turns the globe.
let press = null; $("globe").addEventListener("pointerdown", e => press = [e.clientX, e.clientY, e.timeStamp]);
const touched = (x, y) => globe.crew.filter(d => d.v).map(d => { const [a, b] = globe.screen(d.v), w = d.box; return [w && x > w[0] - 6 && x < w[0] + w[1] + 6 && Math.abs(y - b) < 22 ? 0 : Math.hypot(a - x, b - y), d]; }).filter(h => h[0] < 34).sort((a, b) => a[0] - b[0])[0];
$("globe").addEventListener("pointerup", e => { if (!press || e.timeStamp - press[2] > 600 || Math.hypot(e.clientX - press[0], e.clientY - press[1]) > 10) return; const h = touched(e.clientX, e.clientY); if (!h) return; const n = h[1].name === globe.crew[0].name ? null : h[1].name; if (n !== focus) look(n); });

// ---- labels ----
const pool = []; let boxes = [];
const label = i => pool[i] || (pool[i] = $("labels").appendChild(el("div")));
globe.onframe = T => {
  boxes = []; let i = 0; const spots = [];
  const place = (v, cls, text, bold, dx, alpha) => { const [x, y] = globe.screen(v), w = (text.length + (bold || "").length) * 6.7 + 8; if (x < 0 || x > innerWidth) return false;
    const free = d => { const l = x + d, r = l + w; return l >= 4 && r <= innerWidth - 4 && !panels.some(p => l < p.right + 8 && p.left - 8 < r && y - 10 < p.bottom && p.top < y + 10) && !boxes.some(b => Math.abs(b[1] - y) < 15 && l < b[0] + b[2] && b[0] < r); };
    if (!free(dx)) { if (cls === "place") return false; dx = dx > 0 ? 4 - dx - w : 16; if (!free(dx)) return false; }      // no room on this side: try the other
    boxes.push([x + dx, y, w]); place.at = [x + dx, w]; const n = label(i++), k = cls + bold + text; if (n._k !== k) { n._k = k; n.className = cls; put(n, ...(bold ? [el("b", "", bold + " ")] : []), text); } n.style.transform = `translate3d(${(x + dx).toFixed(1)}px,${(y - 8).toFixed(1)}px,0)`; n.style.opacity = alpha.toFixed(2); return true; };
  const edge = v => Math.max(0, Math.min(1, globe.facing(v) / .22));
  const h = globe.rot(vec(globe.home.lat, globe.home.lon)); if (edge(h) > 0) place(h, "home", globe.home.label || "Home", "", 14, edge(h));
  for (const [k, d] of globe.crew.entries()) if (d.v) { const t = `Your ${d.name}`; d.box = place(d.v, (d.on ? "owner" : "owner off") + ((k ? d.name : null) === focus ? " here" : ""), "", t, d.v[0] < 0 ? -14 - (t.length + 1) * 7.4 : 16, 1) ? place.at : null; }
  for (const s of globe.sats) if (s.v && s.shown) place(s.v, "app", phone.matches ? "" : s.note || (s.rate ? size(s.rate) : ""), s.name, 14, 1);
  const near = [...places.entries()].filter(([k, p]) => T - p.at < 45 || (places.delete(k), false)).map(e => e[1]).sort((a, b) => (b.color === RED) - (a.color === RED) || b.bytes - a.bytes);
  globe.places = near.slice(0, 60);
  let n = 0; for (const p of near) { const v = globe.rot(p.v), a = edge(v); if (a <= 0) continue; const [x, y] = globe.screen(v); spots.push([x, y, p]); if (n < (phone.matches ? 2 : 9) && place(v, "place", p.city ? p.city.split(" (")[0] : country(p.cc), "", 10, a * Math.min(1, (45 - (T - p.at)) / 6))) n++; }
  while (i < pool.length) pool[i++].style.opacity = 0;
  const tip = $("tip"), hit = mouse && !globe.held && spots.map(s => [Math.hypot(s[0] - mouse[0], s[1] - mouse[1]), s[2]]).filter(s => s[0] < 16).sort((a, b) => a[0] - b[0])[0];
  if (hit) { const p = hit[1]; if (tip._p !== p) { tip._p = p; put(tip, el("b", "", [p.city, country(p.cc)].filter(Boolean).join(", ")), el("span", "", (p.looked ? `Looked up by your ${focus}: ${[...p.apps].slice(0, 4).join(", ")}.` : `${p.host || p.org}. Used by ${[...p.apps].slice(0, 4).join(", ")}.`) + (p.rtt ? ` Reply in ${Math.round(p.rtt)} ms.` : ""))); } tip.style.transform = `translate(${Math.min(mouse[0] + 14, innerWidth - 310)}px,${mouse[1] + 14}px)`; }
  else tip._p = null; tip.style.opacity = hit ? 1 : 0;
  if (S && !focus) { const to = S.totals.o; shown = Math.abs(to - shown) < 500 ? to : shown + (to - shown) * .08; const t = size(shown); if ($("big").textContent !== t) $("big").textContent = t; }
  if (replay) step(T);
};
$("globe").addEventListener("pointermove", e => mouse = [e.clientX, e.clientY]); $("globe").addEventListener("pointerleave", () => mouse = null);

// ---- replay ----
// the button shows an icon, so its words are the tooltip and what VoiceOver reads
function say(t) { $("replay").textContent = t; $("replay").title = t === "Back to Mac" ? "" : t; }
async function start(at) {
  let rows; try { rows = await get("/api/replay" + (at ? "?at=" + at : "")); } catch { if (!refresh.lost) { const m = $("mode"), bad = "Could not load it"; m.textContent = bad; m.classList.add("off"); setTimeout(() => { if (m.textContent === bad) { m.textContent = "Live"; m.classList.remove("off"); } }, 3000); } return; } if (!rows.length) return;
  const from = rows[0].t, to = at ? Math.min(at + 86400, Date.now() / 1000) : Date.now() / 1000, secs = Math.max(12, Math.min(60, (to - from) / 1440)); globe.arcs = []; places.clear();
  $("replay").classList.add("on"); replay = { rows, i: 0, from, to, t0: globe.now(), secs }; say("Stop replay"); $("mode").textContent = at ? dayOf(at) : "Replay"; $("mode").classList.add("off");
}
function stop() { replay = null; $("replay").classList.remove("on"); say("Replay the day"); $("mode").textContent = "Live"; $("mode").classList.remove("off"); tick(); }
function step(T) { const r = replay, k = (T - r.t0) / r.secs, t = r.from + k * (r.to - r.from); $("clock").textContent = hm(Math.min(t, r.to)); const batch = []; while (r.i < r.rows.length && r.rows[r.i].t <= t) batch.push(r.rows[r.i++]); if (batch.length) show(batch.slice(0, 60), .8); if (k > 1.04) stop(); }
$("replay").onclick = () => focus ? look(null) : replay ? stop() : start();

// ---- side panels ----
const bar = (name, val, k, red) => { const d = el("div", "bar"), i = el("i", red ? "d" : ""); i.style.width = Math.max(2, k * 100) + "%"; d.append(el("span", "", name), el("span", "", val), i); return d; };
async function refresh() {
  try { S = await get("/api/state"); } catch (e) { $("status").textContent = e.message === "401" ? "This browser was not recognised. Type mac-watch in Terminal to open the page" : here ? "Not running" : "Cannot reach your Mac. Is it awake, with Tailscale on here?"; $("status").className = "warn"; $("mode").textContent = "Offline"; $("mode").classList.add("off"); refresh.lost = true; globe.crew.forEach(d => d.on = false); return; }
  refresh.edition ??= S.edition; if (S.edition !== refresh.edition && !focus && $("board").hidden && !$("why").open) return location.reload();      // Mac Watcher was updated while this page stayed open
  if (refresh.lost) { refresh.lost = false; if (!replay && !focus) { $("mode").textContent = "Live"; $("mode").classList.remove("off"); } listen(); }
  const had = new Map(globe.crew.map(d => [d.name, d])); globe.crew = S.devices.map(d => Object.assign(had.get(d.name) || {}, d));
  if (phone.matches) put($("who"), ...S.devices.map((d, i) => { const b = btn(d.name === "phone" ? "Phone" : d.name, () => { const n = i ? d.name : null; if (n !== focus) look(n); }, d.on ? "on" : ""); b.setAttribute("aria-pressed", (i ? d.name : null) === focus); return b; }));
  globe.home = S.home; const act = Object.fromEntries(S.active.map(a => [a.cc, a.bad ? -1 : .75])); if (JSON.stringify(act) !== refresh.act) { refresh.act = JSON.stringify(act); globe.tint(act); } if (!refresh.done) { refresh.done = 1; globe.lon = S.home.lon - 35; globe.lat = 12; globe.face(S.home); }
  if (focus) return;
  const learning = S.now < S.learn_until, left = Math.ceil((S.learn_until - S.now) / 3600);
  $("status").textContent = !S.live ? "No traffic data arriving" : S.health.length ? "Watching, but not everything" : learning ? `Watching. Learning what is normal for ${left} more h` : "Watching"; $("status").className = S.live && !S.health.length ? "ok" : "warn";
  $("bigsub").textContent = S.started > S.day ? `sent from this Mac since ${hm(S.started)}` : "sent from this Mac today";
  $("bigsub2").textContent = `${size(S.totals.i)} received, ${S.totals.r} addresses` + (S.snitch ? `, ${S.totals.d} blocked` : "");
  const top = Math.max(1, ...S.where.map(w => w.o)); put($("where"), ...S.where.filter(w => w.o + w.i + w.d > 0).slice(0, 7).map(w => bar(country(w.cc), size(w.o), w.o / top, w.d > 0 && !w.o)));
  put($("apps"), ...S.recent.map(a => { const d = el("div"); d.append(el("span", "", a.app), el("span", "", size(a.o + a.i))); return d; }));
  const old = new Map(globe.sats.map(s => [s.name, s])), want = S.recent.filter(a => a.o + a.i > 0).slice(0, phone.matches ? 2 : 5).map(a => a.app), keep = globe.sats.filter(s => want.includes(s.name)).map(s => s.name);
  globe.sats = [...keep, ...want.filter(n => !keep.includes(n))].map(n => { const a = S.recent.find(r => r.app === n), s = old.get(n) || { name: n }; s.rate = a.o + a.i; s.hot = a.d > 0; return s; });
  put($("using"), ...S.health.map(h => el("div", "", h + ".")), ...S.using.map(u => el("div", u.kind === "remote" ? "remote" : "", u.kind === "remote" ? `${u.detail} is connected through ${u.app}` : `${u.app} is using your ${u.kind}`)));
  if (S.alerts === false) $("using").append(el("div", "", "Alerts are off. Allow notifications for Mac Watch in System Settings."));
  const o = S.open; $("card").classList.toggle("bad", o.bad > 0); $("cardt").textContent = o.bad ? `${o.bad} urgent ${o.bad > 1 ? "findings" : "finding"}` : o.n ? `${o.n} to review` : "Nothing to review";
  $("cards").textContent = o.n ? phone.matches ? "Tap to see why" : "Open the board to see why" : learning ? "New contacts are being learned, malware is still flagged" : "No unusual contacts";
  if (phone.matches && !o.n && S.log[0]) $("cards").textContent = `${when(S.log[0].ts)}  ${S.log[0].text}`;
  feed(S.log.map(l => { const li = el("li", ["danger", "malware", "remote", "protection", "maker"].includes(l.kind) ? "danger" : l.kind === "sensor" ? "sensor" : l.kind === "learn" ? "" : "look"); li.append(el("time", "", hm(l.ts)), (new Date(l.ts * 1000).toDateString() === new Date().toDateString() ? "" : when(l.ts).split(/,? \d\d:/)[0].replace(/^y/, "Y") + ": ") + l.text); return li; }));
  chart(); measure();
}
function chart() {
  const c = $("time"), r = Math.min(devicePixelRatio, 2), w = c.clientWidth, h = c.clientHeight; if (!w) return; c.width = w * r; c.height = h * r; const g = c.getContext("2d"); g.scale(r, r);
  const top = Math.max(1, ...S.bins.map(b => b.o)), bw = w / 144; g.fillStyle = "#1c2722"; g.fillRect(0, h - 15, w, 1); g.font = "10px ui-monospace,Menlo,monospace"; g.fillStyle = "#71827a"; for (let i = 3; i < 24; i += 3) { g.textAlign = "center"; g.fillText(String(i).padStart(2, "0") + ":00", i / 24 * w, h - 2); }
  for (const b of S.bins) { const k = Math.sqrt(b.o / top) * (h - 20); g.fillStyle = "#4fc684"; g.fillRect(b.b * bw + .5, h - 16 - k, Math.max(1.5, bw - 1), k); if (b.d) { g.fillStyle = "#ff6b61"; g.fillRect(b.b * bw + .5, h - 19 - k, Math.max(1.5, bw - 1), 3); } }
  for (const m of S.marks) { g.fillStyle = m.bad ? "#ff6b61" : "#fff"; g.beginPath(); g.arc((m.b + .5) * bw, 3, 2, 0, 7); g.fill(); }
  g.fillStyle = "#eaf3ee"; g.fillRect((S.now - S.day) / 86400 * w, 6, 1, h - 21);
}
const tick = () => { if (!replay) $("clock").textContent = hm(Date.now() / 1000, true); }; tick(); setInterval(tick, 1000); refresh(); setInterval(() => document.hidden || refresh(), 4000); addEventListener("resize", () => { globe.size(); if (S) chart(); measure(); });

// ---- full screen ----
const full = async () => { try { await (document.fullscreenElement ? document.exitFullscreen() : document.documentElement.requestFullscreen()); } catch { $("full").textContent = "Press ⌃⌘F instead"; setTimeout(() => $("full").textContent = "Full screen", 4000); } };
$("full").onclick = full; if (!document.fullscreenEnabled || navigator.standalone || matchMedia("(display-mode: standalone)").matches) $("full").hidden = true;      // iPhone: Add to Home Screen is full screen already
 document.addEventListener("fullscreenchange", () => { $("full").textContent = document.fullscreenElement ? "Exit full screen" : "Full screen"; wake(); });
let idle; const wake = () => { $("live").classList.remove("idle"); clearTimeout(idle); if (document.fullscreenElement) idle = setTimeout(() => $("live").classList.add("idle"), 3500); }; for (const e of ["pointermove", "pointerdown", "keydown"]) addEventListener(e, wake);
addEventListener("keydown", e => { if (e.target.tagName === "INPUT" || $("why").open || e.metaKey || e.ctrlKey || e.altKey) return; if (e.key === "f") full(); if (e.key === "r" && !$("live").hidden) $("replay").click(); if (e.key === "b") board($("board").hidden); });

// ---- board ----
let tab = "review"; const board = (on, t) => { $("board").hidden = !on; $("live").hidden = on; if (on) pane(t || tab); else globe.size(); };
$("open").onclick = $("card").onclick = () => !focus ? board(true, "review") : R && !R.dns && !R.live.mode && ["setup", "trust"].includes(R.live.why) ? setup(focus) : board(true, "device"); $("back").onclick = () => board(false); document.querySelectorAll("nav button").forEach(b => b.onclick = () => pane(b.dataset.t));
async function pane(t) { tab = t; document.querySelectorAll("nav button").forEach(b => b.setAttribute("aria-selected", b.dataset.t === t)); $("board").classList.toggle("device", t === "device"); const P = $("pane"); try { const n = await views[t](); if (tab === t) put(P, ...n); } catch (e) { put(P, el("div", "empty", "Could not load this. Is Mac watch still running?")); } }
const btn = (x, f, c) => { const b = el("button", c, x); b.onclick = f; return b; };
async function explain(who) {
  const D = $("why"), B = $("whybody"), q = new URLSearchParams(who); let X; put(B, el("p", "", "Looking it up on this Mac...")); if (!D.open) D.showModal();
  const close = btn("Close", () => D.close());
  try { X = await get("/api/explain?" + q); } catch { put(B, el("p", "", "Nothing is recorded about this any more."), close); return; }
  const draw = (note, busy) => {
    const dl = el("dl"), out = [el("h2", "", X.org ? `${X.app} and ${X.org}` : X.app)];
    if (X.answer) { const a = el("div", "answer"); a.append(...X.answer.text.split("\n").filter(l => l.trim()).map(l => el("p", "", l)), el("p", "", "Written by Claude from the facts below. It can be wrong.")); out.push(a); }
    if (note) out.push(el("p", busy ? "dim" : "warn", note));
    X.facts.forEach(([k, v]) => dl.append(el("dt", "", k), el("dd", "", v))); out.push(dl);
    const s = el("details"); s.open = !X.answer && X.ready; s.append(el("summary", "", "What Claude gets if you ask"), el("pre", "", X.sent), el("p", "", "Sent to Anthropic through Claude Code on this Mac, using your own Claude plan. Claude Code also adds your account email, the macOS version and the date.")); out.push(s);
    const acts = el("div", "acts"), go = btn(X.answer ? "Ask again" : "Ask Claude", async () => { draw("Claude is writing. This takes a few seconds.", true); try { const r = await fetch("/api/explain", { method: "POST", headers: { "X-Mac-Watch": "1", "Content-Type": "application/json" }, body: JSON.stringify(who) }).then(r => r.json()); if (r.answer) X.answer = r.answer; draw(r.error); } catch { draw("Mac watch did not reply."); } }, "go");
    go.disabled = !!busy; if (X.ready) acts.append(go); acts.append(btn("Close", () => D.close())); out.push(acts); put(B, ...out);
  };
  draw(X.ready ? "" : "Install Claude Code to get a written explanation. These are the facts on this Mac.");
}
$("why").addEventListener("click", e => { if (e.target === $("why")) $("why").close(); });
const list = a => a.length < 2 ? a.join("") : a.slice(0, -1).join(", ") + " and " + a[a.length - 1];
function away(W) {
  const d = el("div", "item away" + (W.remote.length ? " danger" : "")), a = el("div"), mins = W.minutes;
  a.append(el("b", "", W.still ? `Since you left this Mac at ${when(W.start)}` : `While you were away, ${when(W.start)} to ${when(W.end)}`));
  if (!mins) a.append(el("p", "", "Nothing was sent. The Mac was asleep or offline."));
  else a.append(el("p", "", `${size(W.sent)} sent and ${size(W.received)} received` + (W.apps.length ? `, mostly by ${list(W.apps.map(x => `${x.app} (${size(x.o)})`))}` : "") + "."));
  a.append(el("p", "", [W.remote.length ? `Connected remotely: ${list(W.remote)}.` : "No remote connection was seen.", W.sensors.length ? list(W.sensors) + "." : "No use of the camera, microphone or screen was seen.", W.found ? `${W.found} new ${W.found > 1 ? "things" : "thing"} to review.` : "Nothing unusual was found."].join(" ")));
  d.append(a); return d;
}
const views = {
  async device() {
    const D = await get(`/api/device?name=${encodeURIComponent(focus)}&report=1`), P = D.report, day = t => `${dayOf(t)}, ${hm(t)}`, m = D.live.mode, bad = x => x.bad ? " (known malware)" : "";
    const fold = (n, c, rows) => { const d = el("details"), s = el("summary"), t = el("table"); s.append(el("b", "", n), el("span", "", c)); rows.forEach(r => { const x = t.insertRow(); r.forEach(v => x.insertCell().textContent = v); }); d.append(s, t); return d; };
    const N = D.dns, times = n => `${count(n)} time${n === 1 ? "" : "s"}`; const out = [el("h2", "", `Your ${focus}`), el("p", "", (N ? "Sites are recorded day and night, on Wi-Fi and on mobile data. Apps with amounts are recorded" : "Recorded") + ` only while you have this view open. By cable you see apps, places and amounts. Over Wi-Fi, iOS shares only apps and amounts` + (m === "mac" ? `. Through this Mac you see sites, places and amounts, and app names are guesses.` : m === "wifi" && D.placed ? `, so the places on the globe are from the cable, last on ${day(D.placed)}.` : "."))];
    const how = el("div", "acts"); if (!m) how.append(btn("How to connect it", () => setup(focus))); if (m !== "mac") how.append(btn("Watch it away from home", () => anywhere(focus))); if (how.firstChild) out.push(how);
    if (N) {
      const line = (x, t) => [x.site + bad(x), x.app ? sure(x.app) + "?" : "", times(x.n), t(x.last)];
      out.push(el("h3", "", "Sites it looked up"), ...N.trouble.map(t => el("p", "warn", t + ".")), el("p", N.why && !N.trouble.length || N.daily * 30 > N.free ? "warn" : "", (N.why && !N.trouble.length ? LOG_WHY[N.why] + ". " : "") + `${count(N.used)} of ${count(N.free)} free lookups used this month, all devices together` + (N.daily ? `, about ${count(N.daily)} a day.` : ".") + (N.used > N.free ? " The log pauses until next month. The internet on your devices is not affected." : "") + " App names are guesses."));
      N.days.forEach((d, i) => { const n = d.groups.reduce((a, g) => a + g.n, 0), title = i || dayOf(d.day) !== dayOf(D.now) ? dayOf(d.day) : "Today"; if (title === "Today") out.push(...d.groups.map(g => fold(g.site + bad(g), times(g.n), g.hosts.map(h => line(h, hm))))); else out.push(fold(title, `${count(d.groups.length)}${d.groups.length >= 80 ? " or more" : ""} sites, ${times(n)}`, d.groups.map(g => line({ ...g, app: "" }, hm)))); });
    }
    out.push(el("h3", "", N ? "Apps with amounts, today" : "Apps today"), ...(D.apps.length ? D.apps.map(a => fold(a.app, `${size(a.o)} sent, ${size(a.i)} received`, a.sites.length ? a.sites.map(x => [x.site + bad(x), x.org && x.org !== x.site ? x.org : "", x.cc ? country(x.cc) : "", size(x.o + x.i), hm(x.last)]) : [["Plug it in to see where this app connects."]])) : [el("p", "", "Nothing recorded yet.")]));
    out.push(el("h3", "", "Earlier, from Apple's report")); if (P && P.at) out.push(el("p", "", `${day(P.start)} to ${day(P.end)}. Apple does not record amounts.`), ...P.apps.map(a => fold(a.app, `${count(a.hits)} contacts`, a.sites.map(x => [x.site + bad(x), `${count(x.hits)} times`, day(x.last)]))), ...(P.use.length ? [fold("Camera, location and more", `${P.use.length}`, P.use.map(u => [u.app, u.kind, `${u.n} time${u.n > 1 ? "s" : ""}`, day(u.last)]))] : []));
    out.push(btn(P && P.at ? "Replace the report" : "Add the last 7 days", () => addReport(focus))); return out;
  },
  async review() {
    const [F, W] = await Promise.all([get("/api/findings"), get("/api/away")]), top = W.map(away); if (!F.length) return [...top, el("div", "empty", S && S.now < S.learn_until ? `Still learning what is normal, until ${new Date(S.learn_until * 1000).toLocaleString("en-GB", { weekday: "long", hour: "2-digit", minute: "2-digit" })}. Known malware is flagged straight away.` : "Nothing unusual so far.")];
    return [...top, ...F.map(f => { const d = el("div", `item ${f.level} ${f.status === "open" ? "" : "done"}`), a = el("div"), b = el("div", "acts"), mark = s => async e => { const b = e.target; try { await post("/api/finding", { id: f.id, status: s }); } catch { b.textContent = "Not saved. Is your Mac awake?"; return; } await refresh(); pane("review"); };
      a.append(el("b", "", f.why), el("p", "", [when(f.ts), f.host || f.ip, f.org, f.near ? "answers from near you" : [f.city, f.cc && country(f.cc)].filter(Boolean).join(", ")].filter(Boolean).join(" · ")));
      if (f.status === "open") { if (f.signer) a.append(el("p", "", f.signer)); const D = el("details", "todo"), O = el("ol"); D.open = f.level === "danger"; D.append(el("summary", "", "What to do")); O.append(...f.todo.map(t => el("li", "", t))); D.append(O); a.append(D);
        const more = [f.detail, !["permission", "startup"].includes(f.kind) && f.path].filter(Boolean).join("\n"); if (more) { const X = el("details", "todo"); X.open = f.level === "danger"; X.append(el("summary", "", "Details"), ...more.split("\n").map(t => el("p", "path", t))); a.append(X); } }
      if (!["remote", "blind", "wifi", "sitelog"].includes(f.kind)) b.append(btn("Explain", () => explain({ finding: f.id })));
      if (f.status === "open") b.append(tip(btn("Expected", mark("normal")), f.expected), ...(f.expected.startsWith("This one") ? [] : [tip(btn("Hide", mark("done")), "Put this away. You hear about it again if it happens again")])); else b.append(el("span", "dim", f.status === "over" ? (f.kind === "wifi" ? "You left this network" : f.kind === "patch" ? "Fixed" : f.kind === "backup" ? "Backed up" : "Working again") : f.status === "normal" ? "Expected" : "Hidden"), ...(f.status === "over" ? [] : [btn("Undo", mark("open"))])); d.append(a, b); return d; })];
  },
  async apps() {
    const A = await get("/api/apps"); if (!A.length) return [el("div", "empty", "No traffic recorded yet.")];
    return [el("p", "", "Last 7 days, most data sent first. Open an app to see who it talks to."), ...A.map(a => { const d = el("details"), s = el("summary"), t = el("table"); const N = el("b", "", a.app); if (a.about) N.append(el("small", "", a.about)); s.append(N, el("span", "", size(a.o) + " sent"), el("span", "", size(a.i) + " received"));
      a.places.forEach(p => { const r = t.insertRow(); [p.org || "Unknown owner", p.near ? "Near you" : p.cc ? country(p.cc) : "Unknown", size(p.o) + " sent"].forEach(x => r.insertCell().textContent = x); const c = r.insertCell(); if (p.org) c.append(btn("Explain", () => explain({ app: a.app, org: p.org }))); }); d.append(s, t); return d; })];
  },
  async access() {
    const A = await get("/api/access"), out = [], day = t => new Date(t * 1000).toLocaleString("en-GB", { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" });
    const item = (t, p, c) => { const d = el("div", "item " + (c || "")), a = el("div"); a.append(el("b", "", t), el("p", "", p)); d.append(a); return d; };
    out.push(el("h3", "", "In use now"), ...(A.now.length ? A.now.map(u => u.kind === "remote" ? item(`${u.detail} is connected to this Mac`, `Through ${u.app}, since ${day(u.start)}`, "danger") : item(`${u.app} is using your ${u.kind}`, `Since ${day(u.start)}`)) : [el("p", "", "Nothing is using your camera, microphone, screen or location, and nobody is connected remotely.")]));
    const fold = (n, c, rows) => { const d = el("details"), s = el("summary"), t = el("table"); s.append(el("b", "", n), el("span", "", c)); rows.forEach(r => { const x = t.insertRow(); r.forEach(v => x.insertCell().textContent = v); }); d.append(s, t); return d; };
    if (A.wifi) out.push(el("h3", "", "This Wi-Fi"), item(A.wifi.ok === false ? "Weak protection" : A.wifi.ok ? "Well protected" : "Unknown protection", A.wifi.text, A.wifi.ok === false ? "danger" : ""));
    out.push(el("h3", "", "Ways into this Mac"), A.doors.length ? item(A.doors.join(", ") + (A.doors.length > 1 ? " are open" : " is open"), `Any device on the same network can try to connect${A.firewall === false ? ", and the macOS firewall is off" : ""}. Turn off what you do not use in System Settings, General, Sharing.`, A.firewall === false ? "danger" : "") : el("p", "", "None of the usual remote access services is open, like Screen Sharing or SSH." + (A.openers.length ? ` ${A.openers.length === 1 ? "One other program accepts" : A.openers.length + " other programs accept"} connections, listed below.` : "")));
    if (A.openers.length) out.push(fold("Programs that accept connections", `${A.openers.length}`, A.openers.map(o => [o.app, o.ports === "changing" ? "changing port" : `port ${o.ports}`])), el("p", "dim", "You are told when a new one appears."));
    if (A.typing.length) out.push(fold("Programs that can read what you type", `${A.typing.length}`, A.typing.map(x => [x]))), out.push(el("p", "dim", "Shortcut and remote control apps need this. You are told when a new one starts."));
    out.push(el("h3", "", "This Mac's own protection"), ...[...(A.backup ? [A.backup] : []), ...A.protections].map(p => item(p.name, p.text, p.ok === false ? "danger" : "")));
    if (A.incoming.length) { const w = el("details"), s = el("summary"), t = el("table"); s.append(el("b", "", "Devices that connected to this Mac"), el("span", "", `${A.incoming.length}`)); A.incoming.forEach(i => { const r = t.insertRow(); [i.host || i.ip, i.app, `${i.n} time${i.n > 1 ? "s" : ""}`, day(i.last)].forEach(x => r.insertCell().textContent = x); }); w.append(s, t); out.push(w); }
    const R = A.recent; out.push(el("h3", "", "Used in the last 7 days")); if (R.length) { const w = el("details"), t = el("table"); w.open = true; const s = el("summary"); s.append(el("b", "", "App"), el("span", "", "Last used")); R.forEach(u => { const r = t.insertRow(); [u.kind === "remote" ? `${u.detail} through ${u.app}` : u.app, u.kind === "remote" ? "remote control" : u.kind, `${u.n} time${u.n > 1 ? "s" : ""}`, day(u.last)].forEach(x => r.insertCell().textContent = x); }); w.append(s, t); out.push(w); } else out.push(el("p", "", "Nothing recorded yet. This fills up from now on."));
    out.push(el("h3", "", "Allowed by you in System Settings"), el("p", "", "Being allowed is not the same as being used. Remove what you do not recognise under Privacy & Security."));
    if (!A.permissions) out.push(el("p", "", "macOS does not allow this yet. Turn on Mac Watch in System Settings, Privacy & Security, Full Disk Access."));
    else for (const [k, v] of Object.entries(A.permissions).sort((a, b) => a[0].localeCompare(b[0]))) { const d = el("details"), s = el("summary"), c = el("div", "chips"); s.append(el("b", "", k), el("span", "", `${v.length} app${v.length > 1 ? "s" : ""}`)); c.append(...v.map(x => el("span", "", x.app))); d.append(s, c); out.push(d); }
    const K = A.knock, Z = A.santa;
    out.push(el("h3", "", "Everything that can start by itself"), !K.here ? el("p", "", "Install KnockKnock to have this checked every day.") : K.failed ? item("The daily scan keeps failing", "Open KnockKnock once to see why. New items of rare kinds go unseen until it works.", "danger") : !K.at ? el("p", "", "The first daily scan is still to come.") : K.unsigned.length ? fold("Without a known developer", `${K.unsigned.length} of ${K.n}`, K.unsigned.map(x => [x])) : item(`${K.n} items, all from known developers`, "Checked by KnockKnock on this Mac"));
    if (K.at) out.push(el("p", "dim", `Last scan by KnockKnock: ${day(K.at)}. You are told about anything new and unusual.`));
    out.push(el("h3", "", "Programs without a known developer that ran"), !Z.here ? el("p", "", "Set up Santa to record these, even when they never go online.") : Z.programs.length ? fold("Seen by Santa", `${Z.programs.length}`, Z.programs.map(p => [p.path, p.blocked ? "stopped" : p.downloaded ? "downloaded" : "", day(p.last)])) : el("p", "", "None so far."));
    if (A.trusted.length) { out.push(el("h3", "", "Trusted add-ons"), el("p", "", "You are told when a new one appears.")); for (const g of A.trusted) { const d = el("details"), s = el("summary"), c = el("div", "chips"); s.append(el("b", "", g.name), el("span", "", `${g.items.length}`)); c.append(...g.items.map(x => el("span", "", x))); d.append(s, c); out.push(d); } }
    if (A.powers.length) out.push(fold("What browser extensions may do", `${A.powers.length}`, A.powers.map(p => [p.name, p.can]))), out[out.length - 1].classList.add("words"), out.push(el("p", "dim", "You are told when one of them can suddenly do more. Safari does not record this."));
    return out;
  },
  async updates() {
    const U = await get("/api/updates"), out = [], J = U.jobs, busy = Object.values(J).some(j => ["waiting", "running"].includes(j.state)), away = !["127.0.0.1", "localhost"].includes(location.hostname);
    const press = (x, what, name = "") => { const j = J[`${what}:${name}`], on = j && ["waiting", "running"].includes(j.state), b = btn(on ? j.state === "waiting" ? "Waiting" : "Working" : x, async () => { b.disabled = true; try { await post("/api/update", { what, name }); } catch { b.textContent = "Did not work. Try again"; b.disabled = false; return; } if (!["open", "latest", "store", "cask"].includes(what)) pane("updates"); else b.disabled = false; }); b.disabled = !!on; return b; };
    const said = key => { const j = J[key]; return j ? [el("p", j.state === "failed" ? "warn" : "", j.text)] : []; };
    const item = (t, p, bs, c, more = []) => { const d = el("div", "item " + (c || "")), a = el("div"), b = el("div", "acts"); a.append(el("b", "", t), ...(p ? [el("p", "", p)] : []), ...more); b.append(...bs); d.append(a, ...(bs.length ? [b] : [])); return d; };
    const level = w => w >= 9 ? "critical" : w >= 7 ? "serious" : w >= 4 ? "medium" : w ? "minor" : "not rated", known = h => `${h.n} known hole${h.n > 1 ? "s" : ""}, worst is ${level(h.worst)}`, S2 = n => n === 1 ? "" : "s", ones = (x, n, all = "the ") => n === 1 ? `${x} the safe one` : `${x} ${all}${n} safe ones`;
    const was = new Map([...document.querySelectorAll("#pane details.ups")].map(d => [d.dataset.k, d.open])), fold = (title, note, rows, open) => { const d = el("details", "ups"), s = el("summary"), t = el("table"); d.dataset.k = title; d.open = was.has(title) ? was.get(title) : !!open; s.append(el("b", "", title), el("span", "", note)); rows.forEach(r => { const x = t.insertRow(); r.forEach(v => { const c = x.insertCell(); v instanceof Node ? c.append(v) : c.textContent = v; }); }); d.append(s, t); return d; };
    const day = t => t ? when(t) : "not yet", err = Object.values(U.errors).join(". ");
    out.push(item(busy ? "Working on it" : U.busy ? "Checking" : U.deep_at ? "Checked for updates and known security holes" : "The first full check is still to come", `New versions: ${day(U.light_at)}, then every day. Security holes: ${day(U.deep_at)}, then every week. Nothing is installed until you click, and a brand new version waits three days in case it was tampered with.`, [press("Check now", "check")], "", [...said("check:"), ...(err ? [el("p", "warn", `Last problem: ${err}`)] : [])]));
    const hot = [...U.brew.filter(r => r.holes && r.holes.exploited.length).map(r => item(`${r.name} from Homebrew`, `Used in real attacks. ${r.have}, the new version is ${r.new}.`, [press("Update", "brew", r.name)], "danger")), ...U.places.flatMap(p => p.holes.filter(h => h.evil || h.exploited.length).map(h => item(`${h.name} ${h.have} in ${p.name}`, h.evil ? "A known malicious package." : `Used in real attacks. Fixed in version ${h.to}.`, p.kind === "project" || !h.to && p.kind === "python" ? [] : [press("Update", p.kind, p.kind === "python" ? `${p.name}|${h.name}` : p.name)], "danger", said(`${p.kind}:${p.name}|${h.name}`))))];
    if (hot.length) out.push(el("h3", "", "Fix these first"), ...hot);
    if (U.apps.length) {
      const own = U.apps.filter(a => !a.brew), managed = U.apps.filter(a => a.brew), rows = l => l.map(a => [a.name, `${a.have} to ${a.new}`, a.wait ? "Brand new, waiting" : away ? "" : a.brew ? press("Update", "cask", a.name) : a.can ? press("Open", "open", a.name) : ""]);
      out.push(el("h3", "", "Apps"), el("p", "", `${U.apps.length} are behind. Browsers come first, because they open things from strangers.` + (away ? " Update them on the Mac itself." : "")));
      if (managed.length) { out.push(fold("From Homebrew", `${managed.length}`, rows(managed), true)); if (!away) out.push(press(managed.length > 1 ? `Update all ${managed.length} in Terminal` : "Update it in Terminal", "cask", "*"), el("p", "dim", "Opens a Terminal window, because some ask for your password. Press Check now afterwards.")); }
      if (own.length) { out.push(fold("Update inside the app", `${own.length}`, rows(own), true), el("p", "dim", "Open one and choose Check for Updates in its menu. A jump to a new main version can cost money, so nothing is replaced for you.")); if (U.latest && !away) out.push(press("Open Latest, it can update many of them at once", "latest")); }
    }
    if (!away) out.push(el("p", "", "Apps from the App Store are updated there."), press("Open App Store updates", "store"));
    if (U.homebrew) {
      const also = r => { const o = r.big.filter(x => !x.startsWith(r.name + " ")), own = o.length < r.big.length; return own && !o.length ? "New main version" : `${own ? "New main version, and also moves" : "Also moves"} ${o.slice(0, 2).join(", ")}${o.length > 2 ? ` and ${o.length - 2} more` : ""}`; };
      const risky = U.brew.filter(r => r.holes), rest = U.brew.filter(r => !r.holes), rows = l => l.map(r => [r.name, `${r.have} to ${r.new}` + (r.holes ? `. ${known(r.holes)}` : "") + (r.big && r.big.length ? `. ${also(r)}` : ""), r.wait ? "Brand new, waiting" : press("Update", "brew", r.name)]);
      out.push(el("h3", "", "Command line tools from Homebrew"), ...["brew:*holes", "brew:*"].flatMap(said), ...U.brew.map(r => J[`brew:${r.name}`]).filter(j => j && j.state === "failed").map(j => el("p", "warn", j.text)));
      if (!U.brew.length) out.push(el("p", "", U.light_at ? "All up to date." : "Not checked yet."));
      if (risky.length) out.push(fold("With known security holes", `${risky.length}`, rows(risky)), ...(U.safe["*holes"] ? [press(ones("Update", U.safe["*holes"]), "brew", "*holes")] : []));
      if (rest.length) out.push(fold("Only a newer version", `${rest.length}`, rows(rest)), ...(U.safe["*"] ? [press(ones("Update", U.safe["*"], "all "), "brew", "*")] : []));
      if (U.brew.length) out.push(el("p", "dim", "Safe means that nothing moves to a new main version, which can change how a tool works. Homebrew also updates what a tool shares with others. Update the rest one by one, when you have time to check."));
      if (U.nofix.length) out.push(el("p", "dim", `Known holes without a newer version yet: ${U.nofix.join(", ")}.`));
    }
    const kinds = { python: "Python environments", npm: "Node tools", project: "Your own projects" };
    if (!U.scanner) out.push(el("h3", "", "Python and Node packages"), el("p", "", "To check these too, run this once in Terminal, then press Check now:"), el("code", "", "brew install osv-scanner"));
    else { const n = U.places.reduce((a, p) => a + p.holes.length, 0); out.push(el("h3", "", "Python and Node packages"), el("p", "", U.deep_at || U.checked ? `${U.checked} installed packages checked, ${n} place${S2(n)} with known holes.` : "Not checked yet.")); }
    for (const [k, title] of Object.entries(kinds)) { const P = U.places.filter(p => p.kind === k); if (!P.length) continue; out.push(el("h4", "", title)); if (k === "project") out.push(el("p", "dim", "Only shown, never changed, because an update can break your code."));
      for (const p of P) { const can = p.holes.filter(h => h.to && !h.leap).length, d = fold(p.name, `${p.holes.length} package${S2(p.holes.length)} with holes`, p.holes.map(h => [`${h.name} ${h.have}`, h.evil ? "Known malicious package" : `${known(h)}. ${h.to ? `Fixed in ${h.to}${h.leap ? ", a new main version" : ""}` : "No fix yet"}`, ...(k === "python" ? [h.to ? press("Update", k, `${p.name}|${h.name}`) : ""] : [])])); out.push(d); const key = `${k}:${p.name}`; if (k !== "project") out.push(...said(key), ...p.holes.flatMap(h => h.exploited.length || h.evil ? [] : said(`${key}|${h.name}`)), ...(k === "npm" && !p.new ? [el("p", "dim", "This is already the newest version. Its maker has to fix these.")] : []), ...(p.command ? [el("p", "dim", "This folder belongs to the administrator. To update it, run this in Terminal, then press Check now:"), el("code", "", p.command)] : []), ...((k === "npm" ? p.new && !p.command : can) ? [press(k === "npm" ? `Update ${p.name}${p.new[0] ? ` to ${p.new[1]}` : ""}${p.leap ? ", a new main version" : ""}` : `${ones("Fix", can)} in ${p.name}`, k, p.name)] : [])); } }
    clearTimeout(pane.soon); if (busy || U.busy) pane.soon = setTimeout(() => tab === "updates" && !$("board").hidden && pane("updates"), 3000); return out;
  },
  async history() {
    const [D, W] = await Promise.all([get("/api/days"), get("/api/week")]), out = [], find = el("input"), hits = el("div", "hits"), all = el("div"); let n = 0; find.type = "search"; find.placeholder = "Search a site, company or app"; find.setAttribute("aria-label", find.placeholder); find.autocapitalize = "off"; find.autocomplete = "off"; find.spellcheck = false;
    const table = (rows, title) => { const w = el("div"), t = el("table"); rows.forEach(r => { const x = t.insertRow(); r.forEach(v => { const c = x.insertCell(); v instanceof Node ? c.append(v) : c.textContent = v; }); }); if (title) w.append(el("h4", "", title)); w.append(t); return w; };
    find.oninput = async () => { const me = ++n, q = find.value.trim(); all.hidden = q.length > 1; if (q.length < 2) return put(hits); let H; try { H = await get("/api/search?q=" + encodeURIComponent(q)); } catch { H = null; } if (me !== n) return;
      put(hits, !H ? el("p", "", "Could not search. Is Mac Watcher still running?") : H.length ? table(H.map(h => [h.site + (h.bad ? " (known malware)" : ""), h.app + (h.device === "Mac" ? "" : ` on ${h.device}`), h.org && h.org !== h.site ? h.org : "", h.cc ? country(h.cc) : "", when(h.last)])) : el("p", "", "Nothing recorded with that name in the last 90 days.")); };
    if (W.length) { const w = table(W.map(([t, x]) => [t, Array.isArray(x) ? x.map(country).join(", ") || "None" : x]), "Your last 7 days"); w.classList.add("week"); all.append(w); }
    out.push(find, hits, all); const top = Math.max(1, ...D.map(d => d.o + d.i));
    for (const d of D) {
      const w = el("details", "day"), s = el("summary"), body = el("div", "inday"), date = new Date(d.at * 1000), i = el("i"); i.style.width = Math.max(1, (d.o + d.i) / top * 100) + "%";
      s.append(el("b", "", date.toLocaleDateString("en-GB", { weekday: "long", day: "numeric", month: "long" })), ...(d.n ? [el("span", d.bad ? "bad" : "", d.bad ? `${d.bad} urgent` : `${d.n} finding${d.n > 1 ? "s" : ""}`)] : []), el("span", "", `${size(d.o)} sent, ${size(d.i)} received`), i); w.append(s, body);
      w.ontoggle = async () => { if (!w.open || body.firstChild) return; body.append(el("p", "", "Loading")); let X; try { X = await get("/api/day?at=" + d.at); } catch { put(body, el("p", "", "Could not load this day.")); return; }
        const parts = [btn("Replay this day", () => { board(false); if (replay) stop(); start(d.at); })], io = r => `${size(r.o)} sent, ${size(r.i)} received`;
        if (X.found.length) parts.push(table(X.found.map(f => [hm(f.ts), f.why]), "Findings")); parts.push(table(X.apps.map(a => [a.app, io(a)]), "Busiest apps")); if (X.where.length) parts.push(table(X.where.map(c => [country(c.cc), io(c)]), "Where it went"));
        if (X.used.length) parts.push(table(X.used.map(u => [hm(u.first), u.kind === "remote" ? `${u.detail} connected through ${u.app}` : `${u.app} used your ${u.kind}`, u.n > 1 ? `${u.n} times` : ""]), "Camera, microphone, screen and remote control")); if (X.log.length) parts.push(table(X.log.map(l => [hm(l.ts), l.text]), "Log")); put(body, ...parts); };
      all.append(w);
    }
    if (!D.length) all.append(el("div", "empty", "No traffic recorded yet.")); return out;
  },
  async block() {
    const L = await get("/api/lists"), out = [el("p", "", `Every address this Mac contacts is compared with these lists on this Mac: ${L.checked} addresses checked, ${L.hits} matched. Mac watch flags matches. Little Snitch does the blocking once you add the same lists there, and it keeps them updated by itself.`)];
    L.feeds.forEach(f => { const d = el("div", "item"), a = el("div"); a.append(el("b", "", f.name), el("p", "", `${f.what}${f.sure ? "" : ", for review only, never blocked"}. ${f.entries} entries` + (f.updated ? `, updated ${when(f.updated)}` : "") + (f.error ? `. Last update failed: ${f.error}` : ""))); d.append(a); out.push(d); });
    out.push(el("h3", "", "Block automatically in Little Snitch")); out.push(el("p", "", "In Little Snitch, add a new blocklist and paste each address. You only do this once."));
    for (const u of ["https://www.spamhaus.org/drop/drop.txt", "https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt", "https://malware-filter.gitlab.io/malware-filter/urlhaus-filter-hosts-online.txt"]) { const d = el("div", "item"), a = el("div"); a.append(el("code", "", u)); const b = btn("Copy", async () => { await navigator.clipboard.writeText(u); b.textContent = "Copied"; setTimeout(() => b.textContent = "Copy", 1500); }); d.append(a, b); out.push(d); }
    return out;
  },
  async home() {
    const i = el("input"), r = el("div"); i.placeholder = "Type your city"; i.setAttribute("aria-label", "Your city"); let n = 0;
    i.oninput = async () => { const me = ++n, c = i.value.trim().length > 2 ? await get("/api/cities?q=" + encodeURIComponent(i.value)) : []; if (me === n) put(r, ...c.map(x => { const d = el("div", "item"), a = el("div"); a.append(el("b", "", x.label), el("p", "", [x.region, country(x.cc)].filter(Boolean).join(", "))); d.append(a, btn("Use this", async () => { await post("/api/home", x); await refresh(); globe.face(S.home); pane("home"); })); return d; })); };
    r.style.marginTop = "14px"; const auto = btn("Follow this Mac instead", async () => { await post("/api/home", { auto: true }); setTimeout(async () => { await refresh(); globe.face(S.home); pane("home"); }, 3500); });
    return [el("p", "", S.home.approx ? "Your location is not known yet. Allow location for Mac Watch in System Settings, or pick your city here." : S.home.fixed ? `Fixed to ${S.home.label}, picked by hand.` : `Following this Mac. You are in ${S.home.label}. To pin a different city, pick it here.`), i, ...(S.home.fixed ? [" ", auto] : []), r];
  }
};
if (location.hash === "#review") board(true, "review"); addEventListener("hashchange", () => location.hash === "#review" && board(true, "review"));
