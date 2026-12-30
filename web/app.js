import { Globe, flat, GREEN, AMBER, RED, WHITE, vec } from "/globe.js";
import { Tree } from "/tree.js";
const $ = id => document.getElementById(id), el = (t, c, x) => { const e = document.createElement(t); if (c) e.className = c; if (x != null) e.textContent = x; return e; };
const size = n => { const u = ["B", "KB", "MB", "GB", "TB"]; let i = 0; while (n >= 1000 && i < 4) { n /= 1000; i++; } return (i && n < 100 ? n.toFixed(1) : Math.round(n)) + " " + u[i]; };
const names = new Intl.DisplayNames(["en"], { type: "region" }), country = c => c === "~near" ? "Near you" : names.of(c);
const when = t => { const d = new Date(t * 1000), n = new Date(), y = new Date(n - 864e5), same = x => d.toDateString() === x.toDateString(); return same(n) ? hm(t) : same(y) ? `yesterday ${hm(t)}` : `${d.toLocaleDateString("en-GB", { day: "numeric", month: "short", ...(d.getFullYear() === n.getFullYear() ? {} : { year: "numeric" }) })}, ${hm(t)}`; };
const tip = (b, t) => { b.title = t; return b; };
const hm = (t, s) => new Date(t * 1000).toLocaleTimeString("en-GB", { hour: "2-digit", minute: "2-digit", ...(s ? { second: "2-digit" } : {}) });
const get = (u, ms) => fetch(u, ms ? { signal: AbortSignal.timeout(ms) } : undefined).then(r => { if (!r.ok) throw new Error(r.status); return r.json(); });
const post = (u, b) => fetch(u, { method: "POST", headers: { "X-Mac-Watch": "1", "Content-Type": "application/json" }, body: JSON.stringify(b) }).then(r => { if (!r.ok) throw new Error(r.status); });
const put = (n, ...k) => n.replaceChildren(...k);

let panels = []; const measure = () => { panels = [...document.querySelectorAll('#live section')].map(s => s.getBoundingClientRect()).filter(r => r.width && r.height); upright(); };
function upright() { const B = s => document.querySelector("#live " + s).getBoundingClientRect(); const r = B(".tr"), low = r.top > innerHeight / 2; globe.frame(Math.max(B(".tl").bottom, low ? 0 : r.bottom), Math.min(B(".br").top, low ? r.top : innerHeight, B(".bl").height ? B(".bl").top : innerHeight)); }
// The activity list: newest at the bottom, older lines fade towards the top. While you read older ones it holds still, and returns to the newest after half a minute.
let reading; const LOG = $("log"), fade = () => { const up = -LOG.scrollTop / (LOG.firstChild && LOG.firstChild.getBoundingClientRect().height || 20); [...LOG.children].forEach((li, i) => li.style.opacity = Math.max(.2, Math.min(1, 1 - (i - up) * .085))); };
const feed = rows => { if (Math.abs(LOG.scrollTop) > 2) return; put(LOG, ...rows); LOG.scrollTop = 0; fade(); };
LOG.addEventListener("scroll", () => { fade(); clearTimeout(reading); if (Math.abs(LOG.scrollTop) > 2) reading = setTimeout(() => LOG.scrollTo({ top: 0, behavior: "smooth" }), 30000); }, { passive: true });
// Opened from iCloud while the Mac sleeps: the same page with the last data it had
const LAST = window.LAST || null; let LIVE = LAST ? LAST.door ? "Checking" : `Saved ${when(LAST.at)}` : "Live"; const present = () => LAST ? LAST.at : Date.now() / 1000;
let S = null, replay = null, shown = 0, mouse = null;
const places = new Map(), globe = (() => { try { return new Globe($("globe")); } catch (e) { console.warn(e); return flat(); } })(); if (globe.flat) document.body.append(el("p", "noglobe", "This browser cannot draw the globe. Everything else works.")); globe.land("/land.bin"); window.globe = globe;
// The state in the corner. Green is only for what is live right now, grey is normal but not live, amber is something you can fix, red is broken.
const pill = (text, tone = "") => { $("mode").textContent = text; $("mode").className = "pill" + (tone ? " " + tone : ""); }, home = () => pill(LIVE, LAST ? LAST.tone ?? "off" : ""); home();
const phone = matchMedia("(max-width:699px),(max-height:500px)"); globe.tight = phone.matches; phone.addEventListener("change", () => { globe.tight = phone.matches; if (S) refresh(); }); if (phone.matches && !globe.still) globe.zoom = .5;      // the globe rises into place

// ---- traffic to light ----
// Amber belongs to an open alert: the app's light with everything between it and this Mac, and out in the world only the lines to the sites the alert is about. Red stays for malware and blocked.
const alertOf = app => S && (S.amber || []).find(a => a.app === app), about = (app, ip, host) => { const a = alertOf(app); return !!a && a.sites.some(s => s.host && host ? s.host === host || host.endsWith("." + s.host) || s.host.endsWith("." + host) : !!ip && s.ip === ip); };
// An app has one colour. Its light, its beam and the line to home always wear it, and amber goes all the way. Red is a claim about a place, so out in the world and on the shield only what was really blocked is red.
// Red light: in the last 15 minutes something it tried was blocked, or it reached for a known malware site. Amber: an open alert.
// The legend filters what you see. One or more colours can be on; none means everything.
const only_ = new Set(), KIND = new Map([[RED, "r"], [AMBER, "a"], [WHITE, "w"], [GREEN, "g"]]), novel = new Map(), lets = k => !only_.size || only_.has(k), passes = app => !only_.size || only_.has(halted(app) ? "r" : alertOf(app) ? "a" : "g") || only_.has("w") && globe.now() - (novel.get(app) ?? -1e9) < 900;
const LINES = { r: ["danger", "malware", "remote", "protection", "maker", "blocked"], w: ["new-app", "first-company", "first-country", "tool"], g: ["learn"] }, lineOf = k => Object.keys(LINES).find(c => LINES[c].includes(k)) || "a";
function filter(k) {
  if (k === null) only_.clear(); else if (!only_.delete(k)) only_.add(k); if (only_.size === 4) only_.clear(); const L = document.querySelector(".legend"); L.classList.toggle("on", only_.size > 0); L.querySelectorAll("[data-f]").forEach(b => b.setAttribute("aria-pressed", only_.has(b.dataset.f)));
  if (only_.size) { globe.arcs = globe.arcs.filter(a => lets(KIND.get(a.color))); globe.hits = globe.hits.filter(h => lets(h.kind ? KIND.get(h.kind) : "g")); } refresh.act = ""; $("log").scrollTop = 0; refresh();
}
const halted = app => { const a = (S && S.stopped || []).find(a => a.app === app); return a ? a.bad ? "malware site" : `${count(a.d)} blocked` : ""; }, tone = app => focus || !S ? null : halted(app) ? RED : alertOf(app) ? AMBER : null;
function show(items, spread = 1.9) {
  const T = globe.now();
  for (const f of items) {
    const bad = f.bad || f.denied > 0, own = f.looked ? null : tone(f.app), color = bad ? RED : own && alertOf(f.app) ? AMBER : f.first ? WHITE : GREEN, wear = bad ? RED : own || color, told = color === AMBER && about(f.app, f.ip, f.host); if (f.first) novel.set(f.app, T); if (!focus && !lets(KIND.get(color))) continue;
    // A blocked try sends nothing, and a blocked site often has no known place. Both are still shown: red, between the app's light and home, and on the shield.
    if (f.near || bad && f.lat == null) { const sat = globe.sats.find(s => s.name === f.app), d = () => Math.random() * spread; if (!sat) { const at = T + d(); if (bad || f.out + f.in > 0) globe.ripple(globe.home, color, at, .05); if (bad) globe.hit(globe.home, RED, at); continue; }
      if (bad) { const from = d(); for (let i = 0; i < 3; i++) globe.link(sat, true, { color, flash: color, delay: from + i * .4, width: 2, bright: 1.4 }); } else if (f.out > 0) globe.link(sat, true, { color: wear, flash: color, delay: d(), width: .8 + Math.min(.8, Math.log10(f.out + 1) / 8) }); if (f.in > 0) globe.link(sat, false, { color: wear, flash: color, delay: d(), width: .8, bright: .45 }); continue; }
    if (f.lat == null) continue; const light = globe.sats.find(s => s.name === f.app); if (light && (bad || f.out + f.in > 0)) { light.beam = Math.max(light.beam || 0, 1.1); light.glow = wear; }
    const key = f.lat.toFixed(1) + "," + f.lon.toFixed(1), p = places.get(key) || { lat: f.lat, lon: f.lon, v: vec(f.lat, f.lon), bytes: 0, apps: new Set() };
    Object.assign(p, { city: f.city, cc: f.cc, org: f.org, host: f.host || p.host, rtt: f.rtt, color, at: T }); p.bytes += f.out + f.in; p.looked = !!f.looked; p.apps.add(f.looked ? f.host : f.app); places.set(key, p);
    const n = b => b > 0 ? Math.min(phone.matches ? 1 : 3, 1 + Math.floor(Math.log10(b) / 3)) : 0, w = b => .8 + Math.min(1, Math.log10(b + 1) / 8);
    const go = (a, b, k, by, bright) => { for (let i = 0; i < k; i++) globe.streak(a, b, { color, delay: (i + Math.random()) / k * spread, width: w(by) * (f.first || own ? 1.35 : 1), life: 2.2 + Math.random() * .7, bright }); };
    // Red is rare and must not be missed: three strong arrows in a row, so some still fly when the first one lights the shield.
    if (bad) { const from = Math.random() * spread * .5; for (let i = 0; i < 3; i++) globe.streak(globe.home, f, { color, delay: from + i * .45, width: 2.2, life: 3.2, bright: 1.4 }); }
    else go(globe.home, f, Math.max(n(f.out), f.first || f.looked || told ? 1 : 0), f.out, 1); go(f, globe.home, f.denied ? 0 : n(f.in), f.in, .5);
  }
}
const here = ["127.0.0.1", "localhost"].includes(location.hostname); let live;
function listen() { live && live.close(); live = new EventSource("/api/live"); live.onmessage = heard; }
const heard = e => { const m = JSON.parse(e.data); if (m.type === "flows" && !replay && !focus && !document.hidden) { const f = only ? m.items.filter(x => x.app === only) : m.items; stage ? sparks(f) : show(f); } if (m.type === "finding") refresh(); };
listen();
// iOS drops the connection while the app is in the background, so pick it up again on return.
// A page nobody sees lets go of the line after ten seconds, so neither side keeps working for it.
let unseen; document.addEventListener("visibilitychange", () => { clearTimeout(unseen); if (document.hidden) unseen = setTimeout(() => live.close(), 10000); if (!document.hidden) { if (live.readyState === 2 || !here) listen(); refresh(); } });

// ---- one device at a time ----
let focus = null, R = null, only = null, A = null, T = null, stage = false;      // only: the app that is open. stage: the tree stands where the globe was
const count = n => n.toLocaleString("en-GB"), dayOf = t => new Date(t * 1000).toLocaleDateString("en-GB", { day: "numeric", month: "short" });
async function look(name) {      // null is this Mac
  leave(); if (replay) stop(); focus = name; R = null; only = A = null; $("live").classList.remove("app"); if (name && stage) setStage(false); $("log").scrollTop = 0; places.clear(); globe.arcs = []; globe.sats = []; $("live").classList.toggle("device", !!name);
  $("name").textContent = name ? `Your ${name}` : "Mac Watcher"; say("Replay the day"); $("open").textContent = name ? "Details" : "Open board";
  $("appsh").textContent = name ? "Busiest apps, today" : "Busiest apps, 15 minutes";  name ? pill("Connecting", "off") : home();
  await refresh(); if (name) await follow();
}
// The Mac reads the device only while this keeps asking.
async function follow() {
  const name = focus; if (!name || document.hidden || follow.busy) return; follow.busy = true;
  try { const r = await get(`/api/device?name=${encodeURIComponent(name)}` + (R ? `&after=${R.seq}` : "")); if (focus === name) { R = r; drawDevice(); show(r.new, 1.8); } } catch { if (focus === name && !R) { pill("Offline", "warn"); } } finally { follow.busy = false; }
  if (focus && focus !== name) follow();
}
setInterval(follow, 2000);
const WHY = { setup: ["Set it up once", "Plug it into this Mac to start"], trust: ["Tap Trust on it", "Unlock it and allow this Mac"], locked: ["Unlock it", "It was restarted and is still locked"], away: ["Not on this Wi-Fi", "Join the Mac's Wi-Fi or plug it in"], wait: ["Connecting", "Unlock it if this takes long"] };
const LOG_WHY = { key: "NextDNS refused the key", gone: "The NextDNS profile is gone", odd: "NextDNS answers strangely", busy: "NextDNS is busy, trying again soon", offline: "Cannot reach NextDNS right now" }, sure = a => a.replace(/, probably$/, ""), at = t => new Date(t * 1000).toDateString() === new Date().toDateString() ? hm(t) : `${dayOf(t)}, ${hm(t)}`;
function drawDevice() {
  const m = R.live.mode, places_ = m === "cable" || m === "mac", why = WHY[R.live.why] || WHY.wait, D = R.dns, alone = D && !m, halt = D ? D.stopped || LOG_WHY[D.why] || "" : "", bad = Math.max(R.bad, D ? D.bad : 0);      // alone: only the site log, which needs no connection to the device
  if (LAST) home(); else if (m || alone && !halt) pill("Live"); else pill(!alone && R.live.why === "wait" ? "Connecting" : "Not live", "off");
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
const reach = d => d.small ? 15 : 34, touched = (x, y) => [...globe.crew, ...(focus ? [] : globe.sats.filter(s => s.shown).map(s => Object.assign(s, { app: true })))].filter(d => d.v).map(d => { const [a, b] = globe.screen(d.v), w = d.box; return [w && x > w[0] - 6 && x < w[0] + w[1] + 6 && Math.abs(y - b) < 22 ? 0 : Math.hypot(a - x, b - y), d]; }).filter(h => h[0] < reach(h[1])).sort((a, b) => a[0] - b[0])[0];
$("globe").addEventListener("pointerup", e => { if (!press || e.timeStamp - press[2] > 600 || Math.hypot(e.clientX - press[0], e.clientY - press[1]) > 10) return; const h = touched(e.clientX, e.clientY); if (!h) return; if (h[1].app) return openApp(h[1].name); const n = h[1].name === globe.crew[0].name ? null : h[1].name; if (n !== focus || only) look(n); });

// ---- labels ----
const pool = [], SHORT = 13; let boxes = [];
const label = i => pool[i] || (pool[i] = $("labels").appendChild(el("div")));
const counter = () => { if (S && !focus && !only) { const to = S.totals.o; const n = performance.now(), k = 1 - Math.exp(-Math.min(1, (n - (counter.at || n)) / 1000) * 5); counter.at = n; shown = Math.abs(to - shown) < 500 ? to : shown + (to - shown) * k; const t = size(shown); if ($("big").textContent !== t) $("big").textContent = t; } };
globe.onframe = T => {
  if (stage) return counter();      // the tree has its own labels
  boxes = []; let i = 0; const spots = [];
  const place = (v, cls, text, bold, dx, alpha) => { let [x, y] = globe.screen(v); const w = (text.length + (bold || "").length) * 6.7 + 8; if (x < 0 || x > innerWidth) return false;
    const free = d => { const l = x + d, r = l + w; return l >= 4 && r <= innerWidth - 4 && !panels.some(p => l < p.right + 8 && p.left - 8 < r && y - 10 < p.bottom && p.top < y + 10) && !boxes.some(b => Math.abs(b[1] - y) < 15 && l < b[0] + b[2] && b[0] < r); };
    if (!free(dx)) { if (cls.startsWith("place")) return false; const side = dx > 0 ? 4 - dx - w : 16, y0 = y; let ok = false; for (const up of cls === "app hot" ? [0, -17, 17, -34, 34] : [0]) { y = y0 + up; if (up && free(dx)) { ok = true; break; } if (free(side)) { dx = side; ok = true; break; } } if (!ok) return false; }      // no room on this side: try the other
    boxes.push([x + dx, y, w]); place.at = [x + dx, w]; const n = label(i++), k = cls + bold + text; if (n._k !== k) { n._k = k; n.className = cls; put(n, ...(bold ? [el("b", "", bold + " ")] : []), text); } n.style.transform = `translate3d(${(x + dx).toFixed(1)}px,${(y - 8).toFixed(1)}px,0)`; n.style.opacity = alpha.toFixed(2); return true; };
  const edge = v => Math.max(0, Math.min(1, globe.facing(v) / .22));
  const h = globe.rot(vec(globe.home.lat, globe.home.lon)); if (edge(h) > 0) place(h, "home", globe.home.label || "Home", "", 14, edge(h));
  for (const [k, d] of globe.crew.entries()) if (d.v) { const t = `Your ${d.name}`; d.box = place(d.v, (d.on ? "owner" : "owner off") + ((k ? d.name : null) === focus ? " here" : ""), "", t, d.v[0] < 0 ? -14 - (t.length + 1) * 7.4 : 16, 1) ? place.at : null; }
  for (const s of globe.sats) if (s.small && s.shown && s.v) { const [a, b] = globe.screen(s.v); spots.push([a, b, { light: s }]); }
  for (const s of globe.sats) if (s.v && s.shown && (!s.small || s.hot)) s.box = place(s.v, s.hot ? "app hot" : s.amber ? "app amber" : "app", s.hot ? s.hot : phone.matches ? "" : s.note || (s.rate ? size(s.rate) : ""), s.name, 14, 1) ? place.at : null;
  // The small lights carry their name too, cut short, on the side that faces away from the globe. Where two would overlap, the busier one keeps it, and pointing at a light always shows it in full.
  for (const s of globe.sats) if (s.small && !s.hot && s.shown && s.v) { const w = s.name.replace(/^[a-z]{2,4}\.[\w-]+\.(?=.)/, ""), n = w.length > SHORT ? w.slice(0, SHORT - 1).trimEnd() + "\u2026" : w; s.box = place(s.v, s.amber ? "app tiny amber" : "app tiny", "", n, s.v[0] < 0 ? -(n.length * 6.1 + 16) : 10, .72) ? place.at : null; }
  const near = [...places.entries()].filter(([k, p]) => T - p.at < 45 || (places.delete(k), false)).map(e => e[1]).filter(p => focus || lets(KIND.get(p.color) || "g")).sort((a, b) => (b.color === RED) - (a.color === RED) || (b.color === AMBER) - (a.color === AMBER) || b.bytes - a.bytes);
  globe.places = near.slice(0, 60);
  let n = 0; for (const p of near) { const v = globe.rot(p.v), a = edge(v); if (a <= 0) continue; const [x, y] = globe.screen(v); spots.push([x, y, p]); if (n < (phone.matches ? 2 : 9) && place(v, p.color === AMBER ? "place amber" : "place", p.city ? p.city.split(" (")[0] : country(p.cc), "", 10, a * Math.min(1, (45 - (T - p.at)) / 6))) n++; }
  while (i < pool.length) pool[i++].style.opacity = 0;
  const tip = $("tip"), hit = mouse && !globe.held && spots.map(s => [Math.hypot(s[0] - mouse[0], s[1] - mouse[1]), s[2]]).filter(s => s[0] < 16).sort((a, b) => a[0] - b[0])[0];
  if (hit) { const p = hit[1], a = p.light; if (a ? tip._p !== a : tip._p !== p) { tip._p = a || p; if (a) put(tip, el("b", "", a.name), el("span", "", (a.rate ? `${size(a.rate)} in the last 15 minutes.` : "Quiet right now.") + (a.hot ? ` ${a.hot[0].toUpperCase()}${a.hot.slice(1)}.` : a.amber ? " It has an open card." : "") + " Click to open it.")); else put(tip, el("b", "", [p.city, country(p.cc)].filter(Boolean).join(", ")), el("span", "", (p.looked ? `Looked up by your ${focus}: ${[...p.apps].slice(0, 4).join(", ")}.` : `${p.host || p.org}. Used by ${[...p.apps].slice(0, 4).join(", ")}.`) + (p.rtt ? ` Reply in ${Math.round(p.rtt)} ms.` : "") + (p.why ? ` Open alert: ${p.why}` : ""))); } tip.style.transform = `translate(${Math.min(mouse[0] + 14, innerWidth - 310)}px,${mouse[1] + 14}px)`; }
  else tip._p = null; if (!chart.over) tip.style.opacity = hit ? 1 : 0;
  counter();
  if (replay) step(T);
};
$("globe").addEventListener("pointermove", e => { mouse = [e.clientX, e.clientY]; if (e.pointerType === "mouse") $("globe").classList.toggle("over", !!touched(e.clientX, e.clientY)); }); $("globe").addEventListener("pointerleave", () => mouse = null);

// ---- replay ----
// the button shows an icon, so its words are the tooltip and what VoiceOver reads
function say(t) { $("replay").textContent = t; $("replay").title = t; }
async function start(at) {      // the button answers at once; the day follows as soon as it is here
  if (replay) stop(); if (stage) setStage(false);      // a replay is told on the globe
  globe.busy = true;
  const now = present(), r = replay = { rows: null, i: 0, from: at || now - 86400, to: at ? Math.min(at + (hm(at) === "00:00" ? dayLong(at) : 86400), now) : now, t0: 0, secs: 12 }, b = $("replay"), m = $("mode");
  b.classList.add("on", "wait"); say("Stop replay"); m.textContent = at && S && at < S.day ? dayOf(at) : "Replay"; m.classList.add("off"); $("clock").textContent = hm(r.from); r.now = r.from; if (chart.D) chart(chart.D);
  for (const p of places.values()) p.at = Math.min(p.at, globe.now() - 39);      // the lights of now fade out, lines finish their way
  let rows; try { rows = await get("/api/replay" + (at ? "?at=" + at : "")); } catch { if (replay !== r) return; stop(); if (!refresh.lost) { const bad = "Could not load it"; pill(bad, "warn"); setTimeout(() => { if (m.textContent === bad) home(); }, 3000); } return; }
  if (replay !== r) return;      // stopped, or another moment was chosen, while it loaded
  if (only) rows = rows.filter(x => x.app === only); if (!rows.length) return stop();
  if (!at) r.from = rows[0].t; r.secs = Math.max(12, Math.min(60, (r.to - r.from) / 1440)); r.rows = rows; r.t0 = globe.now(); b.classList.remove("wait");
}
function stop() { replay = null; globe.busy = false; globe.moved = performance.now(); $("replay").classList.remove("on", "wait"); say("Replay the day"); if (chart.D) chart(chart.D); home(); tick(); }
function step(T) { const r = replay; if (!r.rows) return; const k = (T - r.t0) / r.secs, t = r.from + k * (r.to - r.from); $("clock").textContent = hm(Math.min(t, r.to)); if (Math.floor(t / 120) !== Math.floor((r.now || 0) / 120)) { r.now = Math.min(t, r.to); if (chart.D) chart(chart.D); } const batch = []; while (r.i < r.rows.length && r.rows[r.i].t <= t) batch.push(r.rows[r.i++]); if (batch.length) show(batch.slice(0, 60), .8); if (k > 1.04) stop(); }
$("replay").onclick = () => replay ? stop() : start();

// ---- one app, and the tree ----
const COUNT = n => n === 1 ? "" : "s", ago = t => { const d = Math.round((Date.now() / 1000 - t) / 86400); return d < 1 ? "today" : d < 14 ? `${d} day${COUNT(d)} ago` : d < 60 ? `${Math.round(d / 7)} weeks ago` : `${Math.round(d / 30)} months ago`; };
const maker = a => a.kind === "apple" ? "Part of macOS" : a.kind === "store" ? "From the App Store" : a.kind === "developer" ? "By " + a.signer.replace(/^It is signed by /, "").replace(/( \(\w+\))?\.$/, "") : a.kind === "unknown" ? "Developer could not be checked" : "No known developer";
async function openApp(name) {
  leave();
  if (replay) stop(); focus = R = null; only = name; A = T = null; Object.assign(page, { days: 0, find: "", fresh: false, at: null, from: "" }); $("log").scrollTop = 0; places.clear(); globe.arcs = []; globe.sats = []; $("tip").style.opacity = 0; $("live").classList.remove("device"); $("live").classList.add("app");
  $("name").textContent = name; $("status").textContent = "Opening"; $("status").className = "dim"; say("Replay the day"); $("open").textContent = "Details"; home(); refresh.fresh = true; await openApp.draw(); refresh();
}
openApp.draw = async () => {
  const name = only; let a, t; try { [a, t] = await Promise.all([get("/api/app?name=" + encodeURIComponent(name)), get("/api/tree?app=" + encodeURIComponent(name))]); } catch { if (only === name && !A) { $("status").textContent = "Nothing is recorded about it"; $("status").className = "warn"; } return; }
  if (only !== name) return; A = a; T = t; const open = a.found.filter(f => f.status === "open"), bad = open.filter(f => f.level === "danger").length;
  $("status").textContent = maker(a); $("status").className = ["apple", "store", "developer"].includes(a.kind) ? "ok" : "warn"; $("big").textContent = size(a.totals.o); $("bigsub").textContent = `sent by ${name} today`; $("bigsub2").textContent = `${size(a.totals.i)} received, ${t.n} site${COUNT(t.n)}` + (a.totals.d ? `, ${a.totals.d} blocked` : "");
  const top = Math.max(1, ...a.where.map(w => w.o)); $("whereh").textContent = a.where.length ? "Where it went, today" : ""; put($("where"), ...a.where.map(w => bar(country(w.cc), size(w.o), w.o / top)));
  $("card").classList.toggle("bad", !!bad); const W = alertOf(name), look_ = Math.max(open.length, W ? W.n : 0); $("card").classList.toggle("amber", !bad && look_ > 0); $("cardt").textContent = look_ ? `${look_} to review` : "Nothing unusual"; $("cards").textContent = look_ ? "Open Details to see why" : a.about || `First seen here ${ago(a.first)}`; put($("using"));
  const rows = [...a.may.map(m => [m.what, "allowed"]), ...(a.typing ? [["What you type", "can read"]] : []), ...(a.starts.length ? [["Starts by itself", "yes"]] : []), ...(a.ports ? [["Open to other devices", a.ports]] : [])]; $("appsh").textContent = rows.length ? "What it may do" : "No special permissions"; put($("apps"), ...rows.slice(0, 7).map(([x, y]) => { const d = el("div"); d.append(el("span", "", x), el("span", "", y)); return d; }));
  feed([...t.sites].sort((x, y) => y.last - x.last).map(x => { const li = el("li", x.bad ? "danger" : x.new ? "look" : ""); li.append(el("time", "", hm(x.last)), x.site + (x.new ? ", new today" : "") + (x.tool ? ` (${x.tool})` : "")); return li; }));
  const at = globe.now(); for (const k of [...places.keys()]) if (k[0] === "s") places.delete(k); t.sites.slice(0, 30).forEach((x, i) => x.lat != null && places.set("s" + i, { lat: x.lat, lon: x.lon, v: vec(x.lat, x.lon), bytes: x.o + x.i, apps: new Set([name]), host: x.site, city: x.place, cc: x.cc, org: x.org, color: x.bad ? RED : about(name, x.ip, x.site) ? AMBER : x.new ? WHITE : GREEN, at }));
  globe.sats = [Object.assign(globe.sats[0] || { name }, { rate: 0, amber: !!alertOf(name) })]; chart({ ...a, marks: [] }); measure(); if (stage) grow(refresh.fresh); refresh.fresh = false;
};
const branches = new Tree($("tree"), {
  calm: () => performance.now() - globe.moved > 20000 || !document.hasFocus() && !globe.tight,
  scroll: () => { if (branches.end < 500) reach_more(); },
  open: n => n.next != null ? reach_more() : n.kind === "app" ? openApp(n.app) : only ? (page.at = n.site ? { tool: n.tool, site: n.site } : null, board(true, "app")) : n.app ? openApp(n.app) : board(true, "apps"),
  tip: (n, x, y) => { const t = $("tip"), s = n && n.x; if (!s && !(n && n.note)) { t.style.opacity = 0; return; } if (!s) put(t, el("b", "", n.name), el("span", "", n.via ? `${n.note}. Each one started the next.` : `Run by ${only}.`)); else put(t, el("b", "", s.site), el("span", "", [s.new ? "New today." : `First seen ${ago(s.first)}.`, s.others ? `${s.others} other app${COUNT(s.others)} use${s.others > 1 ? "" : "s"} it.` : "Only this app uses it.", s.bad ? "On a malware list!" : "On no malware list.", s.breach ? `It had a data breach in ${s.breach}.` : "", `${s.ip}, port ${s.port}` + (s.names > 1 ? `, ${s.names} names` : "") + "."].join(" "))); t.style.opacity = 1; t.style.transform = `translate(${Math.min(x + 16, innerWidth - 316, room().x + room().w - 300)}px,${Math.min(y + 16, innerHeight - 90)}px)`; }
});
// The free space between the panels: beside them on a wide screen, below them on an upright one.
function room() {
  const B = s => document.querySelector("#live " + s).getBoundingClientRect(), l = B(".tl"), r = B(".tr"), low = Math.min(B(".bl").top, B(".br").top); if (innerWidth > innerHeight) return { x: l.right + 46, w: r.left - l.right - 92, y: 40, h: low - 76 };
  const y = Math.max(l.bottom, r.bottom) + 26; return { x: 44, w: innerWidth - 88, y, h: low - y - 26 };
}
const twig = (x, id, tool, app = only) => ({ id, name: x.site, size: x.d && !(x.o + x.i) ? `${count(x.d)} blocked` : size(x.o + x.i), n: x.o + x.i, meta: [x.org && x.org !== x.site ? x.org.replace(/,? (Inc|LLC|Ltd|PBC|Limited|GmbH|Corporation)\.?$/i, "") : "", (x.place || (x.cc ? country(x.cc) : "")).replace("Near you", "near you")].filter(Boolean).join(", ").replace(/^near/, "Near"), tone: x.bad || x.d > 0 && halted(app) ? "bad" : about(app, x.ip, x.site) ? "amber" : x.new ? "new" : Date.now() / 1000 - x.last > 1800 ? "old" : "", x, site: x.site, tool });
// The tree of this Mac: nine apps to begin with, the next nine while you scroll towards the end. base: every app of today, in the order they had when you began.
let base = [], got = new Map(), loading = false; const TREE = "/api/tree", picks = l => TREE + "?" + l.map(a => "pick=" + encodeURIComponent(a)).join("&");
async function reach_more() {
  if (loading || only || !stage) return; let next = []; for (let i = 0; i < base.length && !next.length; i += 9) { const l = base.slice(i, i + 9); if (l.some(a => !got.has(a))) next = l; } if (!next.length) return; loading = true;
  try { const t = await get(picks(next)); next.forEach(a => got.set(a, t.apps.find(x => x.app === a) || null)); } catch { next.forEach(a => got.set(a, null)); } loading = false; if (!only && stage) grow.paint();
}
async function grow(fresh) {
  const name = only; if (!name) { let t; if (fresh) { base = []; got = new Map(); }
    try { t = await get(TREE); const seen = LAST || fresh ? [] : branches.inView().filter(n => n.kind === "app" && !t.apps.some(a => a.app === n.app)).map(n => n.app).slice(0, 9); if (seen.length) t.apps.push(...(await get(picks(seen))).apps); } catch { return; }
    if (only || !stage) return; base = base.length ? [...base, ...t.order.filter(a => !base.includes(a))] : [...t.order]; t.apps.forEach(a => got.set(a.app, a)); T = t; return grow.paint(fresh); }
  grow.paint(fresh);
}
grow.paint = fresh => {
  const name = only; if (!T) return;
  const where = room(), rows = name ? 400 : Tree.rows(where), more = (id, n, extra = {}) => ({ id, name: `${n} more`, kind: "more", tone: "more", n: 0, ...extra }); let root;
  if (name) {
    const by = new Map(); for (const x of branches.keep(T.sites.map(x => ({ ...x, id: `${name}/${x.tool}/${x.site}` })))) { if (!by.has(x.tool)) by.set(x.tool, []); by.get(x.tool).push(x); }
    const sum = l => l.reduce((s, x) => s + x.o + x.i, 0), held = g => branches.rank.get(`${name}/${g[0]}`) ?? 1e6, groups = [...by].sort((x, y) => fresh || held(x) === held(y) ? sum(y[1]) - sum(x[1]) : held(x) - held(y)), total = T.sites.length, share = l => groups.length < 2 ? rows - (total > rows ? 1 : 0) : Math.max(1, Math.floor((rows - groups.length) * Math.sqrt(l.length) / groups.reduce((s, [, g]) => s + Math.sqrt(g.length), 0)));
    const leaves = (l, tool) => { const n = share(l), k = l.length <= n + 1 ? l : l.slice(0, n), rest = l.length - k.length; return [...k.map(x => twig(x, x.id, tool)), ...(rest ? [more(`${name}/${tool}/more`, rest)] : [])]; };
    root = { id: name, name, tone: halted(name) ? "bad" : alertOf(name) ? "amber" : "", size: `${size(T.o + T.i)} both ways`, kids: groups.length < 2 && !groups[0]?.[0] ? leaves(groups[0]?.[1] || [], "") : groups.slice(0, Math.floor(rows / 2)).map(([tool, l]) => ({ id: `${name}/${tool}`, name: tool || "Itself", size: size(sum(l)), n: sum(l), tool, via: (T.via || {})[tool], note: tool ? [name, ...((T.via || {})[tool] || []), tool].join(" › ") : "", tone: l.some(x => x.bad) ? "bad" : l.some(x => about(name, x.ip, x.site)) ? "amber" : "", kids: leaves(l, tool) })) };
  } else {
    const left = base.filter(a => !got.has(a)).length, rank = a => halted(a.app) ? 0 : alertOf(a.app) ? 1 : 2, all = base.map(a => got.get(a)).filter(a => a && passes(a.app)); if ($("tree").scrollTop < 5) all.sort((x, y) => rank(x) - rank(y));
    let each = 3; const apps = all.map(a => ({ ...a, id: "mac/" + a.app })), need = () => apps.reduce((s, a) => s + Math.min(each, a.sites.length) + (a.n > each && each > 1 ? 1 : 0), 0); if (!left && base.length < 9) { each = 4; while (each > 1 && need() > rows) each--; }
    root = { id: "mac", name: "This Mac", size: `${size(S.totals.o + S.totals.i)} both ways`, kids: apps.map(a => ({ id: a.id, name: a.app, app: a.app, kind: "app", size: halted(a.app) || (alertOf(a.app) ? `${alertOf(a.app).n} to review` : size(a.o + a.i)), n: a.o + a.i, tone: halted(a.app) || a.sites.some(x => x.bad) ? "bad" : alertOf(a.app) ? "amber" : "", kids: [...a.sites.slice(0, each).map(x => ({ ...twig(x, `${a.id}/${x.site}`, undefined, a.app), app: a.app })), ...(a.n > each && each > 1 ? [more(a.id + "/more", a.n - each, { app: a.app })] : [])] })) };
    if (left > 0) root.kids.push({ ...more("mac/next", left, { next: 1 }), name: `${left} more app${COUNT(left)}` });
  }
  if (where.w < 700) { root.size = root.size.replace(" both ways", ""); const short = n => { if (n.x) n.meta = n.meta.split(", ")[0]; (n.kids || []).forEach(short); }; short(root); }
  if (!root.kids.length) root.size = "Nothing sent today"; branches.draw(root, where, fresh); if (!name && treeAt != null) { $("tree").scrollTop = treeAt; treeAt = null; branches.follow(); } if (!name && branches.end < 500) reach_more();
}
// The saved page is also the way in: if this Mac answers it opens the live page, else it says why not.
async function knock() {
  if (!LAST || !LAST.door || document.hidden || knock.busy) return; knock.busy = true; const t = performance.now(), say = (x, tone = "warn") => { LIVE = x; LAST.tone = tone; if (!replay) { home(); } if (S) refresh(); }, ask = "/favicon.ico?" + Date.now();
  try {
    if (!navigator.onLine) return say(gone());
    try { await LAST.ask(LAST.door + ask, { mode: "no-cors", cache: "no-store", signal: AbortSignal.timeout(6000) }); }
    catch { return say(gone(performance.now() - t < 2500)); }          // without Tailscale the name is unknown at once, a sleeping Mac just never answers
    if (!await new Promise(y => { const i = new Image(); i.onload = () => y(true); i.onerror = () => y(false); i.src = LAST.door + ask; })) return say("Mac Watcher stopped", "bad");
    say("Opening live", ""); location.replace(LAST.door + (LAST.own ? "/?now" : "/"));
  } finally { knock.busy = false; }
}
if (LAST) { knock(); setInterval(knock, 30000); addEventListener("online", knock); document.addEventListener("visibilitychange", knock); }
function setStage(on) { leave(); stage = on; $("tree").hidden = !on; $("live").classList.toggle("treeon", on); globe.off = on; $("stage").classList.toggle("on", on); $("stage").textContent = $("stage").title = on ? "Show the globe" : "Show as a tree"; if (on) grow(true); else $("tip").style.opacity = 0; }
$("stage").onclick = () => { if (replay) stop(); setStage(!stage); };
const sparks = items => { for (const f of items) { const n = [...branches.N.values()].map(q => q.n).find(n => n.x && (only || n.app === f.app) && (f.host ? f.host === n.site || f.host.endsWith("." + n.site) : n.x.ip === f.ip)); if (n) { const own = tone(f.app), bad = f.bad || f.denied > 0 || own === RED; branches.spark(n.id, f.out >= f.in || f.denied > 0, bad, !bad && own === AMBER); } } };

// ---- side panels ----
const bar = (name, val, k, red) => { const d = el("div", "bar"), i = el("i", red ? "d" : ""); i.style.width = Math.max(2, k * 100) + "%"; d.append(el("span", "", name), el("span", "", val), i); return d; };
// A place with an open alert keeps an amber dot, also when nothing is sent there right now.
function marks() {
  for (const k of [...places.keys()]) if (k[0] === "w") places.delete(k); if (focus || replay) return; const at = globe.now();
  S.amber.filter(a => !only || a.app === only).slice(0, 6).forEach((a, i) => a.sites.slice(0, 6).forEach((s, j) => { if (s.lat != null) places.set(`w${i}.${j}`, { lat: s.lat, lon: s.lon, v: vec(s.lat, s.lon), bytes: 1, apps: new Set([a.app]), host: s.host || s.ip, city: s.city, cc: s.cc, org: s.org, color: AMBER, why: a.why.length > 120 ? a.why.slice(0, 118) + "..." : a.why, at }); }));
}
// Nothing here is live any more. The corner says why, in one word and one colour, the same as on the saved page. That is all: on this Mac itself it also says how to start again.
function gone(quick) { return !navigator.onLine ? "No internet" : quick ? "Tailscale off" : "Mac not reachable"; }          // without Tailscale the name is unknown at once, a sleeping Mac just never answers
function lost(what, ms) {
  const no = what === "401", stopped = here || /^\d+$/.test(what); refresh.lost = true;
  if (no) pill("Not recognised", "warn"); else if (stopped) pill("Mac Watcher stopped", "bad"); else pill(gone(ms < 2500), "warn");
  $("status").textContent = here ? `Type mac-watch in Terminal to ${no ? "open the page" : "start it"}` : "Not live"; $("status").className = here ? "warn" : "dim";
  globe.crew.forEach(d => d.on = false); document.querySelectorAll("#who button").forEach(b => b.classList.remove("on")); if (!here) put($("using"));
  if (S && !focus && !only) $("bigsub").textContent = `sent from this Mac, as of ${when(S.now)}`;
}
async function refresh() {
  refresh.busy = true; const asked = performance.now();
  try { S = await get("/api/state", 7000); } catch (e) { lost(e.message, performance.now() - asked); return; } finally { refresh.busy = false; }
  refresh.edition ??= S.edition; if (S.edition !== refresh.edition && !focus && !only && $("board").hidden && !$("why").open) return location.reload();      // Mac Watcher was updated while this page stayed open
  if (refresh.lost) { refresh.lost = false; if (!replay && !focus) { home(); } listen(); }
  if (LAST && LAST.tone) S.devices.forEach(d => d.on = false);          // what was connected then is not known now
  const had = new Map(globe.crew.map(d => [d.name, d])); globe.crew = S.devices.map(d => Object.assign(had.get(d.name) || {}, d));
  if (phone.matches) put($("who"), ...S.devices.map((d, i) => { const b = btn(d.name === "phone" ? "Phone" : d.name, () => { const n = i ? d.name : null; if (n !== focus || only) look(n); }, d.on ? "on" : ""); b.setAttribute("aria-pressed", !only && (i ? d.name : null) === focus); return b; }));
  globe.home = S.home; marks(); const act = Object.fromEntries(S.active.filter(a => lets(a.bad ? "r" : "g")).map(a => [a.cc, a.bad ? -1 : .75])); if (JSON.stringify(act) !== refresh.act) { refresh.act = JSON.stringify(act); globe.tint(act); } if (!refresh.done) { refresh.done = 1; globe.lon = S.home.lon - 35; globe.lat = 12; globe.face(S.home); }
  if (focus) return; if (only) return openApp.draw(); if (stage) grow();
  const learning = S.now < S.learn_until, left = Math.ceil((S.learn_until - S.now) / 3600);
  $("status").textContent = LAST ? "The last view of your Mac" : !S.live ? "No traffic data arriving" : S.health.length ? "Watching, but not everything" : learning ? `Watching. Learning what is normal for ${left} more h` : "Watching"; $("status").className = LAST ? "dim" : S.live && !S.health.length ? "ok" : "warn";
  $("bigsub").textContent = S.started > S.day ? `sent from this Mac since ${hm(S.started)}` : `sent from this Mac ${LAST && new Date(LAST.at * 1000).toDateString() !== new Date().toDateString() ? "that day" : "today"}` + (LAST ? `, saved ${when(LAST.at)}` : "");
  $("bigsub2").textContent = `${size(S.totals.i)} received, ${count(S.totals.r)} address${S.totals.r === 1 ? "" : "es"}` + (S.snitch ? `, ${count(S.totals.d)} blocked` : "");
  const top = Math.max(1, ...S.where.map(w => w.o)); put($("where"), ...S.where.filter(w => w.o + w.i + w.d > 0).slice(0, 7).map(w => bar(country(w.cc), size(w.o), w.o / top, w.d > 0 && !w.o)));
  put($("apps"), ...S.recent.map(a => { const d = tip(btn("", () => openApp(a.app), "line"), `Open ${a.app}`); d.append(el("span", "", a.app), el("span", "", size(a.o + a.i))); return d; }));
  const old = new Map(globe.sats.map(s => [s.name, s])), want = [...new Set([...S.stopped.map(a => a.app).slice(0, phone.matches ? 1 : 3), ...S.amber.map(a => a.app).slice(0, phone.matches ? 1 : 3), ...S.recent.filter(a => a.o + a.i > 0).map(a => a.app)])].filter(passes).slice(0, phone.matches ? 2 : 5), keep = globe.sats.filter(s => !s.small && want.includes(s.name)).map(s => s.name);
  // Nobody is left out: every other app that is active, blocked or has an open card gets a small light.
  const all = [...S.recent, ...(S.others || [])], small = [...new Set([...S.stopped, ...S.amber, ...all.filter(a => a.o + a.i > 0)].map(a => a.app))].filter(n => !want.includes(n) && passes(n)).slice(0, 60), stay = globe.sats.filter(s => s.small && small.includes(s.name)).map(s => s.name), lead = globe.sats.lead;
  globe.sats = [...keep, ...want.filter(n => !keep.includes(n)), ...stay, ...small.filter(n => !stay.includes(n))].map(n => { const a = all.find(r => r.app === n) || { o: 0, i: 0 }, s = old.get(n) || { name: n }; s.rate = a.o + a.i; s.hot = halted(n); s.amber = !!alertOf(n); if (s.small !== small.includes(n)) { s.small = small.includes(n); s.q = undefined; s.box = null; } return s; }); globe.sats.lead = lead;
  put($("using"), ...S.health.map(h => el("div", "", h + ".")), ...(LAST ? [] : S.using).map(u => el("div", u.kind === "remote" ? "remote" : "", u.kind === "remote" ? `${u.detail} is connected through ${u.app}` : `${u.app} is using your ${u.kind}`)));
  if (S.alerts === false) $("using").append(el("div", "", "Alerts are off. Allow notifications for Mac Watch in System Settings."));
  const o = { ...S.open, n: S.open.n + (S.flags ? 1 : 0) }; $("card").classList.toggle("bad", o.bad > 0); $("card").classList.remove("amber"); $("cardt").textContent = o.bad ? `${o.bad} urgent ${o.bad > 1 ? "findings" : "finding"}` : o.n ? `${o.n} to review` : "Nothing to review";
  $("cards").textContent = o.n ? phone.matches ? "Tap to see why" : "Open the board to see why" : learning ? "New contacts are being learned, malware is still flagged" : "No unusual contacts";
  if (phone.matches && !o.n && S.log[0]) $("cards").textContent = `${when(S.log[0].ts)}  ${S.log[0].text}`;
  const lines = S.log.filter(l => lets(lineOf(l.kind)) || only_.has("a") && lineOf(l.kind) === "w" && S.amber.some(a => l.text.startsWith(a.app + " "))); if (!lines.length && only_.size) feed([el("li", "", "Nothing like this lately.")]); else feed(lines.map(l => { const li = el("li", ["danger", "malware", "remote", "protection", "maker", "blocked"].includes(l.kind) ? "danger" : l.kind === "sensor" ? "sensor" : l.kind === "learn" ? "" : "look"); li.append(el("time", "", hm(l.ts)), (new Date(l.ts * 1000).toDateString() === new Date().toDateString() ? "" : when(l.ts).split(/,? \d\d:/)[0].replace(/^y/, "Y") + ": ") + l.text); if (l.kind === "blocked") { li.className += " link"; li.title = "Open the Blocked list"; li.onclick = () => board(true, "access"); } return li; }));
  chart(S); measure();
}
const dayLong = a => (new Date(a * 1000).setHours(24, 0, 0, 0) - new Date(a * 1000).setHours(0, 0, 0, 0)) / 1000;          // 23 or 25 hours when the clocks change
function chart(S) {
  chart.D = S;
  const c = $("time"), r = Math.min(devicePixelRatio, 2), w = c.clientWidth, h = c.clientHeight; if (!w) return; c.width = w * r; c.height = h * r; const g = c.getContext("2d"); g.scale(r, r);
  const top = Math.max(1, ...S.bins.map(b => b.o)), long = dayLong(S.day), bw = w * 600 / long; g.fillStyle = "#1c2722"; g.fillRect(0, h - 15, w, 1); g.font = "10px ui-monospace,Menlo,monospace"; g.fillStyle = "#71827a"; for (let i = 3; i < 24; i += 3) { g.textAlign = "center"; g.fillText(String(i).padStart(2, "0") + ":00", (new Date(S.day * 1000).setHours(i) / 1000 - S.day) / long * w, h - 2); }
  for (const b of S.bins) { const k = Math.sqrt(b.o / top) * (h - 20); g.fillStyle = chart.at != null && Math.floor((chart.at - S.day) / 600) === b.b ? "#c8ffdf" : replay && replay.now >= S.day && S.day + b.b * 600 > replay.now ? "#1f4a33" : "#4fc684"; g.fillRect(b.b * bw + .5, h - 16 - k, Math.max(1.5, bw - 1), k); if (b.d) { g.fillStyle = "#ff6b61"; g.fillRect(b.b * bw + .5, h - 19 - k, Math.max(1.5, bw - 1), 3); } }
  for (const m of S.marks) { g.fillStyle = m.bad ? "#ff6b61" : "#fff"; g.beginPath(); g.arc((m.b + .5) * bw, 3, 2, 0, 7); g.fill(); }
  const line = (t, c, y) => { g.fillStyle = c; g.fillRect((t - S.day) / long * w, y, 1, h - 15 - y); }; line(S.now, replay ? "#56635c" : "#eaf3ee", 6);
  if (replay && replay.now >= S.day) { line(replay.now, "#7dfcae", 0); g.beginPath(); g.arc((replay.now - S.day) / long * w + .5, 4, 3.5, 0, 7); g.fill(); } if (chart.at != null) line(chart.at, "rgba(234,243,238,.55)", 0);
}
// The day answers: point at a moment to read it, press to see the globe replay it from there.
{ const c = $("time"), t = $("tip"), note = () => { const D = chart.D, b = Math.floor((chart.at - D.day) / 600), x = D.bins.find(k => k.b === b), m = (D.marks || []).find(k => k.b === b), r = c.getBoundingClientRect(), from = D.day + b * 600; put(t, el("b", "", `${hm(from)} to ${hm(from + 600)}`), el("span", "", (x ? `${size(x.o)} sent, ${size(x.i || 0)} received` + (x.d ? `, ${x.d} blocked` : "") : "Nothing sent") + (m ? `. ${m.n} finding${m.n > 1 ? "s" : ""}` : "") + ". " + (chart.touch ? "Lift your finger to replay from here." : "Click to replay from here."))); t.style.opacity = 1; const X = Math.max(8, Math.min(r.left + (chart.at - D.day) / dayLong(D.day) * r.width - 120, innerWidth - 316)), row = [...document.querySelectorAll(".btns button")].filter(b => b.offsetWidth)[0]?.getBoundingClientRect(); t.style.transform = `translate(${X}px,${row && X + 300 > row.left ? row.top - t.offsetHeight - 10 : r.top - t.offsetHeight - 6}px)`; c.setAttribute("aria-valuetext", t.textContent); };
  const to = v => { const D = chart.D; if (!D) return; chart.over = true; chart.at = Math.max(D.day, Math.min(D.now - 60, v)); chart(D); note(); }, off = () => { if (!chart.over) return; chart.over = false; chart.at = null; t.style.opacity = 0; if (chart.D) chart(chart.D); }, go = () => { const at = Math.floor(chart.at / 600) * 600; off(); start(Math.max(at, chart.D.day)); };
  const x = e => { const r = c.getBoundingClientRect(); chart.touch = e.pointerType !== "mouse"; to(chart.D.day + (e.clientX - r.left) / r.width * dayLong(chart.D.day)); }; c.tabIndex = 0; c.setAttribute("role", "slider"); c.setAttribute("aria-label", "Your day. Left and right to move, Return to replay from there");
  c.onpointermove = e => chart.D && (e.pointerType === "mouse" || e.buttons) && x(e); c.onpointerdown = e => { if (chart.D) { c.setPointerCapture(e.pointerId); x(e); } }; c.onpointerup = e => { const r = c.getBoundingClientRect(); if (chart.over && e.clientY > r.top - 40 && e.clientY < r.bottom + 40) go(); else off(); }; c.onpointerleave = c.onpointercancel = c.onblur = off;
  c.onkeydown = e => { const D = chart.D, k = { ArrowLeft: -600, ArrowRight: 600, PageUp: -3600, PageDown: 3600 }[e.key]; if (!D) return; if (k) { e.preventDefault(); chart.touch = false; to((chart.at ?? D.now) + k); } else if (e.key === "Enter" && chart.at != null) go(); else if (e.key === "Escape") { off(); e.stopPropagation(); } }; }
const tick = () => { if (!replay) $("clock").textContent = hm(present(), !LAST); }; tick(); setInterval(tick, 1000); refresh(); setInterval(() => document.hidden || refresh.busy || refresh(), 4000); addEventListener("resize", () => { globe.size(); if (only ? A : S) chart(only ? { ...A, marks: [] } : S); measure(); if (stage) grow(); });

// ---- full screen ----
const full = async () => { try { await (document.fullscreenElement ? document.exitFullscreen() : document.documentElement.requestFullscreen()); } catch { const was = $("status").textContent; $("status").textContent = "Press ⌃⌘F for full screen"; setTimeout(() => $("status").textContent = was, 4000); } };
$("full").onclick = full; if (!document.fullscreenEnabled || navigator.standalone || matchMedia("(display-mode: standalone)").matches) $("full").hidden = true;      // iPhone: Add to Home Screen is full screen already
 document.addEventListener("fullscreenchange", () => { const on = !!document.fullscreenElement; $("full").textContent = $("full").title = on ? "Exit full screen" : "Full screen"; $("full").classList.toggle("on", on); wake(); });
let idle; const wake = () => { $("live").classList.remove("idle"); clearTimeout(idle); if (document.fullscreenElement) idle = setTimeout(() => $("live").classList.add("idle"), 3500); }; for (const e of ["pointermove", "pointerdown", "keydown"]) addEventListener(e, wake);
document.querySelectorAll(".legend [data-f]").forEach(b => b.onclick = () => filter(b.dataset.f || null));
addEventListener("keydown", e => { if (e.key === "Escape" && only_.size && !$("why").open && !$("live").hidden && !only) { filter(null); e.stopImmediatePropagation(); return; } if (e.target.tagName === "INPUT" || $("why").open || e.metaKey || e.ctrlKey || e.altKey) return; if (e.key === "f") full(); if (e.key === "r" && !$("live").hidden) $("replay").click(); if (e.key === "b") board($("board").hidden); if (e.key === "t" && !$("live").hidden && !focus) $("stage").click(); if (e.key === "Escape" && !document.fullscreenElement && spot(snap()) !== HOME) back(); });

// ---- board ----
let tab = "review"; const board = (on, t) => { leave(); $("board").hidden = !on; $("live").hidden = on; if (on) return pane(t || tab); globe.size(); measure(); };
// ---- one way back ----
// Every page you came through is remembered, with where you had scrolled to. The arrow next to the title goes back one step at a time, down to the globe. Tabs of the board count as one page.
const trail = [], DEEP = ["app", "device"]; let going = false, mark = null, treeAt = null;
const snap = () => ({ focus, only, stage, board: !$("board").hidden, tab, page: { ...page }, y: scrollY, at: $("tree").scrollTop, nodes: $("board").hidden ? null : [...$("pane").childNodes] }), spot = s => s.board ? DEEP.includes(s.tab) ? `${s.tab}|${s.only || s.focus}` : "board" : `${s.focus}|${s.only}|${s.stage}`, HOME = "null|null|false";
const named = s => !s || spot(s) === HOME ? "the globe" : s.board && !DEEP.includes(s.tab) ? s.tab[0].toUpperCase() + s.tab.slice(1) : s.only || (s.focus ? `your ${s.focus}` : "the tree");
function arrow() { const deep = spot(snap()) !== HOME; document.body.classList.toggle("deep", deep); document.querySelectorAll("[data-back]").forEach(b => { b.title = `Back to ${named(trail[trail.length - 1])}`; b.setAttribute("aria-label", b.title); }); }
function leave() {
  if (going || mark) return; mark = snap();
  setTimeout(() => { const was = mark, now = snap(), last = trail[trail.length - 1]; mark = null; if (spot(was) !== spot(now)) { if (spot(now) === HOME) trail.length = 0; else if (last && spot(last) === spot(now)) trail.pop(); else trail.push(was); if (trail.length > 40) trail.shift(); } arrow(); });
}
function back() {
  const s = trail.pop() || { focus: null, only: null, stage: false, board: false, tab, page: { ...page }, y: 0, at: 0 }; if (replay) stop(); if ($("why").open) $("why").close(); going = true; Object.assign(page, s.page); treeAt = s.stage && !s.only ? s.at : null;
  if (s.only) { if (s.only !== only) openApp(s.only); } else if (s.focus !== focus || only) look(s.focus);
  if (s.stage !== stage) setStage(s.stage); if (s.board && s.nodes) { $("pane").dataset.t = s.tab; put($("pane"), ...s.nodes); }      // just as you left it, also what was unfolded
  const shown_ = board(s.board, s.tab); if (shown_) { scrollTo(0, s.y); shown_.then(() => scrollTo(0, s.y)); } going = false; arrow();
}
document.querySelectorAll("[data-back]").forEach(b => b.onclick = back);
$("open").onclick = $("card").onclick = () => only ? board(true, "app") : !focus ? board(true, "review") : R && !R.dns && !R.live.mode && ["setup", "trust"].includes(R.live.why) ? setup(focus) : board(true, "device"); document.querySelectorAll("nav button").forEach((b, i, all) => { b.onclick = () => pane(b.dataset.t); b.onkeydown = e => { const k = { ArrowRight: 1, ArrowLeft: -1 }[e.key]; if (k) { const n = all[(i + k + all.length) % all.length]; n.focus(); n.click(); } }; });
async function pane(t) { leave(); tab = t; document.querySelectorAll("nav button").forEach(b => { b.setAttribute("aria-selected", b.dataset.t === t); b.tabIndex = b.dataset.t === t ? 0 : -1; }); $("board").classList.toggle("device", ["device", "app"].includes(t)); const P = $("pane"); try { const same = P.dataset.t === t, n = await views[t](), key = d => `${(d.closest("[data-id]") || d).dataset.id || ""}|${d.firstChild.firstChild.textContent}`; if (tab !== t) return; const was = same ? new Map([...P.querySelectorAll("details")].map(d => [key(d), d.open])) : new Map(), y = scrollY; put(P, ...n); P.dataset.t = t; if (same) { P.querySelectorAll("details").forEach(d => { if (was.has(key(d))) d.open = was.get(key(d)); }); scrollTo(0, y); } } catch (e) { put(P, el("div", "empty", LAST ? "This part is only on the live page, which opens while your Mac is awake." : "Could not load this. Is Mac watch still running?")); } }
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
const openSession = async id => { page.sid = id; page.since = 30; if (only !== "claude") openApp("claude"); Object.assign(page, { sid: id, since: 30, from: "review" }); board(true, "app"); };
// what an AI agent did that deserves a look. Nothing else it did is listed
const FLAG = { mac: ["Seen by this Mac", 1], secret: ["Secrets", 1], leak: ["Key in the chat", 1], wild: ["Hard to undo", 1], stopped: ["Stopped", 0], guard: ["Protected place", 0], gone: ["Deleted", 0], out: ["Left this Mac", 0] };
function flagged(x) {
  const li = el("li"), m = el("div"), [name, hot] = FLAG[x.kind] || [x.kind, 0], mark = x.what.replace(/^[^:]*: /, "").split("/").pop().split(" ")[0], say = (tag, text, c) => { const e = el(tag, c), i = mark.length > 2 ? text.indexOf(mark) : -1; if (i < 0) e.textContent = text; else e.append(text.slice(0, i), el("mark", "", mark), text.slice(i + mark.length)); return e; };
  m.append(el("b", "", x.what)); if (x.line) { const c = say("code", x.line); c.title = "Click to copy"; c.onclick = () => { if (getSelection().toString()) return; navigator.clipboard?.writeText(x.whole || x.line).then(() => { c.classList.add("copied"); setTimeout(() => c.classList.remove("copied"), 900); }, () => {}); }; m.append(c); } else if (x.gone && x.kind !== "mac") m.append(el("p", "dim", "The command is no longer in Claude's record."));
  x.net.forEach(n => m.append(el("p", "net" + (n.bad ? " bad" : ""), `${[n.tool, n.site].filter(Boolean).join(" › ")}, ${[n.org, n.place || (n.cc ? country(n.cc) : "")].filter(Boolean).join(", ")}${n.o + n.i ? ", " + size(n.o + n.i) : ""} (${n.how === "seen" ? "seen by this Mac" : "probably, by the time"})`)));
  if (x.whole) { const w = el("details", "whole"); w.append(el("summary", "", "Whole command"), say("pre", x.whole)); m.append(w); }
  const side = el("div", "side"); side.append(el("span", hot ? "kind hot" : "kind", name), el("time", "", when(x.at) + (x.n > 1 ? `, ${x.n} times` : ""))); if (x.why && x.why !== x.line) m.append(el("p", "dim", x.why === "Your own message" ? "In your own message" : `Claude's reason: ${x.why}`)); if (x.sure === false) m.append(el("p", "dim", "Linked by the time only. That does not prove it was Claude."));
  const ok = x.id ? tip(btn("Fine", async () => { ok.disabled = true; try { await post("/api/flag", { id: x.id, ok: true }); li.remove(); } catch { ok.disabled = false; ok.textContent = "Not saved"; } }, "small"), "Do not show this exact thing again") : ""; li.append(side, m, ok); return li;
}
async function claudeFlags() {
  const V = await get("/api/flags?days=" + (page.since || 7)), out = [el("h3", "", "Flagged")], bar = el("div", "pick"), total = V.sessions.reduce((n, s) => n + s.flags.length, 0); post("/api/flag", { seen: true }).then(refresh).catch(() => {});
  for (const [n, name] of [[1, "24 hours"], [7, "7 days"], [30, "30 days"]]) { const b = btn(name, () => { page.since = n; page.sid = ""; pane("app"); }); b.setAttribute("aria-pressed", V.days === n); bar.append(b); }
  out.push(bar, el("p", "dim", `${count(V.commands)} command${COUNT(V.commands)} in ${V.ran} session${COUNT(V.ran)}. ${total ? `${count(total)} thing${COUNT(total)} worth a look` : "Nothing worth a look"}, the rest was ordinary work.${V.ready ? "" : " Still reading older sessions."}`));
  V.sessions.forEach(s => { const d = el("section", "flags"), h = el("header"), folder = (s.folder || "").split("/").pop(), u = el("ol", "trail"); h.append(el("b", "", s.title), el("span", "", [folder && folder !== "~" ? folder : "", s.busy ? "working now" : when(s.last)].filter(Boolean).join(", "))); u.append(...s.flags.slice(0, 12).map(flagged)); d.append(h, u); if (s.flags.length > 12) { const more = btn(`${s.flags.length - 12} more`, () => { u.append(...s.flags.slice(12).map(flagged)); more.remove(); }, "quiet"); d.append(more); }
    if (page.sid === s.id) { d.classList.add("here"); setTimeout(() => d.scrollIntoView({ block: "start" }), 60); page.sid = ""; } out.push(d); });
  if (V.fine.length) { const f = el("details", "past"), s = el("summary"); s.append(el("b", "", "Marked as fine"), el("span", "", count(V.fine.length))); f.append(s, ...V.fine.map(x => { const r = el("div", "fine"); r.append(el("span", "", x.what), btn("Undo", async () => { await post("/api/flag", { id: x.id, ok: false }).catch(() => {}); pane("app"); }, "small")); return r; })); out.push(f); }
  return out;
}
// The still picture an iPhone can open while this Mac sleeps
async function lastView() {
  let V; try { V = await get("/api/lastview"); } catch { return []; } if (!V) return [];
  const card = el("div", "item"), a = el("div"), b = el("div", "acts"), say = el("p", "dim"), on = V.on;
  a.append(el("b", "", on ? "On" : "Off"), el("p", V.late ? "warn" : "", V.late ? V.late + "." : on ? `Saved ${when(V.saved)}.` + (V.sent ? ` iCloud last confirmed one ${when(V.sent)}.` : " Waiting for iCloud to confirm the first one.") : V.ready ? "Nothing is saved to iCloud." : "Open the Shortcuts app once with iCloud Drive on. Then it can be switched on here."), say);
  if (on || V.ready) { const s = btn(on ? "Turn off and delete" : "Turn on", async () => { s.disabled = true; let r; try { r = await fetch("/api/lastview", { method: "POST", headers: { "X-Mac-Watch": "1", "Content-Type": "application/json" }, body: JSON.stringify({ on: !on }) }).then(r => r.json()); } catch { r = { error: "Mac Watcher did not reply." }; } if (r.error) { say.textContent = r.error; say.className = "warn"; s.disabled = false; } else pane("settings"); }, on ? "" : "primary"); b.append(s); }
  card.append(a, b); const how = el("details", "fold"), h = el("summary"), o = el("ol"); h.append(el("b", "", "Shortcut for your iPhone and iPad")); for (const t of ["In Shortcuts, make a new shortcut and add Get File from Folder. Choose the Shortcuts folder and type the path Mac Watcher/Last view.txt.", "Below it add Get Text from Input, then Open URLs.", "Name it exactly Mac Watcher, then choose Add to Home Screen. Allow it once to open web content.", "Use this icon from now on. It opens the live page when your Mac answers, else the last view with the reason."]) o.append(el("li", "", t)); how.append(h, o);
  return [el("h3", "", "Last view, when this Mac cannot be reached"), el("p", "", "For when it sleeps or Tailscale is off: this same page with its last data, as one file in your own iCloud Drive, saved every ten minutes while this Mac is awake. Flagged commands, settings and keys are left out, and your home is rounded to about 10 km."), card, ...(on ? [how] : [])];
}
// What the firewall stopped. No button lets a site through: only Little Snitch can change its own rules, so the steps are written down instead.
function unblocking() {
  const d = el("details", "howto"), s = el("summary"), o = el("ol"); s.append(el("b", "", "How to let one through")); d.append(s, o); d.open = !!unblocking.open; d.ontoggle = () => unblocking.open = d.open;
  for (const t of ["In Little Snitch, press + and choose the app. Then set Action to Allow, Direction to Outgoing, To to Hostnames, type the site and press Create Rule. Only this app gets through, everything else stays blocked.", "Use the app again. The line above then says Reachable again.", "Still blocked? Type the site into Little Snitch\u2019s search field and untick the entry with the red cross. Greyed out? Turn on Allow Global Rule Editing in its Settings, Security, and turn it off again afterwards.", "Leave it blocked if a line above says it is on a malware list, or if you do not know the site."]) o.append(el("li", "", t)); return d;
}
async function blockedList(box, first) {
  if (!first && (!box.isConnected || document.hidden || LAST)) { if (box.isConnected && !LAST) setTimeout(blockedList, 10000, box); return; }
  let V; try { V = await get("/api/blocked"); } catch { V = null; } if (!LAST) setTimeout(blockedList, 10000, box); if (!V) { if (first) put(box, el("p", "dim", "The list could not be loaded.")); return; }
  const row = r => { const li = el("li"), m = el("div"), side = el("div", "end"), b = el("b", "", r.site); b.append(el("i", "", ` for ${r.name}`)); m.append(b);
    m.append(el("p", "dim", [`${count(r.n)} time${COUNT(r.n)}`, `last ${when(r.last)}`, [r.org, r.where].filter(Boolean).join(", ")].filter(Boolean).join(" \u00b7 "))); if (r.listed) m.append(el("p", r.listed.sure ? "bad" : "dim", `On a malware list: ${r.listed.what.toLowerCase()}, listed by ${r.listed.list}`));
    if (r.open) { m.append(el("p", "on", `Reachable again since ${when(r.open)}`)); }
    li.append(m, side); return li; };
  const X = V.mac, own = X && el("ol", "portlist framed stops"); if (own) for (const a of X.apps) { const li = el("li"), m = el("div"), side = el("div", "end"); m.append(el("b", "", a.name), el("p", "dim", "Other devices cannot connect to it")); if (here) side.append(btn("Open settings", () => post("/api/act", { what: "firewall" }), "small")); li.append(m, side); own.append(li); }
  const u = el("ol", "portlist framed stops"), y = scrollY; u.append(...V.rows.slice(0, 60).map(row)); if (V.pairs > 60) u.append(el("li", "dim", `And ${count(V.pairs - 60)} more, not listed here.`));
  const total = V.n, sites = V.sites;
  put(box, el("p", "", V.rows.length ? `${count(total)} blocked tr${total > 1 ? "ies" : "y"} in 30 days, to ${count(sites)} site${COUNT(sites)}.` : V.wall === "Little Snitch" ? "Little Snitch has blocked nothing in the last 30 days." : "Blocked tries are only seen with Little Snitch."), ...(V.rows.length ? [u, unblocking()] : []), ...(X ? [el("p", "", !X.on ? "The Mac\u2019s own firewall is off." : X.all ? "The Mac\u2019s own firewall blocks every incoming connection." : X.apps.length ? `The Mac\u2019s own firewall blocks incoming connections to ${count(X.apps.length)} app${COUNT(X.apps.length)}:` : "The Mac\u2019s own firewall is on and blocks no app completely."), ...(X.on && X.apps.length ? [own] : []), el("p", "dim", "macOS does not record single tries that its own firewall refused, only which apps it blocks. Every change is in the activity list.")] : [])); if (!first) scrollTo(0, y);
}
// Every open port, read again every five seconds while you look
async function openPorts(box, first) {
  if (!first && (!box.isConnected || document.hidden || box.contains(document.activeElement) && document.activeElement.dataset.sure)) { if (box.isConnected) setTimeout(openPorts, 5000, box); return; }
  let V; try { V = await get("/api/ports"); } catch { V = null; } setTimeout(openPorts, 5000, box); if (!V || !V.ports) { if (first) put(box, el("p", "warn", "macOS did not say which ports are open just now.")); return; }
  const P = V.ports, net = P.filter(p => p.reach !== "mac"), mac = P.filter(p => p.reach === "mac"), was = box.querySelector("details")?.open;
  const row = p => { const li = el("li"), m = el("div"), side = el("div", "end"), b = el("b", "", p.app); if (p.folder) b.append(el("i", "", ` in ${p.folder}`)); m.append(b);
    const facts = [p.me ? "This page" : p.usual, p.session ? `started by Claude in \u201c${p.session.title}\u201d` : p.by.length ? `started by ${p.by[p.by.length - 1]}` : "", p.since ? `since ${when(p.since)}` : ""].filter(Boolean).join(", "); if (facts) m.append(el("p", "dim", facts.charAt(0).toUpperCase() + facts.slice(1)));
    if (p.guests.length) m.append(el("p", "on", `Connected now: ${list(p.guests.map(g => g.name + (g.n > 1 ? ` (${g.n})` : "")))}`)); if (p.sharing) m.append(el("p", "dim", "Switch it off in System Settings, General, Sharing."));
    if (here && p.can) { const s = btn("Stop", async () => { if (!s.dataset.sure) { s.dataset.sure = 1; s.textContent = "Stop now? Click again"; setTimeout(() => { delete s.dataset.sure; s.textContent = "Stop"; }, 4000); return; } let r; try { r = await fetch("/api/port", { method: "POST", headers: { "X-Mac-Watch": "1", "Content-Type": "application/json" }, body: JSON.stringify({ pid: p.pid, port: p.port, since: p.since }) }).then(r => r.json()); } catch { r = { error: "Mac Watcher did not reply." }; } delete s.dataset.sure; s.textContent = r.error || "Stopping"; s.disabled = true; setTimeout(openPorts, 900, box, true); }, "small"); side.append(s); }
    li.append(el("span", "num", String(p.port)), m, side); return li; };
  const group = (l, c) => { const u = el("ol", c); u.append(...l.map(row)); return u; }, d = el("details"), s = el("summary"); s.append(el("b", "", "Only for programs on this Mac"), el("span", "", count(mac.length))); d.append(s, group(mac, "portlist")); d.open = !!was;
  const y = scrollY; put(box, el("p", "", `${count(P.length)} open. ${net.length ? `Other devices can reach ${count(net.length)} of them.` : "Other devices can reach none of them."}`), ...(net.length ? [group(net, "portlist framed")] : []), ...(mac.length ? [d] : []), el("p", "dim", "Read live from macOS. You are told when a program opens a new port to other devices.")); if (!first) scrollTo(0, y);
}
const list = a => a.length < 2 ? a.join("") : a.slice(0, -1).join(", ") + " and " + a[a.length - 1];
function away(W) {
  const d = el("div", "item away" + (W.remote.length ? " danger" : "")), a = el("div"), mins = W.minutes;
  a.append(el("b", "", W.still ? `Since you left this Mac at ${when(W.start)}` : `While you were away, ${when(W.start)} to ${when(W.end)}`));
  if (!mins) a.append(el("p", "", "Nothing was sent. The Mac was asleep or offline."));
  else a.append(el("p", "", `${size(W.sent)} sent and ${size(W.received)} received` + (W.apps.length ? `, mostly by ${list(W.apps.map(x => `${x.app} (${size(x.o)})`))}` : "") + "."));
  a.append(el("p", "", [W.remote.length ? `Connected remotely: ${list(W.remote)}.` : "No remote connection was seen.", W.sensors.length ? list(W.sensors) + "." : "No use of the camera, microphone or screen was seen.", W.found ? `${W.found} new ${W.found > 1 ? "things" : "thing"} to review.` : "Nothing unusual was found."].join(" ")));
  d.append(a); return d;
}
const ONCE = ["new-app", "first-company", "first-country", "tool", "breach"];      // these happen a single time, so there is nothing to hide until the next
const page = { days: 0, find: "", fresh: false, at: null, sid: "", since: 7, from: "" };      // from: the board page that led here, so there is a way back      // what is chosen on the page of an app
const views = {
  async device() {
    const D = await get(`/api/device?name=${encodeURIComponent(focus)}&report=1`), P = D.report, day = t => `${dayOf(t)}, ${hm(t)}`, m = D.live.mode, bad = x => x.bad ? " (known malware)" : "";
    const fold = (n, c, rows) => { const d = el("details"), s = el("summary"), t = el("table"); s.append(el("b", "", n), el("span", "", c)); rows.forEach(r => { const x = t.insertRow(); r.forEach(v => x.insertCell().textContent = v); }); d.append(s, t); return d; };
    const N = D.dns, times = n => `${count(n)} time${n === 1 ? "" : "s"}`; const out = [el("h2", "", `Your ${focus}`), el("p", "", (N ? "Sites are recorded day and night, on Wi-Fi and on mobile data. Apps with amounts are recorded" : "Recorded") + ` only while you have this view open. By cable you see apps, places and amounts. Over Wi-Fi, iOS shares only apps and amounts` + (m === "mac" ? `. Through this Mac you see sites, places and amounts, and app names are guesses.` : m === "wifi" && D.placed ? `, so the places on the globe are from the cable, last on ${day(D.placed)}.` : "."))];
    const how = el("div", "acts"); if (!m) how.append(btn("How to connect it", () => setup(focus))); if (m !== "mac") how.append(btn("Watch it away from home", () => anywhere(focus))); if (how.firstChild) out.push(how);
    if (N) {
      const line = (x, t) => [x.site + bad(x), x.app ? sure(x.app) + "?" : "", times(x.n), t(x.last)];
      out.push(el("h3", "", "Sites it looked up"), ...N.trouble.map(t => el("p", "warn", t + ".")), el("p", N.why && !N.trouble.length || N.daily * 30 > N.free ? "warn" : "", (N.why && !N.trouble.length ? LOG_WHY[N.why] + ". " : "") + `${count(N.used)} of ${count(N.free)} free lookups used this month, all devices together` + (N.daily ? `, about ${count(N.daily)} a day.` : ".") + (N.used > N.free ? " The log pauses until next month. The internet on your devices is not affected." : "") + " App names are guesses."));
      N.days.forEach((d, i) => { const n = d.n, rest = d.sites - d.groups.length, tail = rest > 0 ? `And ${count(rest)} more site${COUNT(rest)}, looked up less often` : "", title = i || dayOf(d.day) !== dayOf(D.now) ? dayOf(d.day) : "Today"; if (title === "Today") out.push(...d.groups.map(g => fold(g.site + bad(g), times(g.n), g.hosts.map(h => line(h, hm)))), ...(tail ? [el("p", "dim", tail + ".")] : [])); else out.push(fold(title, `${count(d.sites)} site${COUNT(d.sites)}, ${times(n)}`, [...d.groups.map(g => line({ ...g, app: "" }, hm)), ...(tail ? [[tail]] : [])])); });
    }
    out.push(el("h3", "", N ? "Apps with amounts, today" : "Apps today"), ...(D.apps.length ? D.apps.map(a => fold(a.app, `${size(a.o)} sent, ${size(a.i)} received`, a.sites.length ? a.sites.map(x => [x.site + bad(x), x.org && x.org !== x.site ? x.org : "", x.cc ? country(x.cc) : "", size(x.o + x.i), hm(x.last)]) : [["Plug it in to see where this app connects."]])) : [el("p", "", "Nothing recorded yet.")]));
    out.push(el("h3", "", "Earlier, from Apple's report")); if (P && P.at) out.push(el("p", "", `${day(P.start)} to ${day(P.end)}. Apple does not record amounts.`), ...P.apps.map(a => fold(a.app, `${count(a.hits)} contacts`, a.sites.map(x => [x.site + bad(x), `${count(x.hits)} times`, day(x.last)]))), ...(P.use.length ? [fold("Camera, location and more", `${P.use.length}`, P.use.map(u => [u.app, u.kind, `${u.n} time${u.n > 1 ? "s" : ""}`, day(u.last)]))] : []));
    out.push(btn(P && P.at ? "Replace the report" : "Add the last 7 days", () => addReport(focus))); return out;
  },
  async app() {
    const name = only, days = page.days, [a, all] = await Promise.all([get("/api/app?name=" + encodeURIComponent(name)), get(`/api/sites?app=${encodeURIComponent(name)}&days=${days}`)]), day = t => `${dayOf(t)}, ${hm(t)}`, today = a.day, out = [];
    const head = el("div", "apphead"), h = el("div"), acts = el("div", "acts"); h.append(el("h2", "", name), el("p", ["apple", "store", "developer"].includes(a.kind) ? "ok" : "warn", maker(a)), el("p", "dim", [a.about, `First seen here ${ago(a.first)}`, a.by.length ? `Started by ${a.by.join(" › ")}` : "", a.path].filter(Boolean).join(". "))); head.append(h, acts); out.push(head);
    if (here) { const go = (what, b) => async () => { let r; try { r = await fetch("/api/act", { method: "POST", headers: { "X-Mac-Watch": "1", "Content-Type": "application/json" }, body: JSON.stringify({ what, app: name }) }).then(r => r.json()); } catch { r = { error: "Mac Watcher did not reply." }; } if (r.error) { note.textContent = r.error; note.className = "warn"; } else if (what === "quit") { note.textContent = "Asked it to quit."; note.className = "ok"; } }, note = el("p", "dim");
      if (a.there) acts.append(btn("Show in Finder", go("finder"))); if (a.starts.length) acts.append(btn("Login items", go("login"))); if (a.may.length) acts.append(btn("Privacy settings", go("privacy"))); if (a.ports) acts.append(btn("Sharing settings", go("sharing")));
      if (a.urgent && a.kind !== "apple") { let sure = 0; const q = btn(`Quit ${name}`, () => { if (!sure) { sure = 1; q.textContent = "Quit now? Click again"; setTimeout(() => { sure = 0; q.textContent = `Quit ${name}`; }, 4000); } else go("quit")(); }, "stop"); acts.prepend(q); } h.append(note); }
    const most = Math.max(1, ...a.days.map(d => d.o)), strip = el("div", "strip"); a.days.forEach(d => { const c = el("div"), b = el("i"); b.style.height = d.o ? Math.max(2, Math.sqrt(d.o / most) * 44) + "px" : "1px"; c.title = `${dayOf(d.at)}: ${size(d.o)} sent`; c.append(b, el("span", "", new Date(d.at * 1000).toLocaleDateString("en-GB", { weekday: "narrow" }))); strip.append(c); }); const week = el("div", "sent"); week.append(strip, el("p", "dim", "Sent per day, the last 14 days")); out.push(week);
    if (a.agent) out.push(...await claudeFlags());
    const open = a.found.filter(f => f.status === "open"); if (open.length) { out.push(el("h3", "", "Needs a look"), ...open.map(f => { const d = el("div", `item ${f.level}`), x = el("div"), b = el("div", "acts"); x.append(el("b", "", f.why), el("p", "", when(f.ts))); b.append(btn("Open in Review", () => { look(null); board(true, "review"); })); d.append(x, b); return d; })); }
    const barr = el("div", "pick"), find = el("input"); find.placeholder = "Find a site or address"; find.setAttribute("aria-label", "Find a site or address"); find.value = page.find;
    for (const [n, t] of [[0, "Today"], [6, "7 days"], [29, "30 days"]]) { const b = btn(t, () => { page.days = n; pane("app"); }); b.setAttribute("aria-pressed", days === n); barr.append(b); } const fresh = btn("New today", () => { page.fresh = !page.fresh; draw(); }); fresh.setAttribute("aria-pressed", page.fresh); barr.append(fresh, find);
    const box = el("div", "branches"), row = (t, meta, n, c) => { const s = el("summary", c); s.append(el("b", "", t), el("em", "", meta), el("span", "", n)); return s; }, leaf = (t, meta, n, c) => { const s = el("div", "twig " + (c || "")); s.append(el("b", "", t), el("em", "", meta), el("span", "", n)); return s; };
    const spot = x => [x.org, (x.place || (x.cc ? country(x.cc) : "")).replace("Near you", "near you")].filter(Boolean).join(", ").replace(/^near/, "Near"), draw = () => {
      fresh.setAttribute("aria-pressed", page.fresh); const q = page.find.toLowerCase(), hit = x => (!page.fresh || x.first >= today) && (!q || x.site.toLowerCase().includes(q) || x.org.toLowerCase().includes(q) || x.hosts.some(h => h.host.includes(q) || h.at.some(i => i.ip.includes(q)))), rows = all.filter(hit), by = new Map(); rows.forEach(x => { if (!by.has(x.tool)) by.set(x.tool, []); by.get(x.tool).push(x); });
      const site = x => { const at = page.at && page.at.site === x.site && (page.at.tool || "") === x.tool, d = el("details", x.bad ? "bad" : x.first >= today ? "new" : ""); d.append(row(x.site, spot(x), size(x.o + x.i))); d.open = at || !!q; if (at) setTimeout(() => d.scrollIntoView({ block: "center" }));
        d.append(leaf([x.first >= today ? "New today" : `First seen ${ago(x.first)}`, x.bad ? "on a malware list" : "on no malware list", `${size(x.o)} sent, ${size(x.i)} received`, `last at ${when(x.last)}`].join(", "), "", "", "say"));
        x.hosts.forEach(h => { const k = h.at.slice(0, 12).map(i => leaf(`${i.ip}, port ${i.port}`, spot(i) + (i.d ? `, ${i.d} blocked` : ""), size(i.n))); if (x.hosts.length === 1 && h.host === x.site || !x.named) d.append(...k); else { const e = el("details", h.bad ? "bad" : ""); e.append(row(h.host, `${h.at.length} address${h.at.length > 1 ? "es" : ""}`, size(h.n)), ...k); d.append(e); } }); return d; };
      const groups = [...by].sort((x, y) => y[1].reduce((s, z) => s + z.o + z.i, 0) - x[1].reduce((s, z) => s + z.o + z.i, 0)); put(box, ...(rows.length ? groups.length === 1 && !groups[0][0] ? groups[0][1].map(site) : groups.map(([t, l]) => { const d = el("details", "tool"); const via = (a.via || {})[t] || []; d.open = true; d.append(row(t || "Itself", t ? `run by ${name}, ${l.length} site${COUNT(l.length)}` : `${l.length} site${COUNT(l.length)}`, size(l.reduce((s, z) => s + z.o + z.i, 0))), ...l.map(site)); return via.reduceRight((inner, step) => { const o = el("details", "tool step"); o.open = true; o.append(row(step, "started the next one", ""), inner); return o; }, d); }) : [el("p", "dim", all.length ? "Nothing matches." : "It sent nothing in this time.")])); page.at = null;
    }; find.oninput = () => { page.find = find.value.trim(); draw(); }; out.push(el("h3", "", "Where it connects"), barr, box); draw();
    const facts = [...a.may.map(m => m.since ? `${m.what}, since ${dayOf(m.since)}` : m.what), ...(a.typing ? ["Can read what you type"] : [])], chips = l => { const c = el("div", "chips flat"); c.append(...l.map(t => el("span", "", t))); return c; };
    out.push(el("h3", "", "What it may do"), facts.length ? chips(facts) : el("p", "", "It has none of the permissions Mac Watcher follows, like camera, microphone or screen.")); if (a.starts.length) out.push(el("h3", "", "Starts by itself"), chips(a.starts)); if (a.ports) out.push(el("h3", "", "Lets other devices connect"), chips([a.ports === "changing" ? "On a port that changes" : `Port ${a.ports}`]));
    const story = [...a.found.map(f => ({ ts: f.ts, text: f.why, bad: f.level === "danger" })), ...a.log.filter(l => !a.found.some(f => f.why === l.text))].sort((x, y) => y.ts - x.ts).slice(0, 30); out.push(el("h3", "", "Timeline")); if (story.length) { const u = el("ol", "story"); u.append(...story.map(x => { const li = el("li", x.bad ? "bad" : ""); li.append(el("time", "", when(x.ts)), el("span", "", x.text)); return li; })); out.push(u); } else out.push(el("p", "", "Nothing unusual has happened with this app.")); return out;
  },
  async review() {
    const [F, W, N] = await Promise.all([get("/api/findings"), get("/api/away"), get("/api/flags?new=1").catch(() => null)]), top = W.map(away); if (N && N.here) { const d = el("div", N.new.length ? "item news" : "item"), x = el("div"), b = el("div", "acts"), n = N.new.length; x.append(el("b", "", n ? n === 1 ? "Claude did something worth a look" : `Claude did ${n} things worth a look` : "What Claude did"), el("p", "", n ? N.new.slice(0, 2).map(f => f.what).join(". ") + (n > 2 ? ` and ${n - 2} more` : "") : N.week ? `Nothing new. ${count(N.week)} thing${COUNT(N.week)} flagged in the last 7 days` : "Nothing flagged in the last 7 days")); b.append(btn("Look", () => { openApp("claude"); page.from = "review"; board(true, "app"); scrollTo(0, 0); })); d.append(x, b); top.unshift(d); } if (!F.length) return [...top, el("div", "empty", S && S.now < S.learn_until ? `Still learning what is normal, until ${new Date(S.learn_until * 1000).toLocaleString("en-GB", { weekday: "long", hour: "2-digit", minute: "2-digit" })}. Known malware is flagged straight away.` : "Nothing unusual so far.")];
    const card = f => { const d = el("div", `item ${f.level} ${f.status === "open" ? "" : "done"}`), a = el("div"), b = el("div", "acts"), mark = s => async e => { const b = e.target; try { await post("/api/finding", { id: f.id, status: s }); } catch { b.textContent = "Not saved. Is your Mac awake?"; return; } await refresh(); pane("review"); };
      a.append(el("b", "", f.why), el("p", "", [when(f.ts), f.host || f.ip, f.org, f.near ? "answers from near you" : [f.city, f.cc && country(f.cc)].filter(Boolean).join(", ")].filter(Boolean).join(" · ")));
      if (f.agent) { const g = f.agent, p = el("p", "by"); p.append(g.sure ? "Claude did this in " : "At that moment Claude was working in ", btn(g.title, () => openSession(g.id), "link"), g.what ? `: ${g.what}` : "", g.sure ? "" : ". That does not prove it was Claude."); a.append(p); }
      if (f.status === "open") { if (f.signer) a.append(el("p", "", f.signer)); const D = el("details", "todo"), O = el("ol"); D.open = f.level === "danger"; D.append(el("summary", "", "What to do")); O.append(...f.todo.map(t => el("li", "", t))); D.append(O, el("p", "dim", `Expected: ${f.expected[0].toLowerCase()}${f.expected.slice(1)}.${ONCE.includes(f.kind) ? "" : " Hide: put it away until it happens again."}`)); a.append(D);
        const more = [f.detail, !["permission", "startup"].includes(f.kind) && f.path].filter(Boolean).join("\n"); if (more) { const X = el("details", "todo"); X.open = f.level === "danger"; X.append(el("summary", "", "Details"), ...more.split("\n").map(t => el("p", "path", t))); a.append(X); } }
      if (!["simulator", "remote", "blind", "wifi", "sitelog", "way", "repair", "breach", "secrets", "reach", "lost"].includes(f.kind)) b.append(btn("Explain", () => explain({ finding: f.id })));
      if (f.status === "open") b.append(tip(btn("Expected", mark("normal")), f.expected), ...(f.expected.startsWith("This one") || ONCE.includes(f.kind) ? [] : [tip(btn("Hide", mark("done")), "Put this away. You hear about it again if it happens again")])); else b.append(el("span", "dim", f.status === "over" ? (f.kind === "wifi" ? "You left this network" : f.kind === "patch" ? "Fixed" : f.kind === "backup" ? "Backed up" : f.kind === "expiry" ? "Solved" : "Working again") : f.status === "normal" ? "Expected" : f.status === "logged" ? "In the activity log" : f.status === "part" ? "Part of one card" : "Hidden"), ...(["over", "logged", "part"].includes(f.status) ? [] : [btn("Undo", mark("open"))])); d.dataset.id = f.id; d.append(a, b); return d; }, open = F.filter(f => f.status === "open"), rest = F.filter(f => f.status !== "open"), old = el("details", "past");
    if (rest.length) { const s = el("summary"); s.append(el("b", "", "Dealt with"), el("span", "", `${rest.length}`)); old.append(s, ...rest.map(card)); }
    return [...top, ...(open.length ? open.map(card) : [el("div", "empty", "Nothing needs you right now.")]), ...(rest.length ? [old] : [])];
  },
  async apps() {
    const A = await get("/api/apps"); if (!A.length) return [el("div", "empty", "No traffic recorded yet.")];
    const bar = el("div", "pick"), find = el("input"), day = new Date().setHours(0, 0, 0, 0) / 1000, fresh = btn("New today", () => { fresh.setAttribute("aria-pressed", fresh.ariaPressed !== "true"); sift(); }), none = el("p", "dim", "Nothing matches."); find.placeholder = "Find an app or a company"; find.setAttribute("aria-label", "Find an app or a company"); fresh.setAttribute("aria-pressed", "false"); bar.append(fresh, find); none.hidden = true;
    const sift = () => { const q = find.value.trim().toLowerCase(); let n = 0; list.forEach((d, i) => { const a = A[i]; d.hidden = !((fresh.ariaPressed !== "true" || a.first >= day) && (!q || a.app.toLowerCase().includes(q) || a.places.some(p => (p.org || "").toLowerCase().includes(q)))); n += !d.hidden; }); none.hidden = n > 0; }; find.oninput = sift;
    const list = A.map(a => { const d = el("details"), s = el("summary"), t = el("table"); const N = el("b", "", a.app); if (a.about) N.append(el("small", "", a.about)); s.append(N, el("span", "", size(a.o) + " sent"), el("span", "", size(a.i) + " received"));
      a.places.forEach(p => { const r = t.insertRow(); [p.org || "Unknown owner", p.near ? "Near you" : p.cc ? country(p.cc) : "Unknown", size(p.o) + " sent"].forEach(x => r.insertCell().textContent = x); const c = r.insertCell(); if (p.org) c.append(btn("Explain", () => explain({ app: a.app, org: p.org }))); }); if (a.more > 0) t.insertRow().insertCell().textContent = `And ${count(a.more)} more owner${COUNT(a.more)}`; const more = el("div", "acts"); more.append(btn("Everything about it", async () => { openApp(a.app); page.from = "apps"; board(true, "app"); scrollTo(0, 0); })); d.append(s, t, more); return d; }); return [el("p", "", "Last 7 days, most data sent first. Open an app to see who it talks to."), bar, none, ...list];
  },
  async access() {
    const A = await get("/api/access"), out = [], day = t => new Date(t * 1000).toLocaleString("en-GB", { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" });
    const item = (t, p, c) => { const d = el("div", "item " + (c || "")), a = el("div"); a.append(el("b", "", t), el("p", "", p)); d.append(a); return d; };
    out.push(el("h3", "", "In use now"), ...(A.now.length ? A.now.map(u => u.kind === "remote" ? item(`${u.detail} is connected to this Mac`, `Through ${u.app}, since ${day(u.start)}`, "danger") : item(`${u.app} is using your ${u.kind}`, `Since ${day(u.start)}`)) : [el("p", "", "Nothing is using your camera, microphone, screen or location, and nobody is connected remotely.")]));
    const fold = (n, c, rows) => { const d = el("details"), s = el("summary"), t = el("table"); s.append(el("b", "", n), el("span", "", c)); rows.forEach(r => { const x = t.insertRow(); r.forEach(v => x.insertCell().textContent = v); }); d.append(s, t); return d; };
    out.push(el("h3", "", "Blocked")); const stops = el("div", "ports"); out.push(stops); await blockedList(stops, true);
    if (A.wifi) out.push(el("h3", "", "This Wi-Fi"), item(A.wifi.ok === false ? "Weak protection" : A.wifi.ok ? "Well protected" : "Unknown protection", A.wifi.text, A.wifi.ok === false ? "danger" : ""));
    out.push(el("h3", "", "Ways into this Mac"), A.doors.length ? item(A.doors.join(", ") + (A.doors.length > 1 ? " are open" : " is open"), `Any device on the same network can try to connect${A.firewall === false ? ", and the macOS firewall is off" : ""}. Turn off what you do not use in System Settings, General, Sharing.`, A.firewall === false ? "danger" : "") : el("p", "", "None of the usual remote access services is open, like Screen Sharing or SSH." + (A.openers.length ? ` ${A.openers.length === 1 ? "One other program accepts" : A.openers.length + " other programs accept"} connections, listed under Open ports.` : "")));
    out.push(el("h3", "", "Open ports")); const box = el("div", "ports"); out.push(box); await openPorts(box, true);
    if (A.typing.length) out.push(fold("Programs that can read what you type", `${A.typing.length}`, A.typing.map(x => [x]))), out.push(el("p", "dim", "Shortcut and remote control apps need this. You are told when a new one starts."));
    if (A.keys && A.keys.length) out.push(fold("Keys that may log in over SSH", `${A.keys.length}`, A.keys.map(k => [k.name, k.since ? `since ${day(k.since)}` : "there from the start"]))), out.push(el("p", "dim", (A.ssh ? "SSH is on." : "SSH is off, so they cannot be used right now.") + " You are told at once when a new one appears."));
    A.reads ||= []; if (A.reading != null || A.reads.length) { out.push(el("h3", "", "Who opened saved passwords and cookies")); if (A.reads.length) out.push(fold("Besides the browser itself", `${A.reads.length}`, A.reads.map(r => [r.app, `${r.kind} of ${r.owner}`, `${r.n} time${r.n > 1 ? "s" : ""}`, day(r.last)]))); out.push(el("p", A.reading === false && A.reads.length ? "warn" : "dim", A.reading === false ? "Not watched. Run sudo ./admin/secrets.sh in the Mac Watcher folder to start." : A.reading ? "Watched by Santa. " + (A.reads.length ? "You are told about anything new." : "Nobody but the browsers has opened them so far.") : "Whether Santa still watches could not be checked just now.")); }
    const X = A.breaches; if (X) { out.push(el("h3", "", "Data breaches at sites you use"), el("p", X.stale ? "warn" : "", !X.at ? "The list has not arrived yet." : `${count(X.n)} known breaches compared with ${count(X.sites)} sites your Mac, phone and iPad contacted. The list is from ${when(X.at)}.` + (X.error ? " The last update failed and is tried again every hour." : ""))); if (X.found.length) out.push(fold("Breached at some point", `${X.found.length}`, X.found.map(b => [b.title, b.secret ? "passwords leaked" : "no passwords", b.when]))); out.push(el("p", "dim", "From the public list of Have I Been Pwned. The comparison happens on this Mac. A site on the list only matters if you have an account there.")); }
    out.push(el("h3", "", "This Mac's own protection"), ...[...(A.backup ? [A.backup] : []), ...A.protections].map(p => item(p.name, p.text, p.ok === false ? "danger" : "")));
    if (A.incoming.length) { const w = el("details"), s = el("summary"), t = el("table"); s.append(el("b", "", "Devices that connected to this Mac"), el("span", "", count(new Set(A.incoming.map(i => i.host || i.ip)).size))); A.incoming.forEach(i => { const r = t.insertRow(); [i.host || i.ip, i.app, `${i.n} time${i.n > 1 ? "s" : ""}`, day(i.last)].forEach(x => r.insertCell().textContent = x); }); w.append(s, t); out.push(w); }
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
    const press = (x, what, name = "") => { if (LAST) return el("span"); const j = J[`${what}:${name}`], on = j && ["waiting", "running"].includes(j.state), b = btn(on ? j.state === "waiting" ? "Waiting" : "Working" : x, async () => { b.disabled = true; try { await post("/api/update", { what, name }); } catch { b.textContent = "Did not work. Try again"; b.disabled = false; return; } if (!["open", "latest", "store", "cask"].includes(what)) pane("updates"); else b.disabled = false; }); b.disabled = !!on; return b; };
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
      w.ontoggle = async () => { if (!w.open || body.firstChild) return; body.append(el("p", "", "Loading")); let X; try { X = await get("/api/day?at=" + d.at); } catch { put(body, el("p", "", LAST ? "This day is only on the live page." : "Could not load this day.")); return; }
        const parts = [btn("Replay this day", () => { board(false); if (replay) stop(); start(d.at); })], io = r => `${size(r.o)} sent, ${size(r.i)} received`;
        if (X.found.length) parts.push(table(X.found.map(f => [hm(f.ts), f.why]), "Findings")); parts.push(table(X.apps.map(a => [a.app, io(a)]), "Busiest apps")); if (X.where.length) parts.push(table(X.where.map(c => [country(c.cc), io(c)]), "Where it went"));
        if (X.used.length) parts.push(table(X.used.map(u => [hm(u.first), u.kind === "remote" ? `${u.detail} connected through ${u.app}` : `${u.app} used your ${u.kind}`, u.n > 1 ? `${u.n} times` : ""]), "Camera, microphone, screen and remote control")); if (X.log.length) parts.push(table(X.log.map(l => [hm(l.ts), l.text]), "Log")); put(body, ...parts); };
      all.append(w);
    }
    if (!D.length) all.append(el("div", "empty", "No traffic recorded yet.")); return out;
  },
  async settings() {
    const [r, h, l] = await Promise.all([get("/api/reach"), views.home(), views.block()]), say = el("p", "dim"), card = el("div", "item"), a = el("div"), b = el("div", "acts"), ask = async what => { let x; try { x = await fetch("/api/reach", { method: "POST", headers: { "X-Mac-Watch": "1", "Content-Type": "application/json" }, body: JSON.stringify({ do: what }) }).then(r => r.json()); } catch { x = { error: "Mac Watcher did not reply." }; } if (x.error) { say.textContent = x.error; say.className = "warn"; } return x; };
    const why = { token: "Telegram does not accept the token", blocked: "The bot was blocked, or its chat was deleted", offline: "Telegram cannot be reached right now" }[r.why] || (r.why ? "Telegram refused the last message" : "");
    a.append(el("b", "", r.on ? "Connected" : r.ready ? "Not connected yet" : "Not set up"), el("p", why ? "warn" : "", why || (r.on ? "Urgent findings reach your iPhone through Telegram, as long as this Mac is awake." + (r.last ? ` Last one ${when(r.last)}.` : "") : r.ready ? "Press Connect on your iPhone. Telegram opens: press Start there, and that chat is the only one that ever gets them." : "Make a bot with @BotFather in Telegram and put its token into .env as TELEGRAM_BOT_TOKEN.")), say);
    if (r.on) b.append(btn("Send a test", async () => { if ((await ask("test")).ok) { say.textContent = "Sent. It should be on your iPhone now."; say.className = "ok"; } }), btn("Disconnect", async () => { await ask("off"); pane("settings"); })); else if (r.ready) b.append(btn("Connect", async () => { const x = await ask("connect"); if (!x.link) return; const go = el("a", "go", "Open Telegram"); go.href = x.link; go.target = "_blank"; go.rel = "noopener"; b.replaceChildren(go); say.textContent = "Press it on your iPhone, then Start in Telegram. The link works for half an hour."; let n = 0; const t = setInterval(async () => { if (tab !== "settings" || ++n > 360) return clearInterval(t); try { if ((await get("/api/reach")).on) { clearInterval(t); pane("settings"); } } catch { } }, 5000); }, "primary"));
    card.append(a, b); return [...await lastView(), el("h3", "", "Urgent alerts on your iPhone"), el("p", "", "The message only says how many urgent findings there are. No app, site or name leaves this Mac."), card, el("h3", "", "Home city"), ...h, el("h3", "", "Malware lists"), ...l];
  },
  async block() {
    const L = await get("/api/lists"), snitch = L.wall === "Little Snitch", out = [el("p", "", `Every address this Mac contacts is compared with these lists on this Mac: ${L.checked} addresses checked, ${L.hits} matched. Mac Watcher flags matches. ` + (snitch ? "Little Snitch does the blocking once you add the same lists there, and it keeps them updated by itself." : "A firewall does the blocking, and LuLu is a free one."))];
    const all = el("details"), head = el("summary"), T = el("table"); all.open = true; head.append(el("b", "", `${L.feeds.length} lists`), el("span", "", `${count(L.feeds.reduce((s, f) => s + f.entries, 0))} entries`)); all.append(head, T); all.classList.add("lists"); out.push(all);
    L.feeds.forEach(f => { const r = T.insertRow(), c = r.insertCell(), old = el("p", f.stale || f.error ? "warn" : "dim", `${f.what}${f.sure ? "" : ", for review only, never blocked"}` + (f.own ? `, last updated by its maker ${when(f.own)}` : f.updated ? `, fetched ${when(f.updated)}` : "") + (f.stale ? ". Its maker has stopped adding to it, so it hardly protects any more" : "") + (f.error ? `. Last update failed: ${f.error}` : "")); c.append(el("b", "", f.name), old); r.insertCell().textContent = f.entries === 1 ? "1 entry" : `${count(f.entries)} entries`; });
    out.push(el("h3", "", "Block automatically" + (L.wall ? ` in ${L.wall}` : "")));
    if (snitch) out.push(el("p", "", "In Little Snitch's sidebar, choose Add Blocklists, then Enter Blocklist URL, and paste each address. You only do this once. In the Spamhaus list, turn off the entry \u201cdomain www.spamhaus.org\u201d: Little Snitch takes the list\u2019s own address for a bad site, and then neither it nor Mac Watcher can update the list."), el("p", "dim", "Do not add FireHOL from its built-in choice. It also blocks home networks and Tailscale."));
    else {
      const o = el("ol"), step = (...x) => { const l = el("li"); l.append(...x); o.append(l); }, go = el("a", "", "objective-see.org"); go.href = "https://objective-see.org/products/lulu.html"; go.target = "_blank"; go.rel = "noopener";
      if (!L.wall) step("Install LuLu, a free open source firewall, from ", go, ".");
      step("Open LuLu's settings and choose Lists. Tick Block List, paste the address below and press Return. LuLu loads the list again every day."); step("LuLu asks about every new connection. Rather not? Turn on Passive Mode under Mode and choose to allow. The list keeps blocking.");
      out.push(o, el("p", "dim", "LuLu takes one list. This is the one from URLhaus: sites and addresses that spread malware right now."));
    }
    for (const u of snitch ? ["https://malware-filter.gitlab.io/malware-filter/urlhaus-filter-hosts-online.txt", "https://www.spamhaus.org/drop/drop.txt"] : ["https://malware-filter.gitlab.io/malware-filter/urlhaus-filter-domains-online.txt"]) { const d = el("div", "item"), a = el("div"); a.append(el("code", "", u)); const b = btn("Copy", async () => { await navigator.clipboard.writeText(u); b.textContent = "Copied"; setTimeout(() => b.textContent = "Copy", 1500); }); d.append(a, b); out.push(d); }
    return out;
  },
  async home() {
    const i = el("input"), r = el("div"); i.placeholder = "Type your city"; i.setAttribute("aria-label", "Your city"); let n = 0;
    i.oninput = async () => { const me = ++n, c = i.value.trim().length > 2 ? await get("/api/cities?q=" + encodeURIComponent(i.value)) : []; if (me === n) put(r, ...c.map(x => { const d = el("div", "item"), a = el("div"); a.append(el("b", "", x.label), el("p", "", [x.region, country(x.cc)].filter(Boolean).join(", "))); d.append(a, btn("Use this", async () => { await post("/api/home", x); await refresh(); globe.face(S.home); pane("settings"); })); return d; })); };
    r.style.marginTop = "14px"; const auto = btn("Follow this Mac instead", async () => { await post("/api/home", { auto: true }); setTimeout(async () => { await refresh(); globe.face(S.home); pane("settings"); }, 3500); });
    return [el("p", "", S.home.approx ? "Your location is not known yet. Allow location for Mac Watch in System Settings, or pick your city here." : S.home.fixed ? `Fixed to ${S.home.label}, picked by hand.` : `Following this Mac. You are in ${S.home.label}. To pin a different city, pick it here.`), i, ...(S.home.fixed ? [" ", auto] : []), r];
  }
};
if (location.hash === "#review") board(true, "review"); addEventListener("hashchange", () => location.hash === "#review" && board(true, "review"));
