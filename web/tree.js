// The tree that takes the globe's place: one light on the left, thin lines to the right, the same colours as on the globe.
const NS = "http://www.w3.org/2000/svg", make = (t, c) => { const e = document.createElement(t); if (c) e.className = c; return e; };
const line = c => { const p = document.createElementNS(NS, "path"); p.setAttribute("class", c); p.setAttribute("pathLength", "100"); return p; };

export class Tree {
  // on.open(node) for a click, on.tip(node, x, y) while pointing at one, on.tip(null) after
  constructor(box, on) { this.box = box; this.on = on; this.svg = document.createElementNS(NS, "svg"); this.svg.setAttribute("aria-hidden", "true"); box.append(this.svg); let due = 0; box.addEventListener("scroll", () => { this.on.tip(null); if (!due) due = requestAnimationFrame(() => { due = 0; this.follow(); this.on.scroll && this.on.scroll(); }); }, { passive: true }); this.N = new Map(); this.rank = new Map(); this.still = matchMedia("(prefers-reduced-motion: reduce)").matches; }

  // How many rows fit, so the data can be cut to size before it is drawn.
  static rows(area) { return Math.max(4, Math.floor(area.h / 27)); }

  // Whoever was there keeps its place, so nothing jumps while you read. Newcomers join below.
  keep(kids) { const r = this.rank; return [...kids].sort((a, b) => (r.get(a.id) ?? 1e6) - (r.get(b.id) ?? 1e6)); }

  // What does not fit is reached by scrolling, the way the browser does it. The first light stays in the middle of what you see.
  get end() { return this.box.scrollHeight - this.box.scrollTop - this.box.clientHeight; }
  inView() { const a = this.box.scrollTop - 40, z = a + this.box.clientHeight + 80; return [...this.N.values()].filter(q => q.y > a && q.y < z).map(q => q.n); }
  follow() { const r = this.N.get(this.root); if (!r || !this.tall) return; r.y = this.box.scrollTop + this.box.clientHeight / 2; r.el.style.top = r.y + "px"; for (const k of r.n.kids || []) this.join(k.q); }

  draw(root, area, fresh) {
    const PAD = 18, B = this.box.style; B.left = area.x - PAD + "px"; B.top = area.y - PAD + "px"; B.width = area.w + 2 * PAD + "px"; B.height = area.h + 2 * PAD + "px"; area = { x: PAD, y: PAD, w: area.w, h: area.h };
    if (fresh || this.root !== root.id) { fresh = true; this.box.scrollTop = 0; this.N.forEach(n => { n.el.remove(); n.link && n.link.remove(); n.beam && n.beam.remove(); (n.beads || []).forEach(b => b.remove()); }); this.N.clear(); this.rank.clear(); this.root = root.id; }
    const deep = n => n.kids && n.kids.length ? 1 + Math.max(...n.kids.map(deep)) : 0, D = deep(root), X = (D > 1 ? [0, .25, .53] : [0, .36]).map(k => area.x + k * area.w), leaves = [], seen = new Set();
    const walk = (n, d, up) => { n.d = d; n.up = up; if (!n.kids || !n.kids.length) { n.leaf = true; n.d = d === 0 ? 0 : n.next != null ? d : D; leaves.push(n); } else n.kids.forEach(k => walk(k, d + 1, n)); }; walk(root, 0, null);
    let gap = 0; leaves.forEach((n, i) => { if (i && n.up !== leaves[i - 1].up) gap += 10; n.row = i; n.gap = gap; });
    const fit = (area.h - gap) / leaves.length, step = fit < 24 ? 30 : Math.min(34, fit), full = gap + step * leaves.length; this.tall = full > area.h + 1; const top = area.y + (this.tall ? 0 : (area.h - full) / 2); this.svg.style.height = (this.tall ? full : area.h) + 2 * PAD + "px"; this.box.classList.toggle("tall", this.tall); leaves.forEach(n => n.y = top + n.gap + (n.row + .5) * step);
    const high = n => n.leaf ? n.y : n.y = n.kids.map(high).reduce((a, b) => a + b, 0) / n.kids.length; high(root); if (this.tall) root.y = this.box.scrollTop + this.box.clientHeight / 2;
    const most = Math.max(1, ...leaves.map(n => n.n || 0)); let order = 0;
    const place = n => {
      let q = this.N.get(n.id); seen.add(n.id);
      if (!q) {
        const el = make("button"), i = make("i"), t = make("span", "t"); el.append(i, t); q = { el, t }; if (n.leaf) { q.m = make("span", "m"); q.s = make("span", "s"); el.append(q.m, q.s); } else { q.s = make("small"); t.append(make("b"), q.s); }
        el.onclick = () => this.on.open(q.n); const point = e => { this.path(q.n); this.on.tip(q.n, e.clientX ?? 0, e.clientY ?? 0); }, off = () => { this.path(null); this.on.tip(null); };
        el.onpointerenter = el.onpointermove = e => e.pointerType !== "touch" && point(e); el.onpointerleave = off; el.onfocus = () => { if (!el.matches(":focus-visible")) return; const r = el.getBoundingClientRect(); point({ clientX: r.left + 20, clientY: r.bottom }); }; el.onblur = off;
        if (n.up) { q.link = line("l"); q.beam = line("p"); this.svg.append(q.link, q.beam); } this.box.append(el); this.N.set(n.id, q); q.fresh = true; if (!this.rank.has(n.id)) this.rank.set(n.id, this.rank.size);
      }
      q.n = n; n.q = q; const c = `node ${n.up ? n.leaf ? "leaf" : "mid" : "root"} ${n.tone || ""}`, x = X[n.d] ?? X[X.length - 1]; if (q.el.className !== c) q.el.className = c;
      const text = (e, v) => { if (e.textContent !== v) e.textContent = v; }; if (n.leaf && n.up) { text(q.t, n.name); text(q.m, n.meta || ""); text(q.s, n.size || ""); q.el.style.width = area.x + area.w - x + "px"; } else { text(q.t.firstChild, n.name); text(q.s, n.size || ""); q.el.style.maxWidth = (X[n.d + 1] ?? area.x + area.w) - x - 46 + "px"; }
      q.el.style.left = x + "px"; q.el.style.top = n.y + "px"; q.x = x; q.y = n.y; q.at = order++; (n.kids || []).forEach(place);
    }; place(root);
    this.N.forEach((q, id) => { if (!seen.has(id)) { q.el.remove(); q.link && q.link.remove(); q.beam && q.beam.remove(); (q.beads || []).forEach(b => b.remove()); this.N.delete(id); } });
    for (const q of this.N.values()) if (q.m) { q.m.style.visibility = ""; }
    const cut = [...this.N.values()].filter(q => q.m && q.m.scrollWidth > q.m.clientWidth + 1); cut.forEach(q => q.m.style.visibility = "hidden");      // half a word says nothing, and the note shows it in full
    [...this.N.values()].map(q => [q, q.n.leaf ? 0 : q.el.offsetWidth]).forEach(([q, w]) => q.wide = w); this.most = most;      // read once, after everything is in place
    this.N.forEach(q => this.join(q));
    if (!this.still) this.N.forEach(q => { if (!q.fresh) return; const wait = fresh ? q.n.d * 170 + q.at * 9 : 0; q.el.animate([{ opacity: 0, translate: "-10px 0" }, { opacity: 1, translate: "0 0" }], { duration: 420, delay: wait, easing: "cubic-bezier(.2,.7,.2,1)", fill: "backwards" });
      if (q.link) q.link.animate([{ strokeDasharray: "0 100" }, { strokeDasharray: "100 100" }], { duration: 620, delay: Math.max(0, wait - 170), easing: "cubic-bezier(.3,.6,.2,1)", fill: "backwards" }); (q.beads || []).forEach((b, i) => b.animate([{ opacity: 0 }, { opacity: 1 }], { duration: 300, delay: wait + 160 + i * 70, fill: "backwards" })); });
    this.N.forEach(q => q.fresh = false);
  }

  // The line from a light to the one before it.
  join(q) {
      if (!q.link) return; const most = this.most, u = q.n.up.q, a = u.x + u.wide + 12, b = q.x - 9, m = a + (b - a) * .5, d = `M${a.toFixed(1)} ${u.y.toFixed(1)}C${m.toFixed(1)} ${u.y.toFixed(1)} ${m.toFixed(1)} ${q.y.toFixed(1)} ${b.toFixed(1)} ${q.y.toFixed(1)}`;
      const via = q.n.via || [], key = d + via.length; if (q.key !== key) { q.key = key; (q.beads || []).forEach(b => b.remove()); q.beads = []; q.link.setAttribute("d", d); if (via.length) { const L = q.link.getTotalLength(); via.forEach((_, i) => { const p = q.link.getPointAtLength(L * (.12 + .8 * (i + 1) / (via.length + 1))), c = document.createElementNS(NS, "circle"); c.setAttribute("cx", p.x); c.setAttribute("cy", p.y); c.setAttribute("r", 2.4); c.setAttribute("class", "bead"); this.svg.append(c); q.beads.push(c); }); } }      // one bead for each program in between
      if (q.d !== d) { q.d = d; q.link.setAttribute("d", d); q.beam.setAttribute("d", d); } const c = `l ${q.n.tone || ""}`; if (q.link.getAttribute("class") !== c) q.link.setAttribute("class", c); q.link.style.strokeWidth = (.8 + 2.6 * Math.sqrt((q.n.n || 0) / most)).toFixed(2);
  }

  // Everything between the first light and this one stays bright, the rest steps back.
  path(n) { this.box.classList.toggle("on", !!n); this.box.querySelectorAll(".hi").forEach(e => e.classList.remove("hi")); const lit = k => { k.q.el.classList.add("hi"); k.q.link && k.q.link.classList.add("hi"); (k.q.beads || []).forEach(b => b.classList.add("hi")); }; if (!n) return; for (let k = n; k; k = k.up) lit(k); const down = k => (k.kids || []).forEach(c => { lit(c); down(c); }); down(n); }

  // A spark along the branches for traffic that happens right now: out to the site when sending, back when receiving.
  // Each one makes the browser paint, so branches out of sight get none, and left alone the ordinary ones come in turn and move in fewer steps.
  spark(id, out = true, bad = false, amber = false) {
    if (this.still || !this.N.has(id)) return; const y = this.N.get(id).y, now = performance.now(), calm = this.on.calm && this.on.calm(); if (y < this.box.scrollTop - 20 || y > this.box.scrollTop + this.box.clientHeight + 20) return;
    if (calm && !bad && !amber) { if (now < (this.turn || 0)) return; this.turn = now + 1600; } const way = []; for (let k = this.N.get(id).n; k && k.up; k = k.up) way.unshift(k); if (!out) way.reverse();
    way.forEach((k, i) => { const b = k.q.beam; if (b.busy > performance.now()) return; b.busy = performance.now() + 500; b.classList.toggle("bad", bad); b.classList.toggle("amber", amber); b.animate([{ opacity: 0, strokeDashoffset: out ? 8 : -100 }, { opacity: 1, offset: .15 }, { opacity: 1, offset: .85 }, { opacity: 0, strokeDashoffset: out ? -100 : 8 }], { duration: 760, delay: i * 520, easing: calm ? "steps(18)" : "linear" }); });
  }
}
