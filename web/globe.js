// Hand written WebGL2: one draw call each for land, streaks, rings. No libraries, nothing loaded from the internet.
const D = Math.PI / 180;
export const vec = (lat, lon, r = 1) => [r * Math.cos(lat * D) * Math.sin(lon * D), r * Math.sin(lat * D), r * Math.cos(lat * D) * Math.cos(lon * D)];
const dot = (a, b) => a[0] * b[0] + a[1] * b[1] + a[2] * b[2];
const GREEN = [.36, 1, .6], AMBER = [1, .64, .16], RED = [1, .33, .28], WHITE = [1, 1, 1], DIST = 3.6, FOV = 0.62, POWER = new Map([[GREEN, .22], [AMBER, .75], [RED, 1]]);

const HEAD = `#version 300 es
precision highp float;
uniform mat3 uRot; uniform vec2 uScale; uniform float uDist, uTime, uPx;
vec4 project(vec3 v){ return vec4(v.xy*uScale, (uDist-v.z)*1.02-.4, uDist-v.z); }
`;
const FRAG = `#version 300 es
precision highp float; out vec4 o;
`;
const SPHERE = [HEAD + `in vec2 p; out vec2 q; void main(){ q=p; gl_Position=vec4(p,0.,1.); }`, FRAG + `
in vec2 q; uniform vec2 uScale; uniform float uShell; uniform float uDist, uWake;
void main(){
  vec3 rd=normalize(vec3(q/uScale,-1.)), ro=vec3(0,0,uDist);
  float b=dot(ro,rd), c=dot(ro,ro)-1., h=b*b-c; float near=length(ro-rd*b);      // closest approach to the centre
  vec3 col=vec3(0);
  vec3 L=normalize(vec3(.55,.35,.6));
  if(h>0.){ vec3 n=ro+rd*(-b-sqrt(h)); float rim=pow(1.-max(dot(n,-rd),0.),3.2), day=.5+.5*dot(n,L);
    col=vec3(.006,.022,.015)+vec3(.012,.05,.032)*day+vec3(.10,.62,.36)*rim*(.35+.95*day);
  }
  else { vec3 n=normalize(ro-rd*b); float day=.5+.5*dot(n,L), d=near-1.;
    col=vec3(.10,.62,.36)*(exp(-d*15.)*.62+exp(-d*4.2)*.16)*(.3+.95*day); }
  col+=vec3(.16,.42,.28)*smoothstep(.0035,.0,abs(near-uShell))*.55;                       // the thin outer shell
  col*=.66+.34*uWake;                                                              // bare: a little darker, until there is something to show
  float g=fract(sin(dot(gl_FragCoord.xy,vec2(12.9898,78.233)))*43758.5453);        // dither: no visible bands
  o=vec4(col+(g-.5)/255.,1.);
}`];
// Every 8 seconds a white light passes over the land from west to east: a sharp front along one line of longitude and a fading tail.
const DOTS = [HEAD + `in vec3 p; in float s; in float tint; uniform float uSweep, uWake; uniform vec3 uHome; out float a; out vec3 c; void main(){ vec3 v=uRot*p; gl_Position=project(v);
  float f=dot(v,normalize(vec3(0,0,uDist)-v)); a=smoothstep(.0,.35,f)*(.42+.58*(.5+.5*dot(v,normalize(vec3(.55,.35,.6)))));
  a*=.8+.2*sin(uTime*.7+s*40.); c=tint<0.?mix(vec3(.56,.93,.73),vec3(1.,.36,.33),-tint):mix(vec3(.50,.86,.66),vec3(.72,1.,.84),tint); a*=1.+.35*abs(tint); gl_PointSize=uPx*(.55+.45*f)*(1.+.14*abs(tint)); if(f<=0.) gl_Position=vec4(2,2,2,1);
  if(uSweep>=0.){ float b=mod(uSweep-atan(p.x,p.z),6.2831853), w=smoothstep(0.,.03,b)*exp(-b*2.4); c=mix(c,vec3(1.),w); a=mix(a,max(a,smoothstep(0.,.3,f)),w)*(1.+.5*w); gl_PointSize*=1.+.3*w; }
  if(uWake<1.){ float d=acos(clamp(dot(p,uHome),-1.,1.))/3.1416, x=uWake*1.25-d, on=smoothstep(0.,.10,x), edge=on*exp(-max(x,0.)*11.)*step(.0001,uWake); c=mix(vec3(.60,.70,.65),c,on); a*=mix(.80,1.,on)+edge*.9; c=mix(c,vec3(.80,1.,.90),edge*.8); gl_PointSize*=1.+.35*edge; } }`, FRAG + `
in float a; in vec3 c; void main(){ float d=length(gl_PointCoord-.5); o=vec4(c*a*smoothstep(.5,.28,d),0.); }`];
// A streak is a ribbon along the great circle, lifted off the surface, with a moving head and a dotted tail.
const ARC = [HEAD + `in vec2 g; in vec3 A,B; in vec4 c; in vec4 k; out vec2 q; out vec4 col; out vec3 w; out float len;
uniform float uAspect;
vec3 a,b;
vec3 at(float t){ float an=max(acos(clamp(dot(a,b),-1.,1.)),1e-4); vec3 v=(sin((1.-t)*an)*a+sin(t*an)*b)/sin(an);
  return uRot*(normalize(v)*(mix(length(A),length(B),t)*1.002+k.z*4.*t*(1.-t))); }
void main(){ a=normalize(A); b=normalize(B); float t=g.x; vec3 v=at(t), n=at(min(t+.01,1.)), m=at(max(t-.01,0.));
  vec4 P=project(v), N=project(n), M=project(m); vec2 d=(N.xy/N.w-M.xy/M.w)*vec2(uAspect,1.); d=length(d)>1e-6?normalize(d):vec2(1,0);
  P.xy+=vec2(-d.y/uAspect,d.x)*g.y*k.w*P.w; gl_Position=P; w=v; col=c; len=max(acos(clamp(dot(a,b),-1.,1.)),.05);
  q=vec2(t-(uTime-k.x)/k.y*1.45,g.y); }`, FRAG + `
in vec2 q; in vec4 col; in vec3 w; in float len; uniform float uDist; 
void main(){ float back=-q.x; if(back<-.03||back>.45) discard;
  vec3 e=vec3(0,0,uDist), d=normalize(w-e); float b=dot(-e,d); vec3 n=e+d*b; if(dot(n,n)<1.&&distance(w,e)>b) discard;      // behind the globe
  float tail=step(0.,back)*pow(1.-max(back,0.)/.45,1.5), y=abs(q.y), bead=smoothstep(.5,.2,abs(fract(back*len*30.)-.5));
  float core=1.35*smoothstep(.34,.12,y)*mix(bead,1.,smoothstep(.02,.0,back)), glow=exp(-y*y*6.)*.30*smoothstep(1.,.75,y), head=exp(-back*back*3600.*len*len)*exp(-y*y*5.)*1.5;
  o=vec4((col.rgb*(core*tail+glow*tail*tail)+mix(col.rgb,vec3(1),col.g<.5?.3:.75)*head)*col.a,0.); }`];
// Rings: city markers, landing ripples and soft lights. They lie flat on the surface or face the viewer.
const RING = [HEAD + `in vec2 g; in vec3 a; in vec4 c; in vec4 k; out vec2 q; out vec4 col; flat out float kind; uniform float uAspect;
void main(){ q=g; col=c; kind=k.w; float age=k.y>0.?(uTime-k.x)/k.y:0.; if(age<0.||age>1.){ gl_Position=vec4(2,2,2,1); return; }
  float r=k.z; if(kind==1.){ float e=1.-pow(1.-age,3.); r*=e; col.a*=1.-age; }
  if(kind<2.){ vec3 n=normalize(a), u=normalize(cross(abs(n.y)>.99?vec3(1,0,0):vec3(0,1,0),n)), v=cross(n,u);
    vec3 P=uRot*(n*1.004+(u*g.x+v*g.y)*r); vec3 N=uRot*n; col.a*=smoothstep(0.,.22,dot(N,normalize(vec3(0,0,uDist)-P))); gl_Position=project(P); }
  else { vec3 P=a; gl_Position=project(P); gl_Position.xy+=g*r*vec2(1./uAspect,1.)*gl_Position.w; } }`, FRAG + `
in vec2 q; in vec4 col; flat in float kind; void main(){ float d=length(q), v;
  if(kind<1.) v=smoothstep(.13,.0,abs(d-.74))+smoothstep(.26,.14,d); else if(kind<2.) v=smoothstep(.16,.0,abs(d-.82)); else v=exp(-d*d*9.)*.75*smoothstep(1.,.7,d)+smoothstep(.16,.09,d);
  o=vec4(col.rgb*v*col.a,0.); }`];
const ORBIT = [HEAD + `in float t; uniform float uWake; uniform vec3 uU,uV; out float a; void main(){ vec3 v=uU*cos(t)+uV*sin(t); gl_Position=project(v); vec3 e=vec3(0,0,uDist), d=normalize(v-e); float b=dot(-e,d); vec3 n=e+d*b;
  a=((dot(n,n)<1.&&distance(v,e)>b)?0.:.10+.10*(v.z/2.))*uWake; }`, FRAG + `in float a; void main(){ o=vec4(vec3(.45,.9,.65)*a,0.); }`];

// Shield: a triangle mesh over the globe that lights up around each impact and fades outwards.
const MESH = [HEAD + `in vec3 p; uniform vec4 uHit[8]; uniform vec4 uCol[8]; out vec3 c; void main(){ vec3 v=uRot*p*1.012; gl_Position=project(v); c=vec3(0);
  float f=smoothstep(0.,.3,dot(uRot*p,normalize(vec3(0,0,uDist)-v)));
  for(int i=0;i<8;i++){ float age=(uTime-uHit[i].w); if(age<0.||age>uCol[i].w) continue; float k=age/uCol[i].w, d=acos(clamp(dot(p,uHit[i].xyz),-1.,1.));
    c+=uCol[i].rgb*(exp(-d*d*20.)*pow(1.-k,1.6)+exp(-pow((d-k*.62)*13.,2.))*.7*(1.-k)*smoothstep(.62,.1,d)); } c*=f; }`, FRAG + `in vec3 c; void main(){ vec3 k=c*2.1; o=vec4(k/max(1.,max(k.r,max(k.g,k.b))*1.1),0.); }`];
const BEAM = [HEAD + `in vec2 g; uniform vec3 uFrom,uTo; uniform float uA; out float t; out vec3 w; void main(){ vec3 n=normalize(uTo), u=normalize(cross(abs(n.y)>.99?vec3(1,0,0):vec3(0,1,0),n)), q=cross(n,u);
  vec3 r=n*1.004+(u*cos(g.x)+q*sin(g.x))*.085; w=mix(uFrom,r,g.y); t=g.y; gl_Position=project(w); }`, FRAG + `in float t; in vec3 w; uniform float uA,uTime,uDist; uniform vec3 uC; void main(){ vec3 e=vec3(0,0,uDist), d=normalize(w-e); float b=dot(-e,d); vec3 n=e+d*b; if(dot(n,n)<1.&&distance(w,e)>b) discard;
  float s=.55+.45*smoothstep(.35,.65,abs(fract(t*9.-uTime*.9)-.5)*2.); o=vec4(uC*uA*s*(.05+.17*pow(1.-t,1.5)),0.); }`];
function mesh(n) {      // icosahedron, each face split n times, returned as line pairs
  const g = (1 + Math.sqrt(5)) / 2, V = [[-1, g, 0], [1, g, 0], [-1, -g, 0], [1, -g, 0], [0, -1, g], [0, 1, g], [0, -1, -g], [0, 1, -g], [g, 0, -1], [g, 0, 1], [-g, 0, -1], [-g, 0, 1]],
    F = [[0, 11, 5], [0, 5, 1], [0, 1, 7], [0, 7, 10], [0, 10, 11], [1, 5, 9], [5, 11, 4], [11, 10, 2], [10, 7, 6], [7, 1, 8], [3, 9, 4], [3, 4, 2], [3, 2, 6], [3, 6, 8], [3, 8, 9], [4, 9, 5], [2, 4, 11], [6, 2, 10], [8, 6, 7], [9, 8, 1]], out = [], seen = new Set();
  for (const f of F) { const [A, B, C] = f.map(i => V[i]), P = (i, j) => { const v = [0, 1, 2].map(k => A[k] + (B[k] - A[k]) * i / n + (C[k] - A[k]) * j / n), l = Math.hypot(...v); return v.map(x => x / l); };
    const line = (p, q) => { const k = [p, q].map(v => v.map(x => x.toFixed(3)).join()).sort().join("|"); if (!seen.has(k)) { seen.add(k); out.push(...p, ...q); } };
    for (let i = 0; i < n; i++) for (let j = 0; j < n - i; j++) { const a = P(i, j), b = P(i + 1, j), c = P(i, j + 1); line(a, b); line(b, c); line(c, a); } }
  return new Float32Array(out);
}

export class Globe {
  constructor(canvas) {
    this.c = canvas; const gl = this.gl = canvas.getContext("webgl2", { antialias: true, alpha: false, powerPreference: "high-performance" });
    if (!gl) throw new Error("This browser has no WebGL2");
    canvas.addEventListener("webglcontextlost", e => e.preventDefault()); canvas.addEventListener("webglcontextrestored", () => location.reload());
    this.home = { lat: 20, lon: 0 }; this.lon = 0; this.lat = 18; this.vx = 0; this.vy = 0; this.zoom = 1; this.zoomTo = 1;
    this.wake = 1; this.bare = false; this.spin = this.vs = 0; this.arcs = []; this.rings = []; this.sats = []; this.crew = []; this.t0 = performance.now(); this.frames = []; this.dirty = true;
    this.still = matchMedia("(prefers-reduced-motion: reduce)").matches;
    this.P = Object.fromEntries(Object.entries({ SPHERE, DOTS, ARC, RING, ORBIT, MESH, BEAM }).map(([k, s]) => [k, this.program(...s)]));
    this.quad = this.buffer(new Float32Array([-1, -1, 1, -1, -1, 1, 1, 1]));
    const N = 72, r = []; for (let i = 0; i <= N; i++) r.push(i / N, -1, i / N, 1); this.ribbon = this.buffer(new Float32Array(r)); this.ribbonN = r.length / 2;
    const o = []; for (let i = 0; i <= 200; i++) o.push(i / 200 * 2 * Math.PI); this.orb = this.buffer(new Float32Array(o));
    const M = mesh(14); this.net = this.buffer(M); this.netN = M.length / 3; this.hits = [];
    const Q = []; for (let i = 0; i <= 40; i++) { const a = i / 40 * 2 * Math.PI; Q.push(a, 0, a, 1); } this.cone = this.buffer(new Float32Array(Q));
    this.ai = this.buffer(null); this.ri = this.buffer(null); this.max = 420; this.aData = new Float32Array(this.max * 14); this.rData = new Float32Array(600 * 11);
    this.input(); new ResizeObserver(() => this.size()).observe(canvas); this.size(); this.zoom = this.zoomTo = this.rest = this.resting();
    this.onframe = () => {}; // 60 pictures a second look the same as 120 here and need half the power. Left alone for 20 seconds, or in a window you are not using, 30 are enough: this is what a battery notices most.
    this.moved = performance.now(); this.pictures = 0; for (const e of ["pointerdown", "pointermove", "wheel", "keydown", "focus"]) addEventListener(e, () => this.moved = performance.now(), { passive: true, capture: true });
    let last = 0; const loop = n => {
      const calm = !this.busy && (performance.now() - this.moved > 20000 || !document.hasFocus() && !this.tight), wait = this.off || !this.w || !this.h ? 120 : calm ? 20 : 0;          // the tree or the board is shown: nearly asleep
      wait ? setTimeout(() => requestAnimationFrame(loop), wait) : requestAnimationFrame(loop);          // a timer, so the screen is not woken for pictures that are skipped
      if (n - last < (calm ? 24 : 15)) return; last = n; this.pictures++; this.draw(n);
    }; requestAnimationFrame(loop);
  }
  // The size the globe opens at. On a wide screen it stays clear of the panels; upright screens and phones have their own fit.
  resting() { return this.tight || this.w <= this.h ? 1 : this.low ? .56 : .7; }
  now() { return (performance.now() - this.t0) / 1000; }
  buffer(d) { const g = this.gl, b = g.createBuffer(); g.bindBuffer(g.ARRAY_BUFFER, b); if (d) g.bufferData(g.ARRAY_BUFFER, d, g.STATIC_DRAW); return b; }
  program(v, f) {
    const g = this.gl, p = g.createProgram();
    for (const [t, s] of [[g.VERTEX_SHADER, v], [g.FRAGMENT_SHADER, f]]) { const h = g.createShader(t); g.shaderSource(h, s); g.compileShader(h); if (!g.getShaderParameter(h, g.COMPILE_STATUS)) throw new Error(g.getShaderInfoLog(h)); g.attachShader(p, h); }
    g.linkProgram(p); if (!g.getProgramParameter(p, g.LINK_STATUS)) throw new Error(g.getProgramInfoLog(p));
    const u = {}; for (let i = 0; i < g.getProgramParameter(p, g.ACTIVE_UNIFORMS); i++) { const n = g.getActiveUniform(p, i).name; u[n] = g.getUniformLocation(p, n); }
    return { p, u, a: n => g.getAttribLocation(p, n) };
  }
  async land(url) {
    const load = async (u, how) => { for (;;) { try { const r = await fetch(u); if (r.ok) return await r[how](); } catch { } await new Promise(z => setTimeout(z, 3000)); } };      // a Mac that is busy after login may not answer the first time
    const d = new Int16Array(await load(url, "arrayBuffer")), out = new Float32Array(d.length * 2);
    for (let i = 0; i < d.length / 2; i++) { out.set(vec(d[2 * i + 1] / 100, d[2 * i] / 100), i * 4); out[i * 4 + 3] = (i * .618) % 1; }
    this.cc = (await load(url.replace(".bin", ".txt"), "text")).match(/../g); this.tints = new Float32Array(d.length / 2); this.goalTint = new Float32Array(d.length / 2); this.tb = this.buffer(this.tints); this.tint(this.want || {});
    this.dots = this.buffer(out); this.dotN = d.length / 2;
  }
  // Country colours: above 0 is active, below 0 is blocked or malware. They ease in and out.
  tint(want) { this.want = want; if (this.cc) { this.cc.forEach((c, i) => this.goalTint[i] = want[c] || 0); this.tinting = 1.2; } }
  // Every signal lights the shield in its own colour where it lands. Amber and red take the place of a green one when all eight are in use, and one place pulses instead of flickering.
  hit(p, color, at = this.now(), power = 1) {
    const v = vec(p.lat, p.lon), loud = color === AMBER || color === RED; if (loud && this.hits.some(h => h.kind === color && Math.abs(h.t - at) < 1 && dot(h.v, v) > .999)) return;
    if (this.hits.length >= 8) { const i = this.hits.findIndex(h => !h.loud); if (i >= 0) this.hits.splice(i, 1); else if (loud) this.hits.shift(); else return; }
    this.hits.push({ v, c: color.map(x => x * power), t: at, life: loud ? 1.9 : 1.5, kind: color, loud });
  }
  size() { const r = Math.min(devicePixelRatio || 1, 2), w = this.c.clientWidth, h = this.c.clientHeight; this.w = w; this.h = h; this.dpr = r; this.c.width = Math.round(w * r); this.c.height = Math.round(h * r); }
  // On an upright screen the globe takes the free space between the panels above and below it.
  frame(top, bottom) {
    if (this.w > this.h || bottom - top < 200) { this.fit = this.shift = 0; return; }
    const room = Math.min(this.w * .5 - 8, (bottom - top) / 2) / (this.tight ? 1.15 : 1.24); this.shift = (top + bottom) / 2 - this.h / 2;
    this.fit = room / (this.h / 2 * .86 / Math.tan(FOV / 2) / Math.sqrt(DIST * DIST - 1));
  }
  // Same maths as the shaders, so labels sit exactly on their dots.
  // How far a point is from the ring, and at which angle of it. near: only look around this angle, so the front never jumps to the back.
  onring(x, y, near) {
    if (!this.ring) return null; const { U, V } = this.ring; let best = null; const from = near == null ? 0 : near - .7, n = near == null ? 120 : 70, step = near == null ? Math.PI * 2 / n : 1.4 / n;
    for (let i = 0; i <= n; i++) { const a = from + i * step, p = [0, 1, 2].map(j => U[j] * Math.cos(a) + V[j] * Math.sin(a)); if (near == null && this.hidden(p)) continue; const [q, r] = this.screen(p), d = Math.hypot(q - x, r - y); if (!best || d < best[0]) best = [d, a]; }
    return best;
  }
  rot(v) { const m = this.m; return [m[0] * v[0] + m[3] * v[1] + m[6] * v[2], m[1] * v[0] + m[4] * v[1] + m[7] * v[2], m[2] * v[0] + m[5] * v[1] + m[8] * v[2]]; }
  screen(v) { const w = DIST - v[2]; return [(v[0] * this.sx / w * .5 + .5) * this.w, (.5 - v[1] * this.sy / w * .5) * this.h + (this.shift || 0)]; }
  facing(v) { const e = [-v[0], -v[1], DIST - v[2]], l = Math.hypot(...e); return dot(v, e) / l; }
  hidden(v) { const d = [v[0], v[1], v[2] - DIST], l = Math.hypot(...d), u = d.map(x => x / l), b = DIST * -u[2], n = [u[0] * b, u[1] * b, DIST + u[2] * b]; return dot(n, n) < 1 && l > b; }
  pick(x, y) {
    const X = (x / this.w * 2 - 1) / this.sx, Y = (1 - (y - (this.shift || 0)) / this.h * 2) / this.sy, l = Math.hypot(X, Y, 1), d = [X / l, Y / l, -1 / l], b = DIST * d[2], h = b * b - DIST * DIST + 1; if (h < 0) return null;
    const t = -b - Math.sqrt(h), p = [d[0] * t, d[1] * t, DIST + d[2] * t], m = this.m, v = [m[0] * p[0] + m[1] * p[1] + m[2] * p[2], m[3] * p[0] + m[4] * p[1] + m[5] * p[2], m[6] * p[0] + m[7] * p[1] + m[8] * p[2]];
    return { lat: Math.asin(Math.max(-1, Math.min(1, v[1]))) / D, lon: Math.atan2(v[0], v[2]) / D };
  }
  input() {
    let last = null, gap = 0; const c = this.c, down = new Map(), spread = () => { const [a, b] = [...down.values()]; return Math.hypot(a[0] - b[0], a[1] - b[1]); };
    // The ring of small lights can be taken anywhere and turned, with the same swing as the globe. It turns by itself again afterwards.
    let hold = null; const grab = e => { const n = !this.off && this.onring(e.clientX, e.clientY); return n && n[0] < (e.pointerType === "mouse" ? 13 : 22) ? n[1] : null; };
    c.addEventListener("pointerdown", e => { const a = down.size ? null : grab(e); if (a == null) return; hold = { id: e.pointerId, a, t: e.timeStamp }; this.turning = true; this.vs = 0; c.setPointerCapture(e.pointerId); c.classList.add("drag"); });
    c.addEventListener("pointermove", e => { if (!hold) { if (e.pointerType === "mouse" && !down.size) this.ringlit = grab(e) != null; return; } if (e.pointerId !== hold.id) return; const n = this.onring(e.clientX, e.clientY, hold.a), d = Math.atan2(Math.sin(n[1] - hold.a), Math.cos(n[1] - hold.a)), dt = Math.max(e.timeStamp - hold.t, 1) / 1000; this.spin += d; this.vs = Math.max(-9, Math.min(9, d / dt * .5 + this.vs * .5)); hold.a = n[1]; hold.t = e.timeStamp; });
    const free = e => { if (!hold || e.pointerId !== hold.id) return; if (e.timeStamp - hold.t > 90) this.vs = 0; hold = null; this.turning = false; c.classList.remove("drag"); }; c.addEventListener("pointerup", free); c.addEventListener("pointercancel", free); c.addEventListener("pointerleave", () => this.ringlit = false);
    c.addEventListener("pointerdown", e => { if (hold) return; down.set(e.pointerId, [e.clientX, e.clientY]); if (down.size === 2) gap = spread(); last = [e.clientX, e.clientY, e.timeStamp]; c.setPointerCapture(e.pointerId); c.classList.add("drag"); this.vx = this.vy = 0; this.held = true; });
    c.addEventListener("pointermove", e => { if (down.has(e.pointerId)) down.set(e.pointerId, [e.clientX, e.clientY]); if (down.size === 2) { const g = spread(); this.zoomTo = this.zoom = Math.max(.7, Math.min(3, this.zoom * g / (gap || g))); gap = g; last = null; return; } if (!last) return; const k = .22 / this.zoom, dx = (e.clientX - last[0]) * k, dy = (e.clientY - last[1]) * k, dt = Math.max(e.timeStamp - last[2], 1) / 1000; this.lon -= dx; this.lat = Math.max(-75, Math.min(75, this.lat + dy)); this.vx = -dx / dt * .6 + this.vx * .4; this.vy = dy / dt * .6 + this.vy * .4; last = [e.clientX, e.clientY, e.timeStamp]; });
    const up = e => { down.delete(e.pointerId); last = null; this.held = false; this.touched = this.now(); c.classList.remove("drag"); }; c.addEventListener("pointerup", up); c.addEventListener("pointercancel", up);
    c.addEventListener("wheel", e => { e.preventDefault(); this.zoomTo = Math.max(.7, Math.min(3, this.zoomTo * Math.exp(-e.deltaY * .0015))); }, { passive: false });
    c.addEventListener("dblclick", () => { this.zoomTo = this.rest; this.face(this.home); });
  }
  // Before anything is known the globe is bare and simply turns. With the first data it swings to home in about a second, and the data spreads over the land from there.
  wait() {
    let was = null; try { was = JSON.parse(localStorage.getItem("globe")); } catch { } const [lon, big, small, crew] = Array.isArray(was) && was.length === 4 && was.every(Number.isFinite) ? was : [80, 3, 14, 3], some = (n, most, x) => Array.from({ length: Math.max(0, Math.min(most, n)) }, () => ({ name: "", ...x }));
    this.bare = true; this.wake = 0; this.lon = lon - 105; this.lat = 14;          // a third of a turn before the place it was last time
    this.sats = [...some(big, 5), ...some(small, 60, { small: true })]; this.crew = some(crew, 6, { on: true });          // as many grey lights as last time. They become your apps and devices.
  }
  keep() { try { const n = this.sats.filter(s => s.small).length, was = JSON.stringify([Math.round(this.home.lon), this.sats.length - n, n, this.crew.length]); if (was !== this.kept) localStorage.setItem("globe", this.kept = was); } catch { } }
  arrive(p) {
    if (!this.bare) { this.lon = p.lon - 35; this.lat = 12; this.face(p); return; } this.bare = false; if (this.still) { this.wake = 1; this.lon = p.lon; this.lat = Math.max(-40, Math.min(40, p.lat * .7)); return; }
    let d = ((p.lon - this.lon) % 360 + 360) % 360; this.swing = { t: this.now(), life: .8 + d / 450, lon: this.lon, d, lat: this.lat, to: Math.max(-40, Math.min(40, p.lat * .7)), p };      // always on in the way it was turning
  }
  // To another device's place: the globe turns there and the place answers with a ring.
  visit(p) { this.swing = null; this.face(p); if (this.still) return; const at = this.now() + .6; this.ripple(p, WHITE, at, .11); this.ripple(p, GREEN, at + .28, .17); }
  face(p) { this.goal = { lat: Math.max(-40, Math.min(40, p.lat * .7)), lon: p.lon }; this.vx = this.vy = 0; }
  streak(from, to, { color = GREEN, life = 2.6, delay = 0, width = 1, bright = 1 } = {}) {
    const a = vec(from.lat, from.lon), b = vec(to.lat, to.lon), an = Math.acos(Math.max(-1, Math.min(1, dot(a, b)))); if (an < .004) return;
    if (this.arcs.length >= this.max) this.arcs.shift();
    const t = this.now() + delay; this.arcs.push({ a, b, color, t, life, lift: Math.min(.55, .035 + an * .2), width, bright });
    this.ripple(to, color, t + life / 1.45, .035 + .02 * width); if (color !== GREEN || this.hits.length < 8) this.hit(to, color, t + life / 1.45, POWER.get(color) || 1);
  }
  // Traffic that stays near home has no known landing point, so it is drawn between the app's light and home.
  link(sat, up, { color = GREEN, flash = color, delay = 0, width = 1, bright = 1 } = {}) {
    if (!sat.v || !this.m || this.arcs.length >= this.max) return; sat.beam = 1.4; sat.glow = color; const m = this.m, p = sat.v, s = [0, 3, 6].map(i => m[i] * p[0] + m[i + 1] * p[1] + m[i + 2] * p[2]), h = vec(this.home.lat, this.home.lon), t = this.now() + delay, life = 2;
    this.arcs.push({ a: up ? s : h, b: up ? h : s, color, t, life, lift: .05, width, bright }); if (up) this.ripple(this.home, flash, t + life / 1.45, .04); if (flash === AMBER || flash === RED || up && this.hits.length < 6) this.hit(this.home, flash, t + (up ? life / 1.45 : 0), POWER.get(flash) || 1);      // flash: what the shield shows
  }
  ripple(p, color, at = this.now(), r = .05) { if (this.rings.length < 380) this.rings.push({ a: vec(p.lat, p.lon), color, t: at, life: 1.3, r }); }
  draw(ms) {
    if (this.off) { this.prev = ms; return this.onframe(this.now()); }      // the tree is shown: rest
    if (!this.w || !this.h || this.gl.isContextLost()) { this.prev = ms; return; }      // board is open, or the graphics chip was reset
    const g = this.gl, T = this.now(), dt = Math.min((ms - (this.prev || ms)) / 1000, .1); this.prev = ms; if (dt) { this.frames.push(dt); if (this.frames.length > 240) this.frames.shift(); }
    if (this.bare && !this.held) { if (!this.still) this.lon += 16 * dt; }
    else if (this.swing && !this.held) {
      const s = this.swing, k = Math.min(1, (T - s.t) / s.life), v = Math.min(3, 16 * s.life / Math.max(s.d, 1)), e = k * v * (1 - k) ** 2 + k * k * (3 - 2 * k); this.lon = s.lon + s.d * e; this.lat = s.lat + (s.to - s.lat) * (k * k * (3 - 2 * k)); this.vx = this.vy = 0;      // starts at the speed it had, ends at rest
      if (k > .72) { if (!s.lit) { s.lit = true; const at = T + .05; this.ripple(s.p, WHITE, at, .11); this.ripple(s.p, GREEN, at + .28, .17); this.hit(s.p, GREEN, at, 1.6); } }
      if (k >= 1) { this.lon = ((this.lon + 180) % 360 + 360) % 360 - 180; this.swing = null; this.touched = T; }
    } else if (!this.held) {
      const f = Math.exp(-dt * 2.6); this.lon += this.vx * dt; this.lat = Math.max(-75, Math.min(75, this.lat + this.vy * dt)); this.vx *= f; this.vy *= f;
      if (this.goal) { const k = 1 - Math.exp(-dt * 2.4), dl = ((this.goal.lon - this.lon + 540) % 360 + 360) % 360 - 180; this.lon += dl * k; this.lat += (this.goal.lat - this.lat) * k; if (Math.abs(dl) < .05) this.goal = null; }
      else if (!this.still && T - (this.touched || -9) > 4) { const sway = Math.sin(T * .05) * 38, want = this.home.lon + sway, dl = ((want - this.lon + 540) % 360 + 360) % 360 - 180; this.lon += dl * (1 - Math.exp(-dt * .35)); }
    } else this.goal = this.swing = null;
    if (!this.bare && this.wake < 1 && !(this.swing && !this.swing.lit)) this.wake = Math.min(1, this.wake + dt / 1.5);
    const rest = this.w ? this.resting() : this.rest; if (rest !== this.rest) { this.zoomTo *= rest / this.rest; this.rest = rest; if (this.still) this.zoom = this.zoomTo; }      // the screen was turned
    this.zoom += (this.zoomTo - this.zoom) * (1 - Math.exp(-dt * (this.now() < 3 ? 2 : 9)));
    const a = -this.lon * D, b = this.lat * D, ca = Math.cos(a), sa = Math.sin(a), cb = Math.cos(b), sb = Math.sin(b);
    this.m = [ca, sb * sa, -cb * sa, 0, cb, sb, sa, -sb * ca, cb * ca];
    const asp = this.w / this.h, k = this.zoom * .86 / Math.tan(FOV / 2) * (this.fit || Math.min(1, asp * 1.1)); this.sx = k / asp; this.sy = k;
    g.viewport(0, -Math.round((this.shift || 0) * this.dpr), this.c.width, this.c.height); g.disable(g.DEPTH_TEST); g.disable(g.BLEND);
    const use = (P, asp1) => { g.useProgram(P.p); const u = P.u; if (u.uRot) g.uniformMatrix3fv(u.uRot, false, this.m); if (u.uScale) g.uniform2f(u.uScale, this.sx, this.sy); if (u.uDist) g.uniform1f(u.uDist, DIST); if (u.uTime) g.uniform1f(u.uTime, T); if (u.uAspect) g.uniform1f(u.uAspect, asp); for (let i = 0; i < 6; i++) { g.disableVertexAttribArray(i); g.vertexAttribDivisor(i, 0); } };
    const attr = (P, n, s, st, off, div) => { const l = P.a(n); if (l < 0) return; g.enableVertexAttribArray(l); g.vertexAttribPointer(l, s, g.FLOAT, false, st * 4, off * 4); g.vertexAttribDivisor(l, div || 0); };
    const home = vec(this.home.lat, this.home.lon); let P = this.P.SPHERE; use(P); g.uniform1f(P.u.uWake, this.wake); g.uniform1f(P.u.uShell, this.tight && this.fit ? 1.12 : 1.19); g.bindBuffer(g.ARRAY_BUFFER, this.quad); attr(P, "p", 2, 2, 0); g.drawArrays(g.TRIANGLE_STRIP, 0, 4);
    g.enable(g.BLEND); g.blendFunc(g.ONE, g.ONE);
    if (this.dots) { P = this.P.DOTS; use(P); g.uniform1f(P.u.uWake, this.wake); g.uniform3fv(P.u.uHome, home); g.uniform1f(P.u.uSweep, this.still ? -1 : T % 8 / 8 * 2 * Math.PI); g.uniform1f(P.u.uPx, Math.max(1.6, this.c.height * this.zoom * (this.fit || Math.min(1, asp * 1.1)) * .0040)); g.bindBuffer(g.ARRAY_BUFFER, this.dots); attr(P, "p", 3, 4, 0); attr(P, "s", 1, 4, 3); g.bindBuffer(g.ARRAY_BUFFER, this.tb); if (this.tinting > 0) { this.tinting -= dt; const k = 1 - Math.exp(-dt * 5); for (let i = 0; i < this.dotN; i++) this.tints[i] += (this.goalTint[i] - this.tints[i]) * k; g.bufferData(g.ARRAY_BUFFER, this.tints, g.DYNAMIC_DRAW); } attr(P, "tint", 1, 1, 0); g.drawArrays(g.POINTS, 0, this.dotN); }
    this.hits = this.hits.filter(h => T < h.t + h.life);
    if (this.hits.some(h => T >= h.t)) { const a = new Float32Array(32).fill(-99), c = new Float32Array(32); const loud = this.hits.filter(h => h.loud && T >= h.t); this.hits.forEach((h, i) => { const dim = !h.loud && loud.some(l => dot(l.v, h.v) > .6) ? .25 : 1; a.set([...h.v, h.t], i * 4); c.set([...h.c.map(x => x * dim), h.life], i * 4); });      // green steps back beside amber or red
      P = this.P.MESH; use(P); g.uniform4fv(P.u["uHit[0]"], a); g.uniform4fv(P.u["uCol[0]"], c); g.bindBuffer(g.ARRAY_BUFFER, this.net); attr(P, "p", 3, 3, 0); g.drawArrays(g.LINES, 0, this.netN); }
    // app orbits
    const W = this.bare || this.swing && !this.swing.lit ? 0 : Math.min(1, this.wake * 2.2); P = this.P.ORBIT; use(P); g.uniform1f(P.u.uWake, .5 + .5 * W); const last_ = Math.max(1, this.sats.length - 1), turn = (i, n = last_) => W && Math.max(0, Math.min(1, this.wake * 2.4 - i / n * 1.4)), tone = (c, k) => c.map((x, j) => [.44, .52, .48][j] * (1 - k) + x * k); this.sats.forEach((s, i) => s.lit = turn(i));          // grey first, then one after another in its own colour
    g.bindBuffer(g.ARRAY_BUFFER, this.orb); attr(P, "t", 1, 1, 0);
    const lights = [], TURN = Math.PI * 2, crowd = this.sats.filter(s => s.small); this.sats.filter(s => !s.small).forEach((s, i) => { const r = this.fit && this.tight ? 1.07 + i * .02 : this.fit ? 1.23 + i * .02 : 1.26 + i * .05, tilt = [.55, -.6, 1.05, -1.1, .85][i % 5], u = [r, 0, 0], v = [0, r * Math.sin(tilt), r * Math.cos(tilt)], yaw = i * 1.3, cy = Math.cos(yaw), sy = Math.sin(yaw), Y = q => [q[0] * cy + q[2] * sy, q[1], -q[0] * sy + q[2] * cy], U = Y(u), V = Y(v);
      g.uniform3fv(P.u.uU, U); g.uniform3fv(P.u.uV, V); g.drawArrays(g.LINE_STRIP, 0, 201);
      const an = (this.still ? 0 : T * (.075 - i * .008)) + i * 2.1, p = [0, 1, 2].map(j => U[j] * Math.cos(an) + V[j] * Math.sin(an)); s.v = p; s.shown = !this.hidden(p); if (s.shown) lights.push({ p, s }); });
    // Every other active app is a small light on one shared ring, evenly spaced. When one comes or goes the rest glide to their new place.
    if (crowd.length) { const r = this.fit && this.tight ? 1.15 : this.fit ? 1.37 : 1.54, tilt = .3, yaw = .5, U = [r * Math.cos(yaw), 0, -r * Math.sin(yaw)], V = [r * Math.cos(tilt) * Math.sin(yaw), r * Math.sin(tilt), r * Math.cos(tilt) * Math.cos(yaw)], ease = this.still ? 1 : 1 - Math.exp(-dt * 2); this.ring = { U, V }; if (!this.turning) { this.spin += ((this.still ? 0 : .045) + this.vs) * dt; this.vs *= Math.exp(-dt * 1.9); }
      g.uniform3fv(P.u.uU, U); g.uniform3fv(P.u.uV, V); for (let i = this.turning || this.ringlit ? 4 : 1; i > 0; i--) g.drawArrays(g.LINE_STRIP, 0, 201);      // it lights up when you can take it
      const hot = crowd.filter(s => s.hot), calm = crowd.filter(s => !s.hot), slots = hot.map((_, i) => Math.floor(i * crowd.length / hot.length)), row = Array(crowd.length); hot.forEach((s, i) => row[slots[i]] = s); for (let i = 0, k = 0; i < row.length; i++) row[i] ||= calm[k++];      // red ones are spread out, so each has room for its name
      row.forEach((s, i) => { const goal = i / crowd.length * TURN; s.q = s.q === undefined ? goal : s.q + Math.atan2(Math.sin(goal - s.q), Math.cos(goal - s.q)) * ease; const an = s.q + this.spin, p = [0, 1, 2].map(j => U[j] * Math.cos(an) + V[j] * Math.sin(an)); s.v = p; s.shown = !this.hidden(p); if (s.shown) lights.push({ p, s }); }); }
    if (!crowd.length) this.ring = null;
    const hv = this.rot(vec(this.home.lat, this.home.lon)); if (this.facing(hv) > 0) { P = this.P.BEAM; use(P); g.bindBuffer(g.ARRAY_BUFFER, this.cone); attr(P, "g", 2, 2, 0);
      for (const { p, s } of lights) { s.beam = (s.beam || 0) * Math.exp(-dt * .9); if (s.beam > .03 && W) { g.uniform3fv(P.u.uFrom, p); g.uniform3fv(P.u.uTo, hv); g.uniform1f(P.u.uA, Math.min(1, s.beam) * s.lit); g.uniform3fv(P.u.uC, s.glow && s.glow !== GREEN && s.glow !== WHITE ? s.glow.map(x => x * .85) : [.22, .85, .48]); g.drawArrays(g.TRIANGLE_STRIP, 0, 82); } } }
    this.arcs = this.arcs.filter(x => T < x.t + x.life); let n = 0; const A = this.aData;
    for (const x of this.arcs) { if (T < x.t || !W) continue; A.set([...x.a, ...x.b, ...x.color, x.bright, x.t, x.life, x.lift, .0125 * x.width * Math.sqrt(this.zoom)], n * 14); n++; }
    if (n) { P = this.P.ARC; use(P); g.bindBuffer(g.ARRAY_BUFFER, this.ribbon); attr(P, "g", 2, 2, 0); g.bindBuffer(g.ARRAY_BUFFER, this.ai); g.bufferData(g.ARRAY_BUFFER, A.subarray(0, n * 14), g.DYNAMIC_DRAW); attr(P, "A", 3, 14, 0, 1); attr(P, "B", 3, 14, 3, 1); attr(P, "c", 4, 14, 6, 1); attr(P, "k", 4, 14, 10, 1); g.drawArraysInstanced(g.TRIANGLE_STRIP, 0, this.ribbonN, n); }
    this.rings = this.rings.filter(x => T < x.t + x.life); let m = 0; const R = this.rData, put = (a, c, al, k) => { if (m < 600) { R.set([...a, ...c, al, ...k], m * 11); m++; } };
    if (W) put(home, WHITE, .95, [0, 0, .034, 0]); for (const p of this.places || []) put(p.v, p.color || GREEN, .8 * W, [0, 0, .016, 0]);
    for (const x of this.rings) if (T >= x.t) put(x.a, x.color, .9, [x.t, x.life, x.r, 1]);
    // The owner's light rides the outer shell, on the circle where the shell meets the eye, so it is never hidden.
    // Connected devices circle at even distances. One that disconnects turns grey and glides to a fixed place at the side, just inside the ring.
    const R0 = this.tight && this.fit ? 1.12 : 1.19, z0 = R0 * R0 / DIST, r0 = R0 * Math.sqrt(1 - z0 * z0 / (R0 * R0)), at = (q, k = 1) => [r0 * k * Math.cos(q), r0 * k * Math.sin(q), z0], TAU = Math.PI * 2;
    this.crew.forEach((d, i) => { const n = this.crew.length, goal = d.on ? .6 - (this.still ? 0 : T * .11) - i * TAU / n : (i % 2 ? Math.PI + .22 : -.22) + (i % 2 ? 1 : -1) * (i >> 1) * .3, ease = this.still ? 1 : 1 - Math.exp(-dt * 1.6); d.lit = d.lit === undefined ? +d.on : d.lit + (d.on - d.lit) * ease;
      d.q = d.q === undefined ? goal : d.q + Math.atan2(Math.sin(goal - d.q), Math.cos(goal - d.q)) * (d.on ? Math.max(ease, d.lit > .98 ? 1 : 0) : ease); const L = d.lit, K = turn(i, Math.max(1, n)); d.k = K; d.v = at(d.q, .91 + .09 * L);
      if (L > .02) for (let j = 26; j > 0; j--) put(at(d.q + j * .0125), tone([.7, 1, .84], K), (.13 + .21 * K) * L * Math.pow(1 - j / 27, 1.8), [0, 0, .05 * (1 - j / 34), 2]);
      put(d.v, tone([.36 + .64 * L, .41 + .59 * L, .39 + .61 * L], K), .75 + .25 * L, [0, 0, .05 + L * (.03 + .006 * Math.sin(T * 2.1 + i)), 2]); });
    for (const { p, s } of lights) put(p, tone(s.hot ? RED : s.amber ? AMBER : [.62, 1, .78], s.lit), .8 + .15 * s.lit, [0, 0, (s.amber && !this.still ? .056 + .01 * Math.sin(T * 2.4) : .05) * (s.small ? s.hot || s.amber ? .72 : .56 : 1), 2]);
    P = this.P.RING; use(P); g.bindBuffer(g.ARRAY_BUFFER, this.quad); attr(P, "g", 2, 2, 0); g.bindBuffer(g.ARRAY_BUFFER, this.ri); g.bufferData(g.ARRAY_BUFFER, R.subarray(0, m * 11), g.DYNAMIC_DRAW); attr(P, "a", 3, 11, 0, 1); attr(P, "c", 4, 11, 3, 1); attr(P, "k", 4, 11, 7, 1); g.drawArraysInstanced(g.TRIANGLE_STRIP, 0, 4, m);
    this.onframe(T);
  }
}
// The one globe of the page. Whoever comes first makes it: the start of the page, or the page itself when it was saved to iCloud.
export const phone = matchMedia("(max-width:699px),(max-height:500px) and (pointer:fine)"), side = matchMedia("(min-width:700px) and (max-height:500px) and (pointer:coarse)");
let one; export function open() {
  if (one) return one; const canvas = document.getElementById("globe"); try { one = new Globe(canvas); } catch (e) { console.warn(e); one = flat(); }
  one.tight = phone.matches; one.low = side.matches; if (!one.flat) { one.wait(); fit(); one.zoomTo = one.rest = one.resting(); one.zoom = one.still ? one.zoomTo : one.zoomTo * .8; } one.land("/land.bin"); return one;
}
// The free height between the panels, for an upright screen
export function fit() { const B = s => document.querySelector("#live " + s).getBoundingClientRect(), r = B(".tr"), low = r.top > innerHeight / 2; one.frame(Math.max(B(".tl").bottom, low ? 0 : r.bottom), Math.min(B(".br").top, low ? r.top : innerHeight, B(".bl").height ? B(".bl").top : innerHeight)); }
export { GREEN, RED, WHITE, AMBER };
/** Stands in when the browser has no WebGL2, so the numbers and the board still work. */
export function flat() {
  const g = Object.fromEntries(Object.getOwnPropertyNames(Globe.prototype).filter(k => k !== "constructor").map(k => [k, () => {}])), t0 = performance.now();
  const beat = () => { requestAnimationFrame(beat); g.onframe && g.onframe(g.now()); }; requestAnimationFrame(beat);      // the counters and the replay run on the globe's clock
  return Object.assign(g, { flat: true, still: true, zoom: 1, lat: 0, lon: 0, home: { lat: 0, lon: 0 }, arcs: [], rings: [], sats: [], crew: [], places: [], now: () => (performance.now() - t0) / 1000, rot: v => v, screen: () => [-9, -9], facing: () => 0 });
}
