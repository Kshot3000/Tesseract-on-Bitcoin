/* Tesseract for Bitcoin, white paper: reading aids and the turning tesseract on the cover.
   The other figures are SVG in the page. With reduced motion the cover shows a still frame. */
(() => {
  'use strict';
  const root = document.documentElement;
  root.classList.add('js');
  const reduceMQ = matchMedia('(prefers-reduced-motion: reduce)');
  const reduce = reduceMQ.matches || /[?&]still\b/.test(location.search);
  const TAU = Math.PI * 2;

  /* ---------- small helpers ---------- */
  const clamp = (x, a = 0, b = 1) => Math.min(b, Math.max(a, x));

  /* ---------- colours (resolved from the CSS custom properties, so light-dark() works) ---------- */
  const C = {};
  const probe = document.createElement('i');
  probe.style.display = 'none';
  document.body.appendChild(probe);
  const NAMES = ['bg', 'paper', 'tint', 'tint-2', 'ink', 'ink-2', 'muted', 'rule', 'accent', 'warm'];
  function readColors() {
    for (const n of NAMES) {
      probe.style.color = `var(--${n})`;
      const m = getComputedStyle(probe).color.match(/[\d.]+/g) || [0, 0, 0];
      C[n] = m.slice(0, 3).map(Number);
    }
  }
  const col = (n, a = 1) => { const c = C[n]; return `rgba(${c[0]},${c[1]},${c[2]},${a})`; };
  readColors();

  /* ---------- theme toggle ---------- */
  const themeBtn = document.querySelector('.theme');
  const darkMQ = matchMedia('(prefers-color-scheme: dark)');
  const isDark = () => (root.dataset.theme ? root.dataset.theme === 'dark' : darkMQ.matches);
  function themeChanged() { readColors(); figs.forEach((f) => f.paint()); }
  themeBtn?.addEventListener('click', () => {
    const next = isDark() ? 'light' : 'dark';
    root.dataset.theme = next;
    try { localStorage.setItem('tesseract-theme', next); } catch (e) { /* private mode */ }
    themeChanged();
  });
  darkMQ.addEventListener?.('change', () => { if (!root.dataset.theme) themeChanged(); });

  /* ---------- figure framework ---------- */
  const figs = [];
  class Fig {
    constructor(canvas, spec) {
      this.cv = canvas; this.ctx = canvas.getContext('2d'); this.spec = spec;
      this.t = spec.start || 0; this.visible = false; this.playing = !reduce; this.w = 0; this.h = 0;
      if (reduce) this.t = spec.still ?? this.t;
      new ResizeObserver(() => this.resize()).observe(canvas);
      new IntersectionObserver((es) => { this.visible = es[0].isIntersecting; if (this.visible) tick.wake(); }, { rootMargin: '80px' }).observe(canvas);
      spec.setup?.(this);
      figs.push(this);
    }
    resize() {
      const r = this.cv.getBoundingClientRect();
      if (!r.width) return;
      const dpr = Math.min(2.5, window.devicePixelRatio || 1);
      this.w = r.width; this.h = r.height; this.dpr = dpr;
      this.cv.width = Math.round(r.width * dpr); this.cv.height = Math.round(r.height * dpr);
      this.paint();
    }
    paint() {
      if (!this.w) return;
      const g = this.ctx;
      g.setTransform(this.dpr, 0, 0, this.dpr, 0, 0);
      g.clearRect(0, 0, this.w, this.h);
      const s = this.spec;
      const t = s.loop === false ? Math.min(this.t, s.period) : this.t % s.period;
      s.draw(this, g, t, Math.floor(this.t / s.period));
    }
  }

  const tick = {
    last: 0, running: false,
    wake() { if (!this.running) { this.running = true; this.last = performance.now(); requestAnimationFrame(this.frame); } },
    frame: (now) => {
      const dt = Math.min(.05, (now - tick.last) / 1000);
      tick.last = now;
      let any = false;
      for (const f of figs) {
        if (!f.visible) continue;
        if (f.playing) {
          f.t += dt;
          if (f.spec.loop === false && f.t > f.spec.period) { f.t = f.spec.period; f.playing = false; }
          else any = true;
          f.paint();
        } else if (f.spec.always) { any = true; f.paint(); }
      }
      if (any) requestAnimationFrame(tick.frame); else tick.running = false;
    },
  };

  /* =========================================================================
     Fig. 1: the tesseract (cover). 16 vertices of the 4-cube, rotated in 4D,
     projected 4D -> 3D -> 2D. Drag to turn it.
     ========================================================================= */
  const V = [];
  for (let i = 0; i < 16; i++) V.push([i & 1 ? 1 : -1, i & 2 ? 1 : -1, i & 4 ? 1 : -1, i & 8 ? 1 : -1]);
  const E = [];
  for (let i = 0; i < 16; i++) for (let b = 0; b < 4; b++) { const j = i ^ (1 << b); if (j > i) E.push([i, j, b]); }
  const FACES = [];
  for (let a = 0; a < 4; a++) for (let b = a + 1; b < 4; b++) for (let i = 0; i < 16; i++) { if (!(i & (1 << a)) && !(i & (1 << b))) FACES.push([i, i | 1 << a, i | 1 << a | 1 << b, i | 1 << b]); }
  const rot = (p, i, j, a) => { const c = Math.cos(a), s = Math.sin(a), x = p[i], y = p[j]; p[i] = x * c - y * s; p[j] = x * s + y * c; };
  const hero = {
    period: 1e9, start: 0, still: 1.2, always: false,
    drag: { x: 0, y: 0, vx: 0, vy: 0 },
    setup(f) {
      const cv = f.cv; let down = null;
      cv.addEventListener('pointerdown', (e) => { down = { x: e.clientX, y: e.clientY }; cv.setPointerCapture(e.pointerId); hero.held = true; tick.wake(); });
      cv.addEventListener('pointermove', (e) => {
        if (!down) return;
        const dx = (e.clientX - down.x) / 160, dy = (e.clientY - down.y) / 160;
        hero.drag.x += dx; hero.drag.y += dy; hero.drag.vx = dx; hero.drag.vy = dy; down = { x: e.clientX, y: e.clientY };
        if (!f.playing) f.paint();
      });
      const up = () => { down = null; hero.held = false; };
      cv.addEventListener('pointerup', up); cv.addEventListener('pointercancel', up);
    },
    draw(f, g, t) {
      // On the orange cover the figure is drawn in white light.
      const deep = !!f.cv.closest('.deep');
      const LIGHT = { accent: [255, 255, 255], ink: [255, 206, 170], muted: [255, 224, 199], rule: [232, 142, 84], bg: [184, 74, 0] };
      const hc = deep ? (n, a = 1) => `rgba(${LIGHT[n].join(',')},${a})` : col;
      // Printed canvases lose their transparency, so the cover's orange goes underneath.
      if (deep && matchMedia('print').matches) { g.fillStyle = hc('bg'); g.fillRect(0, 0, f.w, f.h); }
      const { w, h } = f, cx = w / 2, cy = h * (deep ? .49 : .48), R = Math.min(w, h) * .36;
      const d = hero.drag;
      if (!hero.held && f.playing) { d.x += d.vx; d.y += d.vy; d.vx *= .94; d.vy *= .94; }

      // Instrument rings behind the figure.
      g.save(); g.translate(cx, cy);
      g.strokeStyle = hc('rule', .9); g.lineWidth = 1;
      for (const r of [1.28, 1.02]) { g.beginPath(); g.arc(0, 0, R * r, 0, TAU); g.stroke(); }
      for (let i = 0; i < 72; i++) {
        const a = i / 72 * TAU + t * .02, r1 = R * 1.28, r2 = r1 + (i % 6 === 0 ? 9 : 4);
        g.strokeStyle = col(i % 18 === 0 ? 'accent' : 'muted', i % 6 === 0 ? .55 : .3);
        g.beginPath(); g.moveTo(Math.cos(a) * r1, Math.sin(a) * r1); g.lineTo(Math.cos(a) * r2, Math.sin(a) * r2); g.stroke();
      }
      g.restore();

      const a1 = t * .23 + d.x, a2 = t * .17 + d.y, a3 = t * .11;
      const P = V.map((v) => {
        const p = v.slice();
        rot(p, 0, 3, a1); rot(p, 1, 3, a2 * .8); rot(p, 2, 3, a3);
        rot(p, 0, 2, .45 + t * .07 + d.x * .6); rot(p, 1, 2, .35 + d.y * .6);
        const k4 = 2.4 / (4.2 - p[3]);
        const q = [p[0] * k4, p[1] * k4, p[2] * k4];
        const k3 = 2.6 / (5 - q[2]);
        return { x: cx + q[0] * k3 * R * 1.45, y: cy + q[1] * k3 * R * 1.45, z: q[2], w: p[3] };
      });
      const edges = E.map(([i, j, b]) => ({ i, j, b, z: (P[i].z + P[j].z) / 2 })).sort((p, q) => p.z - q.z);
      const zMin = -1.4, zMax = 1.4;
      if (deep) for (const q of FACES) {
        g.beginPath(); q.forEach((i, n) => (n ? g.lineTo(P[i].x, P[i].y) : g.moveTo(P[i].x, P[i].y))); g.closePath();
        g.fillStyle = 'rgba(255,255,255,.035)'; g.fill();
      }
      // Soft glow pass.
      g.lineCap = 'round';
      for (const e of edges) {
        const p = P[e.i], q = P[e.j], depth = clamp((e.z - zMin) / (zMax - zMin));
        g.strokeStyle = hc('accent', .06 + depth * .1); g.lineWidth = 6 + depth * 6;
        g.beginPath(); g.moveTo(p.x, p.y); g.lineTo(q.x, q.y); g.stroke();
      }
      for (const e of edges) {
        const p = P[e.i], q = P[e.j], depth = clamp((e.z - zMin) / (zMax - zMin));
        const inner = P[e.i].w + P[e.j].w > 0;
        g.strokeStyle = e.b === 3 ? hc('accent', .35 + depth * .55) : inner ? hc('accent', .5 + depth * .5) : hc('ink', .28 + depth * .62);
        g.lineWidth = .9 + depth * 1.5;
        g.beginPath(); g.moveTo(p.x, p.y); g.lineTo(q.x, q.y); g.stroke();
      }
      for (const p of P.slice().sort((a, b) => a.z - b.z)) {
        const depth = clamp((p.z - zMin) / (zMax - zMin)), r = 2 + depth * 2.6;
        g.beginPath(); g.arc(p.x, p.y, r + 1.5, 0, TAU); g.fillStyle = hc('bg'); g.fill();
        g.beginPath(); g.arc(p.x, p.y, r, 0, TAU); g.fillStyle = p.w > 0 ? hc('accent', .6 + depth * .4) : hc('ink', .5 + depth * .5); g.fill();
      }
    },
  };

  /* ---------- mount ---------- */
  const heroCv = document.getElementById('hero');
  if (heroCv) new Fig(heroCv, hero);
  // Fonts change text metrics: repaint once they are in.
  document.fonts?.ready.then(() => figs.forEach((f) => f.paint()));
  // Printing: show every figure's still frame.
  addEventListener('beforeprint', () => figs.forEach((f) => { f.t = f.spec.still ?? f.t; f.paint(); }));

  /* ---------- reading aids ---------- */
  const bar = document.querySelector('.progress span');
  const paper = document.getElementById('paper');
  const secLabel = document.querySelector('.bar-sec');
  const tocLinks = [...document.querySelectorAll('.toc a')];
  const heads = [...document.querySelectorAll('.paper h2[id], .paper h3[id]')];
  let ticking = false;
  function onScroll() {
    if (ticking || !paper) return; ticking = true;
    requestAnimationFrame(() => {
      ticking = false;
      const r = paper.getBoundingClientRect(), vh = innerHeight;
      const p = clamp((-r.top + vh * .2) / (r.height - vh * .6));
      if (bar) bar.style.transform = `scaleX(${p})`;
      let cur = null;
      for (const hd of heads) { if (hd.getBoundingClientRect().top < 120) cur = hd; else break; }
      tocLinks.forEach((a) => a.classList.remove('on'));
      document.querySelectorAll('.toc li.open').forEach((li) => li.classList.remove('open'));
      if (cur) {
        const a = tocLinks.find((x) => x.getAttribute('href') === '#' + cur.id);
        if (a) {
          a.classList.add('on');
          let li = a.closest('li'); while (li) { li.classList.add('open'); li = li.parentElement.closest('li'); }
          const top = a.closest('.toc nav > ol > li')?.querySelector(':scope > a'); top?.classList.add('on');
        }
        if (secLabel) { const h2 = cur.tagName === 'H2' ? cur : heads.slice(0, heads.indexOf(cur) + 1).reverse().find((x) => x.tagName === 'H2'); secLabel.textContent = (h2 || cur).textContent.replace(/(Proven|Cited|Measured|Estimate|Conjectured|Gap|SPEC.*|PR #.*)$/, '').trim(); secLabel.classList.add('on'); }
      } else secLabel?.classList.remove('on');
    });
  }
  addEventListener('scroll', onScroll, { passive: true }); onScroll();

  // Contents drawer on small screens.
  const tocBtn = document.querySelector('.toc-btn'), toc = document.getElementById('toc');
  tocBtn?.addEventListener('click', () => { const o = !toc.classList.contains('open'); toc.classList.toggle('open', o); tocBtn.setAttribute('aria-expanded', o); });
  toc?.addEventListener('click', (e) => { if (e.target.closest('a') && toc.classList.contains('open')) { toc.classList.remove('open'); tocBtn.setAttribute('aria-expanded', 'false'); } });
  addEventListener('keydown', (e) => { if (e.key === 'Escape' && toc?.classList.contains('open')) { toc.classList.remove('open'); tocBtn.setAttribute('aria-expanded', 'false'); tocBtn.focus(); } });

  // Claim register filters.
  const chips = [...document.querySelectorAll('.filters .chip')];
  chips.forEach((chip) => chip.addEventListener('click', () => {
    const k = chip.dataset.f;
    chips.forEach((c) => { const on = c === chip; c.classList.toggle('on', on); c.setAttribute('aria-pressed', on); });
    document.querySelectorAll('#register tbody tr').forEach((tr) => { tr.hidden = k !== 'all' && tr.dataset.k !== k; });
  }));

  // Copy BibTeX.
  document.querySelectorAll('[data-copy]').forEach((b) => b.addEventListener('click', async () => {
    const txt = document.querySelector(b.dataset.copy)?.innerText || '';
    try { await navigator.clipboard.writeText(txt); b.textContent = 'Copied'; } catch (e) { b.textContent = 'Select and copy'; }
    setTimeout(() => { b.textContent = 'Copy BibTeX'; }, 1800);
  }));

  // Gentle reveal of figures and theorem blocks.
  if (!reduce && 'IntersectionObserver' in window) {
    const io = new IntersectionObserver((es) => es.forEach((e) => { if (e.isIntersecting) { e.target.classList.add('in'); io.unobserve(e.target); } }), { rootMargin: '0px 0px -8% 0px' });
    document.querySelectorAll('.fig, .thm, .table-wrap, .math-display').forEach((el) => { if (el.getBoundingClientRect().top > innerHeight) { el.classList.add('rv'); io.observe(el); } });
  }
})();
