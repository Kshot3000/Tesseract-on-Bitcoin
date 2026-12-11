// Tesseract on Bitcoin: the page's figures. All numbers come from window.TOB (data.js),
// which scripts/site_data.py generates from the models and results files.
(() => {
  "use strict";
  const D = window.TOB;
  const $ = (id) => document.getElementById(id);
  const fmt = (n) => Math.round(n).toLocaleString("en-US");
  // Canvas cannot parse light-dark(), so resolve each colour through a probe element.
  const probe = document.createElement("span");
  probe.style.display = "none";
  document.body.appendChild(probe);
  const css = (name) => { probe.style.color = `var(${name})`; return getComputedStyle(probe).color; };
  const byKey = Object.fromEntries(D.spends.map((s) => [s.key, s]));
  const today = byKey.p2tr;
  const bench = Object.fromEntries(D.bench.map((b) => [b.leaf, b]));
  const median = (a) => { const s = [...a].sort((x, y) => x - y); return s[Math.floor(s.length / 2)]; };
  const fitCanvas = (c) => {
    c._ratio ??= c.height / c.width; // the aspect ratio written in the HTML
    const r = window.devicePixelRatio || 1, w = c.clientWidth || c.width, h = w * c._ratio;
    c.width = Math.round(w * r); c.height = Math.round(h * r);
    const ctx = c.getContext("2d"); ctx.setTransform(r, 0, 0, r, 0, 0);
    return { ctx, w, h };
  };

  // ---------------------------------------------------------------- Fig. 1: a block of payments
  const choices = [
    ["p2tr", "Today"], ["fndsa512", "FN-DSA-512"], ["mldsa44", "ML-DSA-44"],
    ["slh128s", "SLH-DSA-128s"], ["slh128f", "SLH-DSA-128f"], ["wots16", "WOTS+ (one-time)"],
  ];
  const blockCanvas = $("block");
  let blockKey = "slh128s", anim = 0;
  function drawBlock(progress) {
    const s = byKey[blockKey];
    const { ctx, w, h } = fitCanvas(blockCanvas);
    ctx.clearRect(0, 0, w, h);
    ctx.fillStyle = css("--tint"); ctx.fillRect(0, 0, w, h);
    const n = s.perBlock;
    let side = Math.sqrt((w * h) / n);
    while (Math.ceil(n / Math.max(1, Math.floor(w / side))) * side > h) side *= 0.995;
    const cols = Math.max(1, Math.floor(w / side));
    const shown = Math.round(n * progress);
    const gap = side > 6 ? 1.5 : side > 3 ? 0.8 : 0.4;
    ctx.fillStyle = s.pq ? "#f7931a" : css("--grey");
    for (let i = 0; i < shown; i++) {
      const x = (i % cols) * side, y = Math.floor(i / cols) * side;
      ctx.fillRect(x + gap / 2, y + gap / 2, side - gap, side - gap);
    }
    ctx.strokeStyle = css("--rule"); ctx.lineWidth = 1; ctx.strokeRect(0.5, 0.5, w - 1, h - 1);
  }
  function showBlock(key) {
    blockKey = key;
    document.querySelectorAll("#block-choice button").forEach((b) => b.setAttribute("aria-pressed", b.dataset.k === key));
    const s = byKey[key];
    $("block-cap").innerHTML = key === "p2tr"
      ? `Today: <b>${fmt(s.perBlock)}</b> one-input, two-output payments fit in a block.`
      : `${s.name.replace("P2MR leaf, ", "")}: <b>${fmt(s.perBlock)}</b> payments, <b>×${s.ratio.toFixed(1)}</b> fewer than today. Witness ${fmt(s.witness)} bytes per input.`;
    const t0 = performance.now();
    cancelAnimationFrame(anim);
    const reduce = matchMedia("(prefers-reduced-motion: reduce)").matches;
    const step = (t) => { const p = reduce ? 1 : Math.min(1, (t - t0) / 900); drawBlock(1 - Math.pow(1 - p, 3)); if (p < 1) anim = requestAnimationFrame(step); };
    anim = requestAnimationFrame(step);
  }
  for (const [k, label] of choices) {
    const b = document.createElement("button");
    b.textContent = label; b.dataset.k = k; b.type = "button";
    b.addEventListener("click", () => showBlock(k));
    $("block-choice").append(b);
  }

  // ---------------------------------------------------------------- key figures
  const shake = bench["SLH-DSA-SHAKE-128s"], sha2 = bench["SLH-DSA-SHA2-128s"], schnorr = bench["Schnorr (BIP 340)"];
  const slhBlock = byKey.slh128s.perBlock;
  const worstSigops = 4000000 / 50; // BIP 342: one signature check per 50 weight units
  $("kf-slh").textContent = `×${byKey.slh128s.ratio.toFixed(1)}`;
  const cpuLo = (slhBlock * sha2.verify) / 1e6, cpuHi = (slhBlock * shake.verify) / 1e6;
  $("kf-cpu").textContent = `${cpuLo.toFixed(2)}–${cpuHi.toFixed(2)} s`;
  $("cpu-line").textContent = `On one core, a block of SLH-DSA-128s spends takes ${cpuLo.toFixed(2)} s (SHA2) to ${cpuHi.toFixed(2)} s (SHAKE) to verify; the worst block today's sigops budget allows, ${fmt(worstSigops)} Schnorr checks, takes about ${((worstSigops * schnorr.verify) / 1e6).toFixed(1)} s with the same library.`;
  const two = D.forge.filter((r) => r.sigs === 2 && r.accepted);
  const allTwo = D.forge.filter((r) => r.sigs === 2);
  if (two.length) {
    // Median over every run; a run the time limit stopped counts as slower than all the others.
    const secs = allTwo.map((r) => (r.accepted ? r.seconds : Infinity)).sort((a, b) => a - b);
    const med = secs[Math.floor(secs.length / 2)];
    $("kf-forge").textContent = Number.isFinite(med) ? `${med.toFixed(1)} s` : "> 20 min";
  }
  const mig = D.migration, inp = Object.fromEntries(mig.inputs.map((i) => [i.name, i]));
  const days = (w, share) => (mig.utxos * w) / (mig.blockWeight * share) / mig.blocksPerDay;
  $("kf-mig").textContent = `${fmt(days(inp["P2TR key path"].batched, 1))}–${fmt(days(inp["P2PKH"].alone, 1))} days`;

  // ---------------------------------------------------------------- Fig. cost bars
  const maxPB = today.perBlock;
  for (const s of D.spends) {
    const row = document.createElement("div");
    row.className = "bar" + (s.pq ? " pq" : "") + (s.oneTime ? " ot" : "");
    row.innerHTML = `<span>${s.name.replace("P2MR leaf, ", "")}</span><span class="track"><span class="fill" style="width:0"></span></span><span class="v">${fmt(s.perBlock)}</span>`;
    $("bars").append(row);
    requestAnimationFrame(() => { row.querySelector(".fill").style.width = `${(100 * s.perBlock) / maxPB}%`; });
  }

  // ---------------------------------------------------------------- Fig. 3: WOTS+ chains
  const N = 16, LEN1 = 32, LEN = 35, W = 16;
  const chainsCanvas = $("chains");
  let sigs = [];
  const digitsOf = (bytes) => {
    const d = [];
    for (const b of bytes) d.push(b >> 4, b & 15);
    const c = d.reduce((a, x) => a + 15 - x, 0);
    return d.concat([(c >> 8) & 15, (c >> 4) & 15, c & 15]);
  };
  const randomDigits = () => digitsOf(crypto.getRandomValues(new Uint8Array(N)));
  const floors = () => sigs.length ? Array.from({ length: LEN }, (_, i) => Math.min(...sigs.map((s) => s[i]))) : null;
  // Exact count of digests whose digits all reach the floors (the paper's dynamic program).
  function forgeBits(lows) {
    const max = LEN1 * 15;
    let dist = new Array(max + 1).fill(0n); dist[0] = 1n;
    for (let i = 0; i < LEN1; i++) {
      const width = W - lows[i], pref = [0n];
      for (const v of dist) pref.push(pref[pref.length - 1] + v);
      dist = dist.map((_, s) => pref[s + 1] - pref[Math.max(0, s - width + 1)]);
    }
    let total = 0n;
    dist.forEach((n, s) => {
      if (n && ((s >> 8) & 15) >= lows[32] && ((s >> 4) & 15) >= lows[33] && (s & 15) >= lows[34]) total += n;
    });
    const bin = total.toString(2);
    const lead = parseInt(bin.slice(0, 53), 2) / 2 ** (Math.min(53, bin.length) - 1);
    return 4 * LEN1 - (bin.length - 1 + Math.log2(lead));
  }
  function drawChains() {
    const { ctx, w, h } = fitCanvas(chainsCanvas);
    ctx.clearRect(0, 0, w, h);
    const padL = 4, padB = 16, cw = (w - padL) / LEN, ch = (h - padB) / W;
    const low = floors();
    for (let i = 0; i < LEN; i++) {
      for (let j = 0; j < W; j++) {
        const x = padL + i * cw, y = h - padB - (j + 1) * ch;
        let fill = css("--tint");
        if (low && j >= low[i]) fill = sigs.length > 1 ? "#f7931a" : "rgba(247,147,26,.35)";
        ctx.fillStyle = fill;
        ctx.fillRect(x + 1, y + 1, cw - 2, ch - 2);
      }
      sigs.forEach((s, k) => {
        const x = padL + i * cw + cw / 2, y = h - padB - (s[i] + 0.5) * ch;
        ctx.fillStyle = k === 0 ? css("--ink") : css("--red");
        ctx.beginPath(); ctx.arc(x, y, Math.min(cw, ch) * 0.22, 0, 7); ctx.fill();
      });
      if (i === LEN1) { ctx.fillStyle = css("--muted"); ctx.fillRect(padL + i * cw - 1, 0, 1.5, h - padB); }
    }
    ctx.fillStyle = css("--muted"); ctx.font = "11px Inter, sans-serif";
    ctx.fillText("message digits", padL, h - 3); ctx.textAlign = "right"; ctx.fillText("checksum", w, h - 3); ctx.textAlign = "left";
  }
  const rate = two.length ? median(two.map((r) => r.rate)) : 1.6e7;
  const human = (sec) => sec < 1 ? "under a second" : sec < 120 ? `${sec.toFixed(0)} seconds` : sec < 7200 ? `${(sec / 60).toFixed(0)} minutes` : sec < 172800 ? `${(sec / 3600).toFixed(0)} hours` : sec < 3.15e8 ? `${(sec / 86400).toFixed(0)} days` : `${(sec / 3.15e7).toExponential(1)} years`;
  function update(msg) {
    $("bump").disabled = sigs.length === 0 || sigs.length >= 4;
    $("sign").disabled = sigs.length > 0;
    drawChains();
    if (msg) { $("readout").innerHTML = msg; return; }
    if (!sigs.length) { $("readout").innerHTML = "No signatures yet. The key is safe."; return; }
    const bits = forgeBits(floors());
    const t = 2 ** bits / rate;
    $("readout").innerHTML = sigs.length === 1
      ? `<span class="ok">One signature.</span> Forging another transaction needs a second preimage: <b>2<sup>${bits.toFixed(0)}</sup></b> attempts. Safe.`
      : `<span class="bad">${sigs.length} signatures from one key.</span> Forging a transaction that pays the attacker now takes <b>2<sup>${bits.toFixed(1)}</sup></b> attempts for these digests: about <b>${human(t)}</b> at ${(rate / 1e6).toFixed(1)} million attempts per second (4 cores, measured). No quantum computer needed.`;
  }
  $("sign").addEventListener("click", () => { sigs = [randomDigits()]; update(); });
  $("bump").addEventListener("click", () => {
    if ($("book").checked) {
      update(`<span class="ok">Refused by the leaf book:</span> this key has already signed. The wallet pays the higher fee with a child transaction instead, and the key stays safe.`);
      return;
    }
    sigs.push(randomDigits()); update();
  });
  $("reset").addEventListener("click", () => { sigs = []; update(); });

  // ---------------------------------------------------------------- forge runs and bench tables
  const runs = $("runs");
  runs.innerHTML = `<thead><tr><th>Signatures</th><th>Seed</th><th class="num">Attempts</th><th class="num">log₂</th><th class="num">Seconds</th><th>Forged spend</th></tr></thead><tbody>${D.forge.map((r) =>
    r.timedOut
      ? `<tr><td>${r.sigs}</td><td>${r.seed}</td><td class="num">—</td><td class="num">—</td><td class="num">&gt; ${fmt(r.seconds)}</td><td>not found within the time limit</td></tr>`
      : `<tr><td>${r.sigs}</td><td>${r.seed}</td><td class="num">${fmt(r.attempts)}</td><td class="num">${r.log2.toFixed(1)}</td><td class="num">${r.seconds.toFixed(1)}</td><td>${r.accepted ? '<span class="chip gap">accepted by the verifier</span>' : "not found"}</td></tr>`).join("")}</tbody>`;
  $("bench").innerHTML = `<thead><tr><th>Leaf</th><th class="num">Signature (B)</th><th class="num">Keygen <span class="unit">(µs)</span></th><th class="num">Sign <span class="unit">(µs)</span></th><th class="num">Verify spend <span class="unit">(µs)</span></th></tr></thead><tbody>${D.bench.map((b) =>
    `<tr><td>${b.leaf}</td><td class="num">${fmt(b.sig)}</td><td class="num">${fmt(b.keygen)}</td><td class="num">${fmt(b.sign)}</td><td class="num">${b.verify.toLocaleString("en-US", { minimumFractionDigits: 1, maximumFractionDigits: 1 })}</td></tr>`).join("")}</tbody>`;

  // ---------------------------------------------------------------- migration
  for (const i of mig.inputs) {
    const o = document.createElement("option"); o.value = i.name; o.textContent = i.name; $("itype").append(o);
  }
  $("itype").value = "P2WPKH";
  $("utxos").textContent = `${fmt(mig.utxos / 1e6)} million`;
  function migUpdate() {
    const share = +$("share").value / 100, it = inp[$("itype").value], batched = $("batched").checked;
    $("share-v").textContent = `${Math.round(share * 100)}%`;
    const d = days(batched ? it.batched : it.alone, share);
    const max = Math.max(d, mig.phaseADays) * 1.1;
    $("mig").innerHTML = `<div class="big">${fmt(d)} days</div><div class="sub2">≈ ${(d / 365.25).toFixed(1)} years, using ${Math.round(share * 100)}% of every block, ${batched ? "batched" : "one coin per transaction"}</div>
      <div class="line"><div class="fill" style="width:${(100 * d) / max}%"></div><div class="mark${mig.phaseADays / max > 0.6 ? " flip" : ""}" style="left:${(100 * mig.phaseADays) / max}%">BIP 361 Phase A: ${fmt(mig.phaseADays)} days</div></div>
      <div class="note">${d <= mig.phaseADays ? "Fits inside BIP 361's window on block space alone." : "Longer than BIP 361's window: migration would need more of each block."}</div>`;
  }
  ["share", "itype", "batched"].forEach((id) => $(id).addEventListener("input", migUpdate));

  // ---------------------------------------------------------------- start
  showBlock(blockKey); update(); migUpdate();
  let rt;
  addEventListener("resize", () => { clearTimeout(rt); rt = setTimeout(() => { drawBlock(1); drawChains(); }, 120); });
})();
