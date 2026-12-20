/* charts.js — tiny inline-SVG chart helpers. Colors come from tokens.css
 * via CSS variables so charts stay inside the design system. */
(function () {
  "use strict";
  const C = (window.FHCharts = window.FHCharts || {});

  function esc(s) {
    return String(s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
  }

  // Attribute-safe escape (quotes included) for data-tip payloads.
  function escQ(s) {
    return esc(s).replace(/"/g, "&quot;");
  }

  function FH_NUM(v) {
    return typeof v === "number" ? v.toLocaleString("en-US") : String(v);
  }

  // Unique gradient ids so several charts can coexist on one page.
  let gradSeq = 0;

  // Hover plumbing lives in app.js (FH.tip); charts only emit data attributes
  // and C.bind() wires the events after the page inserts the markup.
  function tip() {
    return window.FH && window.FH.tip ? window.FH.tip : null;
  }

  function fmtTime(ts, withDate) {
    // Buckets carry epoch SECONDS; Date wants milliseconds.
    const d = new Date(ts * 1000);
    const hh = String(d.getUTCHours()).padStart(2, "0");
    const mm = String(d.getUTCMinutes()).padStart(2, "0");
    if (!withDate) return hh + ":" + mm;
    const mo = String(d.getUTCMonth() + 1).padStart(2, "0");
    const da = String(d.getUTCDate()).padStart(2, "0");
    return mo + "-" + da + " " + hh + ":" + mm;
  }

  function niceMax(v) {
    if (v <= 0) return 1;
    const pow = Math.pow(10, Math.floor(Math.log10(v)));
    const n = v / pow;
    const step = n <= 1 ? 1 : n <= 2 ? 2 : n <= 5 ? 5 : 10;
    return step * pow;
  }

  // Whole-number y steps (1, 2, 5, 10, 20, 50, …) so axis labels never show
  // fractions; multiples of 10 kick in as soon as the scale allows them.
  const Y_STEPS = [1, 2, 5, 10, 20, 50, 100, 200, 500, 1000, 2000, 5000, 10000];
  function yStep(maxV, lines) {
    const target = Math.max(maxV / lines, 0.0001);
    for (const s of Y_STEPS) {
      if (s >= target) return s;
    }
    return Math.ceil(target / 10000) * 10000;
  }

  function yLabel(v) {
    if (v >= 1000) return (v / 1000).toFixed(v % 1000 === 0 ? 0 : 1) + "k";
    return String(Math.round(v));
  }

  // Log-axis label: decade and 2×/5× gridline values read cleanly across
  // magnitudes (0.1, 1, 10, 100, 1k, 10k) without rounding small values to 0.
  function logLabel(v) {
    if (v >= 1000) return (v / 1000) + "k";
    return String(v);
  }

  // Log-axis gridline values: every decade in [loPow, hiPow]; when the span is
  // at most two decades, add 2× and 5× within each decade so the axis stays
  // readable without crowding it with labels.
  function logTicks(loPow, hiPow) {
    const vals = [];
    for (let k = loPow; k <= hiPow; k++) vals.push(Math.pow(10, k));
    if (hiPow - loPow <= 2) {
      for (let k = loPow; k < hiPow; k++) {
        vals.push(2 * Math.pow(10, k));
        vals.push(5 * Math.pow(10, k));
      }
    }
    return vals.sort(function (a, b) { return a - b; });
  }

  /* Area/line chart.
   * series: [{ name, color (css var), points: [{t, v}] }]
   * opts: { height, yLabel, xTicks, yUnit, unit, logY }
   *   yUnit: suffix on the y-axis labels (e.g. "%"); unit: suffix on the
   *   tooltip value (e.g. " ms"). Both optional, default "".
   *   logY: true puts the y axis on a log scale — decade gridlines (plus 2×/5×
   *   on spans of ≤2 decades) so ms-level and second-level values both read.
   *   Values ≤ 0 have no log position and clamp to the axis floor; tooltips
   *   still show the true value. Falls back to linear when no positive value
   *   exists.
   * Interactive: gradient fill, crosshair + dot + tooltip on hover (C.bind). */
  C.area = function (series, opts) {
    opts = opts || {};
    const yUnit = opts.yUnit || "";
    const unit = opts.unit || "";
    // viewBox width. Defaults to a wide design width; charts placed in narrow
    // grid cells are redrawn at their measured container width (dashboard.js
    // fitAreaCharts) so they draw 1:1 — legible axis text — instead of
    // shrinking to a thin band.
    const W = opts.width || 860;
    const H = opts.height || 260;
    const padL = 52;
    const padR = 14;
    const padT = 14;
    const padB = 26;
    const iw = W - padL - padR;
    const ih = H - padT - padB;

    let max = 0;
    let minPos = Infinity;
    let minT = Infinity;
    let maxT = -Infinity;
    for (const s of series) {
      for (const p of s.points) {
        if (p.v > max) max = p.v;
        if (p.v > 0 && p.v < minPos) minPos = p.v;
        if (p.t < minT) minT = p.t;
        if (p.t > maxT) maxT = p.t;
      }
    }
    const span = Math.max(1, maxT - minT);
    const X = (t) => padL + ((t - minT) / span) * iw;

    // Log y axis: decades from the smallest positive value up to the largest,
    // so single-ms samples and multi-second spikes share one readable axis.
    // Values <= 0 have no log position; they clamp to the axis floor.
    const useLog = !!opts.logY && minPos < Infinity && max > 0;
    let loPow = 0;
    let hiPow = 1;
    let Y;
    let baseY;
    const yTickVals = [];
    if (useLog) {
      loPow = Math.floor(Math.log10(minPos));
      hiPow = Math.ceil(Math.log10(max));
      if (hiPow <= loPow) hiPow = loPow + 1;
      const lo = Math.pow(10, loPow);
      const hi = Math.pow(10, hiPow);
      Y = (v) => {
        const c = Math.min(Math.max(v, lo), hi);
        return padT + ih - ((Math.log10(c) - loPow) / (hiPow - loPow)) * ih;
      };
      baseY = padT + ih; // area closes at the axis floor, not Y(0)
      for (const v of logTicks(loPow, hiPow)) yTickVals.push(v);
    } else {
      // Whole-number axis: step 1/2/5/10/… so every y label is an integer.
      const step = yStep(max, 4);
      const lines = Math.max(1, Math.ceil(max / step));
      max = step * lines;
      Y = (v) => padT + ih - (v / max) * ih;
      baseY = Y(0);
      for (let i = 0; i <= lines; i++) yTickVals.push(step * i);
    }

    let out =
      '<svg viewBox="0 0 ' + W + " " + H + '" role="img" data-fhc="area" aria-label="' +
      esc(opts.ariaLabel || "Area chart") + '">';

    // Vertical gradient under single-series areas (accent fading to nothing).
    let gradId = "";
    if (series.length === 1 && series[0].points.length) {
      gradId = "fhgrad" + gradSeq++;
      out +=
        '<defs><linearGradient id="' + gradId + '" x1="0" y1="0" x2="0" y2="1">' +
        '<stop offset="0" stop-color="' + series[0].color + '" stop-opacity="0.28"/>' +
        '<stop offset="1" stop-color="' + series[0].color + '" stop-opacity="0.02"/>' +
        "</linearGradient></defs>";
    }

    // horizontal gridlines + y labels
    for (let i = 0; i < yTickVals.length; i++) {
      const v = yTickVals[i];
      const y = Y(v);
      out +=
        '<line x1="' + padL + '" y1="' + y.toFixed(1) + '" x2="' + (W - padR) + '" y2="' + y.toFixed(1) +
        '" stroke="var(--border)" stroke-width="1"' + (i === 0 ? "" : ' stroke-dasharray="3 5"') + "/>";
      out +=
        '<text x="' + (padL - 8) + '" y="' + (y + 3.5).toFixed(1) + '" text-anchor="end" font-size="10" fill="var(--meta)" font-family="var(--font-mono)">' +
        (useLog ? logLabel(v) : yLabel(v)) + yUnit +
        "</text>";
    }

    // x ticks (5)
    const ticks = opts.xTicks || 5;
    for (let i = 0; i <= ticks; i++) {
      const t = minT + (span / ticks) * i;
      const x = X(t);
      const anchor = i === 0 ? "start" : i === ticks ? "end" : "middle";
      out +=
        '<text x="' + x.toFixed(1) + '" y="' + (H - 8) + '" text-anchor="' + anchor +
        '" font-size="10" fill="var(--meta)" font-family="var(--font-mono)">' + esc(fmtTime(t, opts.xWithDate)) + "</text>";
    }

    for (const s of series) {
      const pts = s.points;
      if (!pts.length) continue;
      const line = pts.map((p, i) => (i ? "L" : "M") + X(p.t).toFixed(1) + " " + Y(p.v).toFixed(1)).join(" ");
      const area =
        line +
        " L" + X(pts[pts.length - 1].t).toFixed(1) + " " + baseY.toFixed(1) +
        " L" + X(pts[0].t).toFixed(1) + " " + baseY.toFixed(1) + " Z";
      if (series.length === 1) {
        out += '<path d="' + area + '" fill="' + (gradId ? "url(#" + gradId + ")" : s.color) + '" fill-opacity="' + (gradId ? 1 : 0.1) + '" stroke="none"/>';
      }
      out +=
        '<path d="' + line + '" fill="none" stroke="' + s.color + '" stroke-width="1.75" stroke-linejoin="round" stroke-linecap="round"/>';
      // last-point dot
      const last = pts[pts.length - 1];
      out += '<circle cx="' + X(last.t).toFixed(1) + '" cy="' + Y(last.v).toFixed(1) + '" r="3" fill="' + s.color + '"/>';
    }

    // Crosshair + hover dot, revealed per point by the bind layer.
    out +=
      '<line class="area-x" x1="0" y1="' + padT + '" x2="0" y2="' + (padT + ih) +
      '" stroke="var(--border)" stroke-width="1" visibility="hidden"/>' +
      '<circle class="area-dot" r="3.5" cx="0" cy="0" fill="var(--fg)" visibility="hidden"/>';

    // Invisible hover slots, one per point, spanning its share of the width.
    // A lone point gets a full-width slot so the edge case stays inspectable.
    // With several series, each slot also carries every line's value at that
    // timestamp (data-multi) so one hover reports all of them.
    const multiByT = new Map();
    if (series.length > 1) {
      for (const s of series) {
        for (const p of s.points) {
          if (!multiByT.has(p.t)) multiByT.set(p.t, []);
          multiByT.get(p.t).push({ n: s.name, c: s.color, v: String(p.v) + unit });
        }
      }
    }
    for (const s of series) {
      const pts = s.points;
      if (!pts.length) continue;
      const slotW = iw / pts.length;
      for (const p of pts) {
        const x = X(p.t);
        const x0 = Math.max(padL, x - slotW / 2);
        const x1 = Math.min(W - padR, x + slotW / 2);
        out +=
          '<rect class="area-hit" x="' + x0.toFixed(1) + '" y="' + padT +
          '" width="' + Math.max(0.5, x1 - x0).toFixed(1) + '" height="' + ih +
          '" fill="transparent" pointer-events="all"' +
          ' data-x="' + x.toFixed(1) + '" data-y="' + Y(p.v).toFixed(1) +
          '" data-label="' + escQ(fmtTime(p.t, opts.xWithDate)) +
          '" data-value="' + escQ(String(p.v) + unit) +
          '" data-name="' + escQ(s.name) + '"' +
          (multiByT.has(p.t)
            ? ' data-multi="' + escQ(JSON.stringify(multiByT.get(p.t))) + '"'
            : "") + "/>";
      }
    }
    out += "</svg>";
    return out;
  };

  /* Stacked-by-group bar chart for query-log aggregates.
   * groups: [{name, color}] ; buckets: [{t, counts:{group: n}}]
   * Interactive: per-bucket tooltip with the breakdown (C.bind). */
  C.stackedBars = function (groups, buckets, opts) {
    opts = opts || {};
    const W = 860;
    const H = opts.height || 220;
    const padL = 52;
    const padR = 14;
    const padT = 12;
    const padB = 24;
    const iw = W - padL - padR;
    const ih = H - padT - padB;
    const n = buckets.length || 1;
    const bw = iw / n;

    let max = 0;
    for (const b of buckets) {
      let sum = 0;
      for (const g of groups) sum += b.counts[g.name] || 0;
      if (sum > max) max = sum;
    }
    max = niceMax(max * 1.1) || 1;

    let out =
      '<svg viewBox="0 0 ' + W + " " + H + '" role="img" data-fhc="bars" aria-label="' +
      esc(opts.ariaLabel || "Stacked bar chart") + '">';
    for (let i = 0; i <= 3; i++) {
      const v = (max / 3) * i;
      const y = padT + ih - (v / max) * ih;
      out +=
        '<line x1="' + padL + '" y1="' + y.toFixed(1) + '" x2="' + (W - padR) + '" y2="' + y.toFixed(1) +
        '" stroke="var(--border)" stroke-width="1" stroke-dasharray="3 5"/>' +
        '<text x="' + (padL - 8) + '" y="' + (y + 3.5).toFixed(1) + '" text-anchor="end" font-size="10" fill="var(--meta)" font-family="var(--font-mono)">' +
        (v >= 1000 ? (v / 1000).toFixed(1) + "k" : Math.round(v)) + "</text>";
    }
    buckets.forEach((b, i) => {
      let yCursor = padT + ih;
      const x = padL + i * bw + bw * 0.18;
      const w = bw * 0.64;
      for (const g of groups) {
        const v = b.counts[g.name] || 0;
        if (!v) continue;
        const h = (v / max) * ih;
        yCursor -= h;
        out +=
          '<rect class="bar-seg" data-b="' + i + '" x="' + x.toFixed(1) + '" y="' + yCursor.toFixed(1) + '" width="' + w.toFixed(1) +
          '" height="' + Math.max(0.5, h).toFixed(1) + '" rx="1.5" fill="' + g.color + '" fill-opacity="' +
          (g.opacity || 0.9) + '"/>';
      }
    });
    // Invisible hover target per bucket + prebuilt tooltip payload.
    buckets.forEach((b, i) => {
      let total = 0;
      let rows = "";
      for (const g of groups) {
        const v = b.counts[g.name] || 0;
        if (!v) continue;
        total += v;
        rows +=
          '<span class="chart-tip__row"><span class="chart-tip__dot" data-c="' + esc(g.color) + '"></span>' +
          esc(g.name) + " · " + esc(FH_NUM(v)) + "</span>";
      }
      const html =
        '<span class="chart-tip__title">' + esc(fmtTime(b.t, opts.xWithDate)) + "</span>" + rows +
        '<span class="chart-tip__row chart-tip__total"><strong>' + esc(FH_NUM(total)) + "</strong> total</span>";
      out +=
        '<rect class="bar-hit" x="' + (padL + i * bw).toFixed(1) + '" y="' + padT +
        '" width="' + bw.toFixed(1) + '" height="' + ih +
        '" fill="transparent" pointer-events="all" data-b="' + i +
        '" data-tip="' + escQ(html) + '"/>';
    });
    // x labels: first, middle, last (single bucket gets one label)
    const labelIdx = n === 1 ? [0] : [0, Math.floor(n / 2), n - 1];
    labelIdx.forEach((i, k) => {
      if (i < 0 || i >= n) return;
      const x = padL + i * bw + bw / 2;
      const anchor = n === 1 ? "middle" : k === 0 ? "start" : k === 2 ? "end" : "middle";
      out +=
        '<text x="' + x.toFixed(1) + '" y="' + (H - 6) + '" text-anchor="' + anchor +
        '" font-size="10" fill="var(--meta)" font-family="var(--font-mono)">' + esc(fmtTime(buckets[i].t, opts.xWithDate)) + "</text>";
    });
    out += "</svg>";
    return out;
  };

  /* Distribution bar chart: one bar per item (histogram-style).
   * items: [{label, value, color?, tip? (pre-escaped HTML tooltip payload)}]
   * opts: { height, ariaLabel, labelIdx, markers? } — labelIdx picks which x
   * labels draw (default: evenly spaced, first and last included).
   * markers: [{pos, label, color?}] draws dashed reference lines at fractional
   * bin positions (i + fraction-within-bin, 0..n) with staggered top labels;
   * annotation-only (pointer-events none), hover still targets the bars.
   * Interactive: hover dims the other bars and shows the tip (C.bind). */
  C.bars = function (items, opts) {
    opts = opts || {};
    const W = 860;
    const H = opts.height || 220;
    const padL = 52;
    const padR = 14;
    const padT = 12;
    const padB = 24;
    const iw = W - padL - padR;
    const ih = H - padT - padB;
    const n = items.length || 1;
    const bw = iw / n;

    let max = 0;
    for (const it of items) {
      if (it.value > max) max = it.value;
    }
    // Whole-number y axis (step 1/2/5/10/…) like the area chart.
    const step = yStep(max, 4);
    const lines = Math.max(1, Math.ceil(max / step));
    max = step * lines;

    let out =
      '<svg viewBox="0 0 ' + W + " " + H + '" role="img" data-fhc="bars" aria-label="' +
      esc(opts.ariaLabel || "Bar chart") + '">';
    for (let i = 0; i <= lines; i++) {
      const v = step * i;
      const y = padT + ih - (v / max) * ih;
      out +=
        '<line x1="' + padL + '" y1="' + y.toFixed(1) + '" x2="' + (W - padR) + '" y2="' + y.toFixed(1) +
        '" stroke="var(--border)" stroke-width="1"' + (i === 0 ? "" : ' stroke-dasharray="3 5"') + "/>";
      out +=
        '<text x="' + (padL - 8) + '" y="' + (y + 3.5).toFixed(1) + '" text-anchor="end" font-size="10" fill="var(--meta)" font-family="var(--font-mono)">' +
        yLabel(v) + "</text>";
    }
    items.forEach(function (it, i) {
      if (!(it.value > 0)) return;
      const x = padL + i * bw + bw * 0.14;
      const h = (it.value / max) * ih;
      out +=
        '<rect class="bar-seg" data-b="' + i + '" x="' + x.toFixed(1) + '" y="' + (padT + ih - h).toFixed(1) +
        '" width="' + (bw * 0.72).toFixed(1) + '" height="' + Math.max(1, h).toFixed(1) + '" rx="1.5" fill="' +
        (it.color || "var(--accent)") + '" fill-opacity="0.9"/>';
    });
    // Invisible hover target per bar + prebuilt tooltip payload.
    items.forEach(function (it, i) {
      out +=
        '<rect class="bar-hit" x="' + (padL + i * bw).toFixed(1) + '" y="' + padT +
        '" width="' + bw.toFixed(1) + '" height="' + ih +
        '" fill="transparent" pointer-events="all" data-b="' + i +
        '" data-tip="' + escQ(it.tip || "") + '"/>';
    });
    // Annotation markers: dashed reference lines + staggered top labels.
    if (opts.markers && opts.markers.length) {
      opts.markers.forEach(function (m, k) {
        const pos = Math.min(n, Math.max(0, m.pos || 0));
        const x = padL + pos * bw;
        const color = m.color || "var(--warn)";
        out +=
          '<line x1="' + x.toFixed(1) + '" y1="' + padT + '" x2="' + x.toFixed(1) +
          '" y2="' + (padT + ih) + '" stroke="' + color +
          '" stroke-width="1.5" stroke-dasharray="4 4" pointer-events="none"/>';
        const anchor = x > W - padR - 46 ? "end" : "start";
        out +=
          '<text x="' + (anchor === "end" ? x - 4 : x + 4).toFixed(1) +
          '" y="' + (padT + 9 + (k % 3) * 12) + '" text-anchor="' + anchor +
          '" font-size="10" fill="' + color + '" font-family="var(--font-mono)" ' +
          'pointer-events="none" class="chart-marker-label">' +
          esc(m.label || "") + "</text>";
      });
    }
    let labelIdx = opts.labelIdx;
    if (!labelIdx) {
      labelIdx = [];
      const want = Math.min(7, n);
      for (let k = 0; k < want; k++) {
        const i = Math.round((k * (n - 1)) / (want - 1 || 1));
        if (labelIdx.indexOf(i) === -1) labelIdx.push(i);
      }
    }
    labelIdx.forEach(function (i, k) {
      if (i < 0 || i >= n) return;
      const x = padL + i * bw + bw / 2;
      const anchor = k === 0 ? "start" : k === labelIdx.length - 1 ? "end" : "middle";
      out +=
        '<text x="' + x.toFixed(1) + '" y="' + (H - 6) + '" text-anchor="' + anchor +
        '" font-size="10" fill="var(--meta)" font-family="var(--font-mono)">' + esc(items[i].label || "") + "</text>";
    });
    out += "</svg>";
    return out;
  };

  /* Donut with center label. items: [{name, value, color, cls?}]
   * Interactive: hovering a slice dims the others and swaps the center label
   * to that slice (C.bind). */
  C.donut = function (items, opts) {
    opts = opts || {};
    const size = opts.size || 180;
    const rOuter = size / 2 - 6;
    const rInner = rOuter - (opts.band || 18);
    const cx = size / 2;
    const cy = size / 2;
    const total = items.reduce((a, b) => a + b.value, 0) || 1;
    let out =
      '<svg viewBox="0 0 ' + size + " " + size + '" role="img" data-fhc="donut" class="donut-svg" aria-label="' +
      esc(opts.ariaLabel || "Donut chart") + '" data-maxw="' + size + '">';
    const circ = 2 * Math.PI * ((rOuter + rInner) / 2);
    const band = rOuter - rInner;
    let offset = 0;
    for (const it of items) {
      const frac = it.value / total;
      const dash = frac * circ;
      out +=
        '<circle class="donut-seg' + (it.cls ? " " + it.cls : "") + '" cx="' + cx + '" cy="' + cy + '" r="' + ((rOuter + rInner) / 2).toFixed(2) +
        '" fill="none" stroke="' + it.color + '" stroke-width="' + band +
        '" stroke-dasharray="' + Math.max(0, dash - 1.5).toFixed(2) + " " + (circ - dash + 1.5).toFixed(2) +
        '" stroke-dashoffset="' + (-offset + circ / 4).toFixed(2) + '" transform="rotate(0 ' + cx + " " + cy + ')"' +
        ' data-name="' + escQ(it.name || "") + '" data-pct="' + escQ(Math.round(frac * 1000) / 10 + "%") + '"/>';
      offset += dash;
    }
    if (opts.centerTop || opts.centerBottom) {
      const topSize = opts.centerSize || 20;
      const subSize = opts.centerSubSize || 10;
      out +=
        '<text class="donut-center-top" data-default="' + escQ(opts.centerTop || "") + '" x="' + cx + '" y="' + (cy - 2) + '" text-anchor="middle" font-size="' + topSize + '" font-weight="600" fill="var(--fg)" font-family="var(--font-mono)">' +
        esc(opts.centerTop || "") + "</text>";
      out +=
        '<text class="donut-center-bottom" data-default="' + escQ(opts.centerBottom || "") + '" x="' + cx + '" y="' + (cy + topSize * 0.8) + '" text-anchor="middle" font-size="' + subSize + '" fill="var(--meta)">' +
        esc(opts.centerBottom || "") + "</text>";
    }
    out += "</svg>";
    return out;
  };

  /* Sparkline: values array -> svg string, with a soft fill under the line. */
  C.spark = function (values, color) {
    const W = 200;
    const H = 28;
    const color_ = color || "var(--accent)";
    const max = Math.max(...values, 1);
    const min = Math.min(...values, 0);
    const span = Math.max(0.0001, max - min);
    const pts = values.map((v, i) => {
      const x = (i / (values.length - 1 || 1)) * W;
      const y = H - 2 - ((v - min) / span) * (H - 4);
      return x.toFixed(1) + "," + y.toFixed(1);
    });
    const lastX = pts.length ? pts[pts.length - 1].split(",")[0] : 0;
    return (
      '<svg viewBox="0 0 ' + W + " " + H + '" preserveAspectRatio="none" aria-hidden="true">' +
      '<polygon points="' + pts.join(" ") + " " + lastX + "," + H + " 0," + H + '" fill="' + color_ +
      '" fill-opacity="0.12" stroke="none"/>' +
      '<polyline points="' + pts.join(" ") + '" fill="none" stroke="' + color_ +
      '" stroke-width="1.5" stroke-linejoin="round" stroke-linecap="round"/>' +
      "</svg>"
    );
  };

  // ---------- hover binding ----------
  // Called by pages after they insert chart markup: C.bind(content). Each svg
  // carries data-fhc; the handlers drive FH.tip (app.js) and in-svg cues.

  // Keyboard access: each chart svg is a single tab stop (tabindex="0"). Focus
  // lands on the first slot and shows its cue + tooltip; Arrow/Home/End move
  // between slots; Escape hides the cue. There is no pointer position, so the
  // tip anchors on the slot's own rect. One tab stop per chart, not per slot.
  function keyboardNav(svg, hits, show, hide) {
    if (!hits.length) return;
    svg.setAttribute("tabindex", "0");
    let idx = -1;
    function anchor(hit) {
      const r = hit.getBoundingClientRect();
      return { x: r.left + r.width / 2, y: r.top + r.height / 2 };
    }
    function go(i) {
      idx = Math.max(0, Math.min(hits.length - 1, i));
      show(hits[idx], anchor(hits[idx]));
    }
    svg.addEventListener("focus", function () {
      go(idx < 0 ? 0 : idx);
    });
    svg.addEventListener("blur", function () {
      idx = -1;
      hide();
    });
    svg.addEventListener("keydown", function (e) {
      if (e.key === "Escape") {
        hide();
        return;
      }
      let next = -1;
      if (e.key === "ArrowRight" || e.key === "ArrowDown") next = idx + 1;
      else if (e.key === "ArrowLeft" || e.key === "ArrowUp") next = idx - 1;
      else if (e.key === "Home") next = 0;
      else if (e.key === "End") next = hits.length - 1;
      if (next >= 0) {
        e.preventDefault();
        go(next);
      }
    });
  }

  function bindArea(svg) {
    const xline = svg.querySelector(".area-x");
    const dot = svg.querySelector(".area-dot");
    const hits = Array.prototype.slice.call(svg.querySelectorAll(".area-hit"));

    function cue(hit) {
      const hx = hit.getAttribute("data-x");
      if (xline) {
        xline.setAttribute("x1", hx);
        xline.setAttribute("x2", hx);
        xline.setAttribute("visibility", "visible");
      }
      if (dot) {
        dot.setAttribute("cx", hx);
        dot.setAttribute("cy", hit.getAttribute("data-y"));
        dot.setAttribute("visibility", "visible");
      }
    }
    function uncue() {
      if (xline) xline.setAttribute("visibility", "hidden");
      if (dot) dot.setAttribute("visibility", "hidden");
    }
    function tipFor(hit, pt) {
      const t = tip();
      if (!t) return;
      const multi = hit.getAttribute("data-multi");
      if (multi) {
        let rows;
        try { rows = JSON.parse(multi); } catch { rows = []; }
        let html =
          '<span class="chart-tip__muted">' + esc(hit.getAttribute("data-label")) + "</span>";
        for (const row of rows) {
          html +=
            '<span class="chart-tip__row"><span class="chart-tip__dot" data-c="' + esc(row.c) + '"></span>' +
            esc(row.n) + ": <strong>" + esc(row.v) + "</strong></span>";
        }
        t.show(html, pt.x, pt.y, svg.getBoundingClientRect().top);
      } else {
        const name = hit.getAttribute("data-name");
        t.show(
          '<span class="chart-tip__muted">' + esc(hit.getAttribute("data-label")) + "</span> " +
          "<strong>" + esc(hit.getAttribute("data-value")) + "</strong>" +
          (name ? " " + esc(name) : ""),
          pt.x, pt.y, svg.getBoundingClientRect().top
        );
      }
    }

    hits.forEach(function (hit) {
      hit.addEventListener("mouseenter", function (e) {
        cue(hit);
        tipFor(hit, { x: e.clientX, y: e.clientY });
      });
      hit.addEventListener("mousemove", function (e) {
        const t = tip();
        if (t) t.move(e.clientX, e.clientY);
      });
      hit.addEventListener("mouseleave", function () {
        uncue();
        const t = tip();
        if (t) t.hide();
      });
    });
    keyboardNav(
      svg,
      hits,
      function (hit, pt) { cue(hit); tipFor(hit, pt); },
      function () { uncue(); const t = tip(); if (t) t.hide(); }
    );
  }

  function bindBars(svg) {
    const segs = svg.querySelectorAll(".bar-seg");
    const hits = Array.prototype.slice.call(svg.querySelectorAll(".bar-hit"));
    function dim(bi) {
      segs.forEach(function (s) {
        s.style.opacity = s.getAttribute("data-b") === bi ? "1" : "0.35";
      });
    }
    function undim() {
      segs.forEach(function (s) {
        s.style.opacity = "";
      });
    }
    hits.forEach(function (hit) {
      const bi = hit.getAttribute("data-b");
      hit.addEventListener("mouseenter", function (e) {
        dim(bi);
        const t = tip();
        if (t) t.show(hit.getAttribute("data-tip"), e.clientX, e.clientY, svg.getBoundingClientRect().top);
      });
      hit.addEventListener("mousemove", function (e) {
        const t = tip();
        if (t) t.move(e.clientX, e.clientY);
      });
      hit.addEventListener("mouseleave", function () {
        undim();
        const t = tip();
        if (t) t.hide();
      });
    });
    keyboardNav(
      svg,
      hits,
      function (hit, pt) {
        dim(hit.getAttribute("data-b"));
        const t = tip();
        if (t) t.show(hit.getAttribute("data-tip"), pt.x, pt.y, svg.getBoundingClientRect().top);
      },
      function () { undim(); const t = tip(); if (t) t.hide(); }
    );
  }

  function bindDonut(svg) {
    const top = svg.querySelector(".donut-center-top");
    const bottom = svg.querySelector(".donut-center-bottom");
    const segs = Array.prototype.slice.call(svg.querySelectorAll(".donut-seg"));
    function label(seg) {
      if (top) top.textContent = seg.getAttribute("data-pct") || "";
      if (bottom) bottom.textContent = seg.getAttribute("data-name") || "";
    }
    function relabel() {
      if (top) top.textContent = top.getAttribute("data-default") || "";
      if (bottom) bottom.textContent = bottom.getAttribute("data-default") || "";
    }
    segs.forEach(function (seg) {
      seg.addEventListener("mouseenter", function () {
        label(seg);
      });
      seg.addEventListener("mouseleave", relabel);
    });
    // Donut slices carry no tooltip payload (parity with hover): keyboard focus
    // swaps the center label to the focused slice instead.
    keyboardNav(svg, segs, function (seg) { label(seg); }, relabel);
  }

  C.bind = function (root) {
    if (!root || !root.querySelectorAll) return;
    root.querySelectorAll("svg[data-fhc]").forEach(function (svg) {
      const kind = svg.getAttribute("data-fhc");
      if (kind === "area") bindArea(svg);
      else if (kind === "bars") bindBars(svg);
      else if (kind === "donut") bindDonut(svg);
    });
  };
})();
