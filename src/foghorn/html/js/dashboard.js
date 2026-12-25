/* dashboard.js — Overview page. Live data from the Foghorn admin API:
 *   GET /api/v1/stats            KPIs, response mix, top lists
 *   GET /api/v1/upstream_status  upstream posture
 *   GET /api/v1/cache            cache summary + stores
 *   GET /api/v1/query_log/aggregate  per-bucket throughput + hit rate
 *                                    (group_by=status) + latency trend
 * The page owns its own loading/error/empty state (the global demo state
 * switcher is gone); refresh from the topbar invalidates the caches. */
(function () {
  "use strict";
  const FH = window.FH;
  const C = window.FHCharts;
  const content = FH.boot();

  const RCODE_COLORS = {
    NOERROR: "var(--accent)",
    NXDOMAIN: "var(--warn)",
    SERVFAIL: "var(--danger)",
    REFUSED: "var(--meta)",
    NODATA: "var(--fg-2)",
    FORMERR: "var(--danger)",
  };

  // Extended DNS Error (EDE) code labels and hover tooltips for the dashboard
  // counters. Codes follow RFC 8914; tooltips cover the codes foghorn surfaces
  // most often. Clicking a row opens the query log filtered to that ede_code.
  const EDE_CODE_LABELS = {
    0: "Other",
    1: "Unsupported DNSKEY Algorithm",
    2: "Unsupported DS Digest Type",
    3: "Stale Answer",
    4: "Forged Answer",
    5: "DNSSEC Indeterminate",
    6: "DNSSEC Bogus",
    7: "Signature Expired",
    8: "Signature Not Yet Valid",
    9: "DNSKEY Missing",
    10: "RRSIGs Missing",
    11: "No Zone Key Bit Set",
    12: "NSEC Missing",
    13: "Cached Error",
    14: "Not Ready",
    15: "Blocked",
    16: "Censored",
    17: "Filtered",
    18: "Prohibited",
    19: "Stale NXDOMAIN Answer",
    20: "Not Authoritative",
    21: "Not Supported",
    22: "No Reachable Authority",
    23: "Network Error",
    24: "Invalid Data",
  };
  const STATS_TOOLTIPS = {
    ede_0: "Extended DNS Error code 0 (Other); generic internal failure or unexpected resolver error.",
    ede_6: "Extended DNS Error code 6 (DNSSEC Bogus); validation failed for the response.",
    ede_14: "Extended DNS Error code 14 (Not Ready); commonly used for policy or rate-limit style denies.",
    ede_15: "Extended DNS Error code 15 (Blocked); query was blocked by policy.",
    ede_23: "Extended DNS Error code 23 (Network Error); all configured upstreams failed.",
  };

  // Open the query-log page with the given filters pre-applied (deep link).
  // Used by EDE rows: openQueryLogWithFilters({ ede_code: edeCodeValue });
  function openQueryLogWithFilters(filters) {
    const sp = new URLSearchParams();
    if (filters && typeof filters === "object") {
      Object.keys(filters).forEach(function (k) {
        const v = filters[k];
        if (v === undefined || v === null || v === "") return;
        sp.set(k, String(v));
      });
    }
    const qs = sp.toString();
    window.location.href = "query-log.html" + (qs ? "?" + qs : "");
  }

  function formatEdeKey(key) {
    const m = String(key || "").match(/^ede_(\d+)$/i);
    if (!m) return String(key || "");
    const code = Number(m[1]);
    const label = EDE_CODE_LABELS[code];
    return label ? label + " (ede_" + code + ")" : "ede_" + code;
  }

  function edeMappingFromStats(s) {
    const out = {};
    const ede = s && typeof s.ede === "object" && s.ede ? s.ede : null;
    if (ede) {
      Object.keys(ede).forEach(function (k) {
        const n = Number(ede[k]);
        if (n > 0) out[k] = n;
      });
      return out;
    }
    const totals = (s && s.totals) || {};
    Object.keys(totals).forEach(function (k) {
      if (!/^ede_\d+$/i.test(k)) return;
      const n = Number(totals[k]);
      if (n > 0) out[k] = n;
    });
    return out;
  }

  // Range -> aggregation window and bucket size for query_log/aggregate.
  const RANGES = {
    "1h": { seconds: 3600, interval: 2, units: "minutes" },
    "6h": { seconds: 21600, interval: 10, units: "minutes" },
    "24h": { seconds: 86400, interval: 30, units: "minutes" },
    "7d": { seconds: 604800, interval: 4, units: "hours" },
  };
  const RANGE_IDS = Object.keys(RANGES);
  const UNIT_SECONDS = { second: 1, seconds: 1, minute: 60, minutes: 60, hour: 3600, hours: 3600, day: 86400, days: 86400 };

  let range = "24h";
  let topTab = "domains";

  // Live caches: page payload plus the per-range KPI history.
  let cache = null; // { stats, upstreams, cacheInfo }
  let err = null; // ApiError when the core fetch failed
  let inflight = null;
  // Per-range KPI history: throughput points + sparse status counts used to
  // derive hit rate; dense items carry avg/max latency when the backend has
  // per-query timing (latency_ms column).
  const histCache = {}; // range -> "pending" | Error | { points, rate, lat }
  // Area charts drawn in narrow grid cells: each populated chart registers its
  // series+opts here, and fitAreaCharts() redraws it at the measured container
  // width after render so it draws 1:1 and fills its panel (see fitAreaCharts).
  let areaFits = [];

  function isoZ(d) {
    return d.toISOString().replace(/\.\d{3}Z$/, "Z");
  }

  function pairs(list) {
    return (list || []).map(function (p) {
      return { name: p[0], count: p[1] };
    });
  }

  // ---------- loading ----------
  // One range costs three aggregate calls (plain + status breakdown +
  // server breakdown); the derived series are cached together so throughput,
  // hit rate, the latency trend and the server share share one loading/error
  // state and one retry.
  function loadHist(r) {
    if (histCache[r] !== undefined) return;
    histCache[r] = "pending";
    const cfg = RANGES[r];
    const end = new Date();
    const start = new Date(end.getTime() - cfg.seconds * 1000);
    const base =
      "interval=" + cfg.interval +
      "&interval_units=" + cfg.units +
      "&start=" + encodeURIComponent(isoZ(start)) +
      "&end=" + encodeURIComponent(isoZ(end));
    // Bucket width is interval × unit; rate = count / bucket seconds.
    const perSec = (cfg.interval || 1) * (UNIT_SECONDS[cfg.units] || 60);
    Promise.all([
      FH.api.json("/api/v1/query_log/aggregate?" + base),
      FH.api.json("/api/v1/query_log/aggregate?" + base + "&group_by=status"),
      FH.api.json("/api/v1/query_log/aggregate?" + base + "&group_by=server_id"),
    ]).then(
      function (res) {
        histCache[r] = deriveHist(res[0], res[1], res[2], perSec);
        render();
      },
      function (e) {
        histCache[r] = e instanceof Error ? e : new Error(String(e));
        render();
      }
    );
  }

  // Derive the per-bucket series from the three aggregate payloads:
  //   points — queries per second (dense, from the plain call)
  //   rate   — cache_hit share of all queries, in percent (sparse call)
  //   lat    — avg latency per bucket in ms; null when the backend recorded
  //            no per-query timing (old rows, or track_latency off)
  //   p50/p90/p99 — nearest-rank latency percentiles per bucket in ms, null
  //            for buckets without samples; missing entirely on servers that
  //            predate percentile aggregation
  //   servers — query totals per server_id summed across buckets, newest
  //            dimension last; hasServerDim false when the server ignored
  //            group_by=server_id (dense fallback), so the donut panel can
  //            say the breakdown is unavailable instead of inventing one
  //            slice. NULL groups are rows recorded before stamping existed
  //            and are labelled "unknown".
  function deriveHist(plainBody, groupedBody, serverBody, perSec) {
    const plain = (plainBody && plainBody.items) || [];
    const grouped = (groupedBody && groupedBody.items) || [];
    const points = plain.map(function (b) {
      return { t: b.bucket_start_ts, v: Math.round((b.count / perSec) * 100) / 100 };
    });
    const lat = plain.map(function (b) {
      const a = b.avg_latency_ms;
      return { t: b.bucket_start_ts, v: typeof a === "number" ? a : null };
    });
    function pctSeries(key) {
      return plain.map(function (b) {
        const v = b[key];
        return { t: b.bucket_start_ts, v: typeof v === "number" ? v : null };
      });
    }
    const p50 = pctSeries("p50_ms");
    const p90 = pctSeries("p90_ms");
    const p99 = pctSeries("p99_ms");
    const byBucket = new Map();
    grouped.forEach(function (b) {
      const t = b.bucket_start_ts;
      if (!byBucket.has(t)) byBucket.set(t, { hits: 0, total: 0 });
      const rec = byBucket.get(t);
      rec.total += b.count || 0;
      if (b.group === "cache_hit") rec.hits += b.count || 0;
    });
    const rate = [];
    byBucket.forEach(function (rec, t) {
      rate.push({
        t: t,
        v: rec.total > 0 ? Math.round((rec.hits / rec.total) * 1000) / 10 : 0,
      });
    });
    rate.sort(function (a, b) { return a.t - b.t; });

    const servers = new Map();
    let hasServerDim = false;
    ((serverBody && serverBody.items) || []).forEach(function (b) {
      if (!("group" in b)) return;
      hasServerDim = true;
      const name =
        b.group === null || b.group === undefined || b.group === ""
          ? "unknown"
          : String(b.group);
      servers.set(name, (servers.get(name) || 0) + (b.count || 0));
    });

    return {
      points: points,
      rate: rate,
      lat: lat,
      p50: p50,
      p90: p90,
      p99: p99,
      servers: Array.from(servers, function (e) {
        return { name: e[0], value: e[1] };
      }).sort(function (a, b) { return b.value - a.value; }),
      hasServerDim: hasServerDim,
    };
  }

  function load(force) {
    if (inflight) return;
    if (force) {
      cache = null;
      err = null;
    }
    inflight = Promise.all([
      FH.api.json("/api/v1/stats?top=10"),
      FH.api.json("/api/v1/upstream_status"),
      FH.api.json("/api/v1/cache"),
    ]).then(
      function (res) {
        cache = { stats: res[0], upstreams: res[1], cacheInfo: res[2] };
        err = null;
        inflight = null;
        render();
        loadHist(range);
      },
      function (e) {
        err = e;
        inflight = null;
        render();
      }
    );
  }

  // ---------- view model ----------
  function view() {
    const s = cache.stats || {};
    const totals = s.totals || {};
    const hits = totals.cache_hits || 0;
    const misses = totals.cache_misses || 0;
    const lat = s.latency || {};
    const uniq = s.uniques || {};
    const ups = cache.upstreams || {};
    return {
      total: totals.total_queries || 0,
      totals: totals,
      hits: hits,
      misses: misses,
      hitRatio: hits + misses ? hits / (hits + misses) : 0,
      avgMs: lat.avg_ms || 0,
      p99Ms: lat.p99_ms || 0,
      latStats: lat,
      // Per-bin latency distribution (null when the server tracks no latency).
      buckets: s.latency_buckets || null,
      latCount: lat.count || 0,
      clients: uniq.clients || 0,
      domains: uniq.domains || 0,
      rcodes: s.rcodes || {},
      qtypes: s.qtypes || {},
      cacheInfo: cache.cacheInfo || {},
      strategy: ups.strategy || "",
      upstreams: (ups.items || []).map(function (u) {
        return {
          id: u.id,
          role: u.role === "backup" ? "backup" : "primary",
          state: u.state,
          fail: u.fail_count || 0,
          run: u.run_query_count || 0,
          err: u.last_error || null,
          downUntil: u.down_until || null,
        };
      }),
      top: {
        domains: pairs(s.top_domains),
        clients: pairs(s.top_clients),
        subdomains: pairs(s.top_subdomains),
      },
      ede: edeMappingFromStats(s),
    };
  }

  // ---------- panels ----------
  // One uniform card shape across the strip: label, value, one muted sub.
  function kpi(label, value, sub, tone) {
    return (
      '<div class="kpi">' +
      '<span class="kpi__label">' + FH.esc(label) + "</span>" +
      '<span class="kpi__value">' + value + "</span>" +
      (sub ? '<span class="kpi__delta' + (tone ? " kpi__delta--" + tone : "") + '">' + sub + "</span>" : "") +
      "</div>"
    );
  }

  // Green = primary serving, blue = backup on standby, amber/red = trouble.
  function dotClass(u) {
    if (u.state !== "up") return u.state === "down" ? " dot--danger" : " dot--warn";
    return u.role === "backup" ? " dot--info" : "";
  }

  function kpiStrip(v) {
    const upCount = v.upstreams.filter((u) => u.state === "up").length;
    const downCount = v.upstreams.length - upCount;
    // Six uniform cards so the strip scans at a glance. The sparkline, the
    // ring gauge and the upstream dot grid duplicated the traffic, hit-rate
    // and upstream panels below — the strip carries the numbers, the panels
    // carry the shapes.
    return (
      '<section class="grid grid--kpi" aria-label="Key metrics" data-body="kpi">' +
      kpi("Total queries", FH.fmt(v.total), "since first query") +
      kpi(
        "Cache hit ratio",
        (v.hitRatio * 100).toFixed(0) + "%",
        FH.fmt(v.hits) + " hits · " + FH.fmt(v.misses) + " misses"
      ) +
      kpi("Avg latency", v.avgMs.toFixed(1) + " ms", "p99 " + v.p99Ms.toFixed(1) + " ms") +
      kpi("Unique clients", FH.fmt(v.clients), "distinct client IPs") +
      kpi("Unique domains", FH.fmt(v.domains), "distinct domain names") +
      kpi(
        "Upstreams",
        v.upstreams.length ? upCount + " / " + v.upstreams.length + " up" : "none configured",
        v.upstreams.length ? (downCount ? downCount + " degraded or down" : "all reachable") : "add upstreams in the config",
        v.upstreams.length && downCount ? "down" : "up"
      ) +
      "</section>"
    );
  }

  function trafficPanel() {
    const hist = histCache[range];
    let body;
    if (hist instanceof Error) {
      body = FH.stateBlock("error", {
        title: "Throughput unavailable",
        text: "Could not load throughput for the " + range + " range: " + hist.message,
        action: '<button class="btn" type="button" data-hist-retry>Retry</button>',
      });
    } else if (hist === undefined || hist === "pending") {
      body = FH.skeletonChart(260);
    } else if (!hist.points.length) {
      body = '<p class="panel__empty">No queries recorded in the last ' + range + ".</p>";
    } else {
      body =
        C.area([{ name: "qps", color: "var(--accent)", points: hist.points }], {
          height: 260,
          ariaLabel: "Queries per second over the selected range",
          xWithDate: range === "7d",
        }) +
        '<div class="legend legend--mt"><span class="legend__item"><span class="legend__dot legend__dot--accent"></span>qps</span></div>';
    }
    return (
      '<section class="panel" aria-label="Query throughput" data-body="traffic">' +
      '<div class="panel__head">' +
      '<div><span class="panel__title">Query throughput</span> ' +
      '<span class="panel__sub">queries per second</span></div>' +
      '<div class="panel__actions">' +
      '<div class="segmented" role="group" aria-label="Time range">' +
      RANGE_IDS.map(
        (r) =>
          '<button type="button" data-range="' + r + '" aria-pressed="' + (r === range) + '">' + r + "</button>"
      ).join("") +
      "</div></div></div>" +
      '<div class="panel__body chart-wrap">' + body + "</div>" +
      "</section>"
    );
  }

  // Cache hit rate over the selected range: the share of queries answered
  // from cache per bucket, derived from the group_by=status aggregate call.
  // Five states: loading skeleton, error, no queries in range, no status
  // breakdown (older server without the status dimension), populated chart.
  function hitRatePanel() {
    const hist = histCache[range];
    let body;
    if (hist instanceof Error) {
      body = FH.stateBlock("error", {
        title: "Hit rate unavailable",
        text: "Could not load the status breakdown for the " + range + " range: " + hist.message,
        action: '<button class="btn" type="button" data-hist-retry>Retry</button>',
      });
    } else if (hist === undefined || hist === "pending") {
      body = FH.skeletonChart(200);
    } else if (!hist.points.length) {
      body = '<p class="panel__empty">No queries recorded in the last ' + range + ".</p>";
    } else if (!hist.rate.length) {
      body = '<p class="panel__empty">No status breakdown for the ' + range + " range — the server may not support grouping by status.</p>";
    } else {
      const series = [{ name: "hit rate", color: "var(--success)", points: hist.rate }];
      const opts = {
        height: 200,
        yUnit: "%",
        unit: "%",
        ariaLabel: "Cache hit rate over the selected range",
        xWithDate: range === "7d",
      };
      areaFits.push({ panel: "hitrate", ariaLabel: opts.ariaLabel, series: series, opts: opts });
      body =
        C.area(series, opts) +
        '<div class="legend legend--mt"><span class="legend__item"><span class="legend__dot legend__dot--success"></span>cache hits / all queries</span></div>';
    }
    return (
      '<section class="panel" aria-label="Cache hit rate" data-body="hitrate">' +
      '<div class="panel__head">' +
      '<div><span class="panel__title">Cache hit rate</span>' +
      '<span class="panel__sub">per bucket · last ' + range + "</span></div>" +
      "</div>" +
      '<div class="panel__body chart-wrap">' + body + "</div>" +
      "</section>"
    );
  }

  // Resolution time per bucket over the selected range: p50/p90/p99
  // percentile lines when the server provides them, falling back to a single
  // avg line on servers that predate percentile aggregation. Buckets without
  // recorded latency (old rows, or track_latency off) are dropped per series,
  // so lines only span buckets that actually have samples. The y axis is
  // logarithmic (ms) so single-ms buckets and multi-second spikes stay
  // readable on one chart.
  function latencyTrendPanel() {
    const hist = histCache[range];
    let sub = "avg ms per bucket · last " + range;
    let body;
    if (hist instanceof Error) {
      body = FH.stateBlock("error", {
        title: "Latency trend unavailable",
        text: "Could not load the latency trend for the " + range + " range: " + hist.message,
        action: '<button class="btn" type="button" data-hist-retry>Retry</button>',
      });
    } else if (hist === undefined || hist === "pending") {
      body = FH.skeletonChart(200);
    } else if (!hist.points.length) {
      body = '<p class="panel__empty">No queries recorded in the last ' + range + ".</p>";
    } else {
      const hasPct =
        hist.p50 && hist.p50.some(function (p) { return p.v !== null; });
      if (hasPct) {
        sub = "p50/p90/p99 ms per bucket · log scale · last " + range;
        const keep = function (p) { return p.v !== null; };
        const series = [
          { name: "p50", color: "var(--accent)", points: hist.p50.filter(keep) },
          { name: "p90", color: "var(--warn)", points: hist.p90.filter(keep) },
          { name: "p99", color: "var(--danger)", points: hist.p99.filter(keep) },
        ];
        const opts = {
          height: 200,
          unit: " ms",
          logY: true,
          ariaLabel: "Latency percentiles p50, p90 and p99 over the selected range, logarithmic y axis",
          xWithDate: range === "7d",
        };
        areaFits.push({ panel: "latencytrend", ariaLabel: opts.ariaLabel, series: series, opts: opts });
        body =
          C.area(series, opts) +
          '<div class="legend legend--mt">' +
          '<span class="legend__item"><span class="legend__dot legend__dot--accent"></span>p50</span>' +
          '<span class="legend__item"><span class="legend__dot legend__dot--warn"></span>p90</span>' +
          '<span class="legend__item"><span class="legend__dot legend__dot--danger"></span>p99</span>' +
          "</div>";
      } else {
        const pts = hist.lat.filter(function (p) { return p.v !== null; });
        if (!pts.length) {
          body = '<p class="panel__empty">No latency samples in the last ' + range + " — foghorn may not be recording query latency.</p>";
        } else {
          sub = "avg ms per bucket · log scale · last " + range;
          const series = [{ name: "avg latency", color: "var(--warn)", points: pts }];
          const opts = {
            height: 200,
            unit: " ms",
            logY: true,
            ariaLabel: "Average latency over the selected range, logarithmic y axis",
            xWithDate: range === "7d",
          };
          areaFits.push({ panel: "latencytrend", ariaLabel: opts.ariaLabel, series: series, opts: opts });
          body =
            C.area(series, opts) +
            '<div class="legend legend--mt"><span class="legend__item"><span class="legend__dot legend__dot--warn"></span>avg resolution time (ms)</span></div>';
        }
      }
    }
    return (
      '<section class="panel" aria-label="Latency trend" data-body="latencytrend">' +
      '<div class="panel__head">' +
      '<div><span class="panel__title">Latency trend</span>' +
      '<span class="panel__sub">' + sub + "</span></div>" +
      "</div>" +
      '<div class="panel__body chart-wrap">' + body + "</div>" +
      "</section>"
    );
  }

  // Server share of the selected range: one donut slice per server_id, the
  // grouped aggregate summed across buckets. Rows recorded before server
  // stamping existed group under "unknown". Five states: loading skeleton,
  // error, no queries in range, server without the server_id dimension, and
  // the populated donut (single-server and all-unknown are the edge cases —
  // both render one full slice).
  function serverSharePanel() {
    const hist = histCache[range];
    let body;
    if (hist instanceof Error) {
      body = FH.stateBlock("error", {
        title: "Server share unavailable",
        text: "Could not load the server breakdown for the " + range + " range: " + hist.message,
        action: '<button class="btn" type="button" data-hist-retry>Retry</button>',
      });
    } else if (hist === undefined || hist === "pending") {
      body = FH.skeletonChart(200);
    } else if (!hist.points.length) {
      body = '<p class="panel__empty">No queries recorded in the last ' + range + ".</p>";
    } else if (!hist.hasServerDim || !hist.servers.length) {
      body = '<p class="panel__empty">No server breakdown for the ' + range + " range — the server may not stamp or group by server_id.</p>";
    } else {
      const total = hist.servers.reduce(function (a, b) { return a + b.value; }, 0) || 1;
      const items = hist.servers.slice(0, 6).map(function (it, i) {
        return {
          name: it.name,
          value: it.value,
          color: SERVER_PALETTE[i % SERVER_PALETTE.length],
        };
      });
      body =
        C.donut(items, {
          size: 150,
          centerTop: Math.round((items[0].value / total) * 100) + "%",
          centerBottom: items[0].name,
          ariaLabel: "Server share of queries in the selected range",
        }) +
        mixLegend(items, total);
    }
    return (
      '<section class="panel" aria-label="Server share" data-body="servershare">' +
      '<div class="panel__head">' +
      '<div><span class="panel__title">Server share</span>' +
      '<span class="panel__sub">queries per server · last ' + range + "</span></div>" +
      "</div>" +
      '<div class="panel__body chart-wrap">' + body + "</div>" +
      "</section>"
    );
  }

  // Latency distribution: histogram bins from the server's cumulative
  // histogram (latency_buckets). Log-ms bins; the last entry is the overflow
  // bin (>= 10 s, upper_ms null). Five states: loading skeleton (page level),
  // tracking off, no samples yet, populated chart, and the edge case where
  // every sample sits in one bin (chart still draws the full bin row).
  // X ticks on powers of ten; 10 s is skipped because the overflow bin right
  // beside it carries the "≥ 10 s" label and the two would collide.
  const LAT_TICK_UPPERS = [0.1, 1, 10, 100, 1000];

  function msLabel(v) {
    if (v === null || v === undefined) return "≥ 10 s";
    if (v >= 1000) return v / 1000 + " s";
    return String(v) + " ms";
  }

  // Percentile marks for the distribution chart: locate the bin a percentile
  // value falls in and interpolate within it. The backend percentile is a bin
  // midpoint, so a mark lands where the histogram says the value sits; the
  // overflow bin (>= 10 s, upper_ms null) gets its middle.
  function latencyMarkers(buckets, lat) {
    const defs = [
      { label: "p50", v: lat.p50_ms },
      { label: "p90", v: lat.p90_ms },
      { label: "p99", v: lat.p99_ms },
    ];
    const marks = [];
    defs.forEach(function (d) {
      const v = d.v;
      if (typeof v !== "number" || !(v >= 0)) return;
      let lo = 0;
      let pos = 0;
      for (let i = 0; i < buckets.length; i++) {
        const hi = buckets[i].upper_ms;
        if (hi === null) {
          pos = i + 0.5;
          break;
        }
        if (v < hi) {
          const frac = hi > lo ? (v - lo) / (hi - lo) : 0.5;
          pos = i + Math.min(1, Math.max(0, frac));
          break;
        }
        lo = hi;
      }
      marks.push({ pos: pos, label: d.label, value: v, color: "var(--warn)" });
    });
    return marks;
  }

  function latencyPanel(v) {
    const buckets = v.buckets;
    const total = v.latCount || 0;
    let body;
    let pctSummary = "";
    if (!buckets) {
      // Server has no latency tracking (stats.track_latency off).
      body = FH.stateBlock("empty", {
        title: "Latency tracking is off",
        text: "foghorn is not recording query latency. Enable stats.track_latency to fill this chart.",
      });
    } else if (!total) {
      body = '<p class="panel__empty">No latency samples recorded yet.</p>';
    } else {
      // Bin label = the bin's upper bound; tooltip carries the exact range.
      const items = buckets.map(function (b, i) {
        const lo = i === 0 ? 0 : buckets[i - 1].upper_ms;
        const range =
          b.upper_ms === null
            ? msLabel(null)
            : lo === 0
              ? "< " + msLabel(b.upper_ms)
              : msLabel(lo) + " – " + msLabel(b.upper_ms);
        const tip =
          '<span class="chart-tip__title">' + FH.esc(range) + "</span>" +
          '<span class="chart-tip__row"><span class="chart-tip__dot chart-tip__dot--accent"></span>' +
          FH.fmt(b.count) + " queries · " +
          (total ? ((b.count / total) * 100).toFixed(1) : "0.0") + "%</span>";
        return {
          label: msLabel(b.upper_ms),
          value: b.count,
          tip: tip,
        };
      });
      const labelIdx = [];
      buckets.forEach(function (b, i) {
        if (b.upper_ms === null || LAT_TICK_UPPERS.indexOf(b.upper_ms) !== -1) labelIdx.push(i);
      });
      const marks = latencyMarkers(buckets, v.latStats || {});
      if (marks.length) {
        pctSummary = marks
          .map(function (m) {
            return m.label + " " + FH.esc(msLabel(m.value));
          })
          .join(" · ");
      }
      body = C.bars(items, {
        height: 220,
        ariaLabel:
          "Latency distribution across resolution time bins" +
          (marks.length ? ", with " + marks.map(function (m) { return m.label; }).join(", ") + " markers" : ""),
        labelIdx: labelIdx,
        markers: marks.length ? marks : undefined,
      });
    }
    return (
      '<section class="panel" aria-label="Latency distribution" data-body="latencydist">' +
      '<div class="panel__head">' +
      '<div><span class="panel__title">Latency distribution</span>' +
      '<span class="panel__sub">resolution time · since foghorn started</span></div>' +
      (total ? '<span class="panel__sub">' + FH.fmt(total) + " samples</span>" : "") +
      (pctSummary ? '<span class="panel__sub">' + pctSummary + "</span>" : "") +
      "</div>" +
      '<div class="panel__body chart-wrap">' + body + "</div>" +
      "</section>"
    );
  }

  function loadingHtml() {
    let kpis = "";
    for (let i = 0; i < 6; i++) kpis += '<div class="skeleton skeleton--kpi"></div>';
    return (
      '<div aria-busy="true" aria-label="Loading dashboard" class="col gap-5">' +
      '<div class="grid grid--kpi">' + kpis + "</div>" +
      '<div class="panel"><div class="panel__body">' + FH.skeletonChart(260) + "</div></div>" +
      '<div class="panel"><div class="panel__body">' + FH.skeletonChart(220) + "</div></div>" +
      '<div class="grid grid--2">' +
      '<div class="panel"><div class="panel__body">' + FH.skeletonChart(180) + "</div></div>" +
      '<div class="panel"><div class="panel__body">' + FH.skeletonChart(180) + "</div></div></div>" +
      '<p class="state-block__text">Fetching live server data…</p>' +
      "</div>"
    );
  }

  const SOURCE_COLORS = {
    cache: "var(--accent)",
    upstream: "var(--success)",
    plugin: "var(--warn)",
    deny: "var(--danger)",
  };

  // Query type slice colors: fixed token colors for the common DNS types,
  // then unused palette entries so the top-6 slices stay distinct.
  const QTYPE_COLORS = {
    A: "var(--accent)",
    AAAA: "var(--success)",
    PTR: "var(--warn)",
    MX: "var(--danger)",
    CNAME: "var(--fg-2)",
    TXT: "var(--meta)",
  };
  const QTYPE_PALETTE = [
    "var(--accent)",
    "var(--success)",
    "var(--warn)",
    "var(--danger)",
    "var(--fg-2)",
    "var(--meta)",
  ];
  // Server-share slices: server names are arbitrary, so colors come from the
  // shared chart palette in order.
  const SERVER_PALETTE = QTYPE_PALETTE;

  function mixLegend(items, total) {
    return (
      '<div class="legend">' +
      items
        .map(
          (it) =>
            '<span class="legend__item"><span class="legend__dot" data-c="' +
            it.color + '"></span>' +
            FH.esc(it.name) +
            ' <span class="num dim">' +
            FH.fmt(it.value) +
            " · " +
            ((it.value / total) * 100).toFixed(1) +
            "%</span></span>"
        )
        .join("") +
      "</div>"
    );
  }

  function mixPanels(v) {
    const rcItems = Object.keys(v.rcodes)
      .map((k) => ({ name: k, value: v.rcodes[k] }))
      .sort((a, b) => b.value - a.value);
    const totalR = rcItems.reduce((a, b) => a + b.value, 0) || 1;
    const rcTop5 = rcItems.slice(0, 5).map((it) => ({
      name: it.name,
      value: it.value,
      color: RCODE_COLORS[it.name] || "var(--meta)",
    }));

    // Where responses came from. The pre-plugin counters are disjoint: cache
    // hits, upstream answers, plugin-made overrides and plugin denials add up
    // to the rcode total, so this donut separates plugin traffic from the rest.
    const t = v.totals || {};
    const srcItems = [
      { name: "Cache hits", value: t.cache_hits || 0, color: SOURCE_COLORS.cache },
      { name: "Upstream", value: t.cache_misses || 0, color: SOURCE_COLORS.upstream },
      { name: "Plugin responses", value: t.cache_override_pre || 0, color: SOURCE_COLORS.plugin },
      { name: "Plugin denials", value: t.cache_deny_pre || 0, color: SOURCE_COLORS.deny },
    ].filter((it) => it.value > 0);
    const totalS = srcItems.reduce((a, b) => a + b.value, 0) || 1;
    const pluginMade = (t.cache_override_pre || 0) + (t.cache_deny_pre || 0);

    const qAll = Object.keys(v.qtypes)
      .map((k) => ({ name: k, value: v.qtypes[k] }))
      .sort((a, b) => b.value - a.value);
    const qItems = qAll.slice(0, 6);
    // Shares are of all queries, like the response-code donut; the ring shows
    // the top-6 distribution.
    const totalQ = qAll.reduce((a, b) => a + b.value, 0) || 1;
    const usedColors = new Set();
    qItems.forEach(function (it) {
      let color = QTYPE_COLORS[it.name];
      if (!color || usedColors.has(color)) {
        color = QTYPE_PALETTE.find(function (c) { return !usedColors.has(c); }) || "var(--accent)";
      }
      usedColors.add(color);
      it.color = color;
    });

    return (
      '<div class="grid grid--main-side">' +
      '<section class="panel" aria-label="Response mix" data-body="mixrc">' +
      '<div class="panel__head"><span class="panel__title">Response mix</span>' +
      '<span class="panel__sub">' + FH.fmt(rcItems.reduce((a, b) => a + b.value, 0)) + " responses · all-time</span></div>" +
      '<div class="panel__body mix-body">' +
      '<div class="mix-col">' +
      '<span class="mix-col__title">By response code</span>' +
      (rcTop5.length
        ? C.donut(rcTop5, {
            size: 170,
            centerTop: Math.round((rcItems[0].value / totalR) * 100) + "%",
            centerBottom: rcItems[0].name,
            ariaLabel: "Response code distribution",
          })
        : '<p class="muted text-xs">No responses recorded.</p>') +
      (rcTop5.length ? mixLegend(rcTop5, totalR) : "") +
      "</div>" +
      '<div class="mix-col">' +
      '<span class="mix-col__title">By answer source</span>' +
      (srcItems.length
        ? C.donut(srcItems, {
            size: 170,
            centerTop: Math.round((pluginMade / totalS) * 100) + "%",
            centerBottom: "plugin-made",
            ariaLabel: "Response source distribution",
          })
        : '<p class="muted text-xs">No responses recorded.</p>') +
      (srcItems.length ? mixLegend(srcItems, totalS) : "") +
      "</div>" +
      "</div></section>" +
      '<section class="panel" aria-label="Query types" data-body="mixqtype">' +
      '<div class="panel__head"><span class="panel__title">Query types</span>' +
      '<span class="panel__sub">top 6 · all-time</span></div>' +
      '<div class="panel__body mix-body">' +
      '<div class="mix-col">' +
      '<span class="mix-col__title">By query type</span>' +
      (qItems.length
        ? C.donut(qItems, {
            size: 170,
            centerTop: Math.round((qItems[0].value / totalQ) * 100) + "%",
            centerBottom: qItems[0].name,
            ariaLabel: "Query type distribution",
          }) +
          mixLegend(qItems, totalQ)
        : '<p class="muted text-xs">No queries recorded.</p>') +
      "</div></div></section></div>"
    );
  }

  function cachePanel(v) {
    const info = v.cacheInfo;
    const d = info.data || {};
    const s = d.summary || {};
    const hits = s.cache_hits || 0;
    const misses = s.cache_misses || 0;
    const pct = hits + misses ? Math.round((hits / (hits + misses)) * 1000) / 10 : 0;
    const stores = (d.caches || []).map(function (c) {
      return { name: c.label, entries: c.entries || 0, hits: c.cache_hits || 0, misses: c.cache_misses || 0 };
    });
    return (
      '<section class="panel" aria-label="DNS cache" data-body="cache">' +
      '<div class="panel__head"><span class="panel__title">DNS cache</span>' +
      '<span class="panel__sub">' + FH.esc(info.cache || "cache") + "</span></div>" +
      '<div class="panel__body col gap-3">' +
      '<div><div class="flex-between text-xs mb-2">' +
      '<span class="muted">Hit ratio</span><span class="num">' + pct + "%</span></div>" +
      FH.meter(pct, pct >= 50 ? "success" : "warn") + "</div>" +
      '<dl class="kv">' +
      "<dt>Live entries</dt><dd>" + FH.fmt(s.live_entries || 0) + " / " + FH.fmt(s.total_entries || 0) + "</dd>" +
      "<dt>Expired</dt><dd>" + FH.fmt(s.expired_entries || 0) + "</dd>" +
      "<dt>Max size</dt><dd>" + FH.fmt(s.max_size || 0) + "</dd>" +
      "</dl>" +
      (stores.length
        ? FH.table(
            [
              { key: "name", label: "Store" },
              { key: "entries", label: "Entries", num: true },
              { key: "hits", label: "Hits", num: true },
              { key: "misses", label: "Misses", num: true },
            ],
            stores,
            { caption: "Cache stores" }
          )
        : '<p class="muted text-xs">No cache stores reported.</p>') +
      "</div></section>"
    );
  }

  function upstreamRow(u) {
    const tone = u.state === "up" ? "success" : u.state === "down" ? "danger" : "warn";
    const dot = dotClass(u);
    // Historical last_error on a healthy upstream is noise; only surface it
    // when the upstream is actually in trouble.
    const trouble = u.state !== "up" || u.fail > 0;
    const meta = [FH.fmt(u.run) + " queries"];
    if (u.fail) meta.push(u.fail + " fails");
    if (trouble && u.downUntil && u.downUntil * 1000 > Date.now()) {
      meta.push("retry " + new Date(u.downUntil * 1000).toISOString().slice(11, 16) + "Z");
    }
    return (
      '<li class="upstream-row">' +
      '<span class="dot' + dot + '" aria-hidden="true"></span>' +
      FH.badge(u.state, tone) +
      '<span class="upstream-row__id">' + FH.esc(u.id) + "</span>" +
      (u.role === "backup" ? FH.badge("backup", "info") : "") +
      '<span class="upstream-row__meta">' + meta.join(" · ") + "</span>" +
      (trouble && u.err ? '<span class="upstream-row__err">' + FH.esc(u.err) + "</span>" : "") +
      "</li>"
    );
  }

  function upstreamPanel(v) {
    const ups = v.upstreams;
    const up = ups.filter((u) => u.state === "up");
    const down = ups.filter((u) => u.state !== "up");
    let body;
    if (!ups.length) {
      body = '<p class="muted text-xs">No upstreams configured on this server.</p>';
    } else if (!down.length) {
      // Quiet when healthy: one posture line, the full list behind a disclosure.
      body =
        '<div class="upstream-summary"><span class="dot" aria-hidden="true"></span>All ' +
        ups.length +
        " upstreams reachable</div>" +
        '<details class="upstream-more"><summary>Show all ' +
        ups.length +
        " upstreams</summary>" +
        '<ul class="upstream-list">' +
        ups.map(upstreamRow).join("") +
        "</ul></details>";
    } else {
      body =
        '<div class="upstream-summary"><span class="dot dot--warn" aria-hidden="true"></span>' +
        up.length +
        " / " +
        ups.length +
        " up · " +
        down.length +
        " need attention</div>" +
        '<ul class="upstream-list">' +
        down.map(upstreamRow).join("") +
        "</ul>" +
        '<details class="upstream-more"><summary>Healthy upstreams (' +
        up.length +
        ')</summary><ul class="upstream-list">' +
        up.map(upstreamRow).join("") +
        "</ul></details>";
    }
    return (
      '<section class="panel" aria-label="Upstream status" data-body="upstreams">' +
      '<div class="panel__head"><span class="panel__title">Upstreams</span>' +
      (v.strategy ? '<span class="panel__sub">' + FH.esc(v.strategy) + " strategy</span>" : "") + "</div>" +
      '<div class="panel__body">' + body + "</div></section>"
    );
  }

  const TOP_TABS = [
    { id: "domains", label: "Domains" },
    { id: "clients", label: "Clients" },
    { id: "subdomains", label: "Subdomains" },
  ];

  // Deep links: index.html?range=7d&tab=clients opens with those pre-applied.
  // Unknown or invalid params are ignored. Seeded here rather than beside the
  // state vars above because it validates against TOP_TABS. Every state
  // change writes the same keys back via syncUrl(), so a reload or a copied
  // link reopens the view.
  (function seedFromUrl() {
    const sp = new URLSearchParams(window.location.search);
    const r = sp.get("range");
    if (r && RANGE_IDS.indexOf(r) !== -1) range = r;
    const t = sp.get("tab");
    if (t && TOP_TABS.some((x) => x.id === t)) topTab = t;
  })();

  // Mirror view state into the query string (replaceState — no history
  // entries, so Back still leaves the page). Defaults are omitted to keep
  // shared links clean; seedFromUrl above reads the same keys back.
  function syncUrl() {
    const sp = new URLSearchParams();
    if (range !== "24h") sp.set("range", range);
    if (topTab !== "domains") sp.set("tab", topTab);
    const qs = sp.toString();
    try {
      window.history.replaceState(null, "", window.location.pathname + (qs ? "?" + qs : ""));
    } catch {
      /* file:// origins reject replaceState: the view still works in memory */
    }
  }

  // Top-list names deep-link into the query log pre-filtered to that value —
  // the same targets the Top lists page uses (clients filter by client_ip,
  // names by qname), all-time because the counters cover the whole history.
  function topHref(name) {
    const field = topTab === "clients" ? "client_ip" : "qname";
    return "query-log.html?" + field + "=" + encodeURIComponent(name) + "&range=all";
  }

  function topTable(items, total) {
    const max = Math.max(...items.map((it) => it.count || 0), 1);
    const rows = items.map((it) => {
      const count = it.count || 0;
      return {
        name: it.name,
        count: FH.fmt(count),
        sharePct: total > 0 ? (count / total) * 100 : 0,
        barPct: (count / max) * 100,
      };
    });
    return FH.table(
      [
        {
          key: "name",
          label: "Name",
          name: true,
          render: function (r) {
            return '<a href="' + topHref(r.name) + '">' + FH.esc(r.name) + "</a>";
          },
        },
        { key: "count", label: "Count", num: true },
        {
          key: "sharePct",
          label: "Share",
          render: function (r) {
            const p = r.sharePct;
            const text =
              p > 0 && p < 0.1 ? "&lt;0.1%" : p >= 100 ? Math.round(p) + "%" : p.toFixed(1) + "%";
            return (
              '<span class="bar-cell"><span class="num is-num">' +
              text +
              "</span>" +
              FH.meter(r.barPct) +
              "</span>"
            );
          },
        },
      ],
      rows,
      { caption: "Top " + topTab + " by query count" }
    );
  }


  // Per-code Extended DNS Error counters from /api/v1/stats. Rows are clickable
  // and open the query log filtered to that ede_code so operators can inspect
  // the underlying queries.
  function edePanel(v) {
    const mapping = v.ede || {};
    const keys = Object.keys(mapping).sort(function (a, b) {
      const na = Number(String(a).replace(/^ede_/i, "")) || 0;
      const nb = Number(String(b).replace(/^ede_/i, "")) || 0;
      return na - nb;
    });
    let body;
    if (!keys.length) {
      body = '<p class="panel__empty">No Extended DNS Errors recorded yet.</p>';
    } else {
      const max = Math.max.apply(
        null,
        keys.map(function (k) {
          return Number(mapping[k]) || 0;
        }).concat([1])
      );
      const rows = keys
        .map(function (k) {
          const count = Number(mapping[k]) || 0;
          const tip = STATS_TOOLTIPS[k] || "";
          const codeMatch = String(k).match(/^ede_(\d+)$/i);
          const edeCodeValue = codeMatch ? codeMatch[1] : "";
          const label = formatEdeKey(k);
          return (
            '<tr class="ede-row" data-ede-code="' +
            FH.esc(edeCodeValue) +
            '"' +
            (tip ? ' title="' + FH.esc(tip) + '"' : "") +
            ">" +
            '<td class="name"><button type="button" class="cell-filter" data-ede-open="' +
            FH.esc(edeCodeValue) +
            '" title="' +
            FH.esc(tip || "Open query log for this EDE code") +
            '">' +
            FH.esc(label) +
            "</button></td>" +
            '<td class="num is-num">' +
            FH.fmt(count) +
            "</td>" +
            '<td><span class="bar-cell">' +
            FH.meter((count / max) * 100) +
            "</span></td>" +
            "</tr>"
          );
        })
        .join("");
      body =
        '<table class="data-table" aria-label="Extended DNS Error counts">' +
        "<thead><tr><th>Code</th><th class=\"num\">Count</th><th>Share</th></tr></thead>" +
        "<tbody>" +
        rows +
        "</tbody></table>";
    }
    return (
      '<section class="panel" aria-label="Extended DNS Errors (EDE)">' +
      '<div class="panel__head"><div><span class="panel__title">Extended DNS Errors (EDE)</span>' +
      '<span class="panel__sub">RFC 8914 codes · all-time · click a row to open matching query-log entries</span></div></div>' +
      '<div class="panel__body panel__body--flush">' +
      body +
      "</div></section>"
    );
  }

  function topPanel(v) {
    const items = v.top[topTab] || [];
    const body = items.length
      ? topTable(items, v.total)
      : FH.stateBlock("empty", {
          title: "No entries yet",
          text: "Names appear here once queries start flowing through foghorn.",
        });
    return (
      '<section class="panel" aria-label="Top lists" data-body="top">' +
      '<div class="panel__head">' +
      '<div><span class="panel__title">Top lists</span>' +
      '<span class="panel__sub">top 10 · all-time</span></div>' +
      '<div class="panel__actions">' +
      '<a class="btn btn--ghost btn--sm" href="top-lists.html" title="Open the Top lists page">' +
      FH.icons.external + "View all</a>" +
      '<div class="tabs tabs--plain" role="tablist" aria-label="Top list kind">' +
      TOP_TABS.map(
        (t) =>
          '<button class="tab" type="button" role="tab" data-toptab="' + t.id +
          '" aria-selected="' + (t.id === topTab) + '">' + t.label + "</button>"
      ).join("") +
      "</div></div></div>" +
      '<div class="panel__body panel__body--flush">' + body + "</div></section>"
    );
  }

  // ---------- render ----------
  function errorText(e) {
    if (e && e.kind === "auth") {
      return "HTTP 401 from the admin API. Set the Foghorn API token with the key button in the top bar, then retry.";
    }
    return (
      (e && e.message ? e.message : "Request failed") +
      " — check that the foghorn webserver is running and reachable."
    );
  }

  // The populated page, as one markup string. Panel helpers push their area
  // charts into areaFits as a side effect, so callers reset it first.
  function buildHtml(v) {
    return (
      '<section class="panel"><div class="panel__body">' +
      '<p class="page-intro">Live server health from the foghorn admin API. Counters cover foghorn\'s entire recorded history; throughput, hit rate, latency trend and server share follow the selected range.</p>' +
      "</div></section>" +
      kpiStrip(v) +
      trafficPanel() +
      '<div class="grid grid--3">' + hitRatePanel() + latencyTrendPanel() + serverSharePanel() + "</div>" +
      latencyPanel(v) +
      mixPanels(v) +
      '<div class="grid grid--2">' + cachePanel(v) + upstreamPanel(v) + "</div>" +
      topPanel(v)
    );
  }

  function render() {
    syncUrl();
    areaFits = []; // rebuilt by the panel helpers below; fitAreaCharts consumes it
    if (err) {
      content.innerHTML =
        '<section class="panel"><div class="panel__body">' +
        FH.stateBlock("error", {
          title: "Could not load stats",
          text: errorText(err),
        }) +
        "</div></section>";
      const retry = content.querySelector("[data-retry]");
      if (retry) retry.addEventListener("click", function () { load(true); });
      return;
    }
    if (!cache) {
      if (!inflight) load(false);
      content.innerHTML = loadingHtml();
      return;
    }
    const v = view();
    if (!v.total) {
      content.innerHTML =
        '<section class="panel"><div class="panel__body">' +
        FH.stateBlock("empty", {
          title: "No query data yet",
          text: "foghorn has not served any queries since it started. Metrics, top lists and the query log will fill in as traffic arrives.",
        }) +
        "</div></section>";
      return;
    }
    content.innerHTML = buildHtml(v);
    wire();
    C.bind(content); // chart hover tooltips + crosshairs
    fitAreaCharts();
  }

  // Background refresh: swap the fresh payload into the live DOM panel by
  // panel. Panels whose markup did not change are left untouched — no flicker,
  // focus and scroll preserved; changed panels are rewired and their charts
  // rebound (fitAreaCharts redraws the changed narrow-cell area charts). A
  // panel containing the focused element is deferred by FH.softSwap so a poll
  // never pulls the user out of what they are doing. State transitions
  // (error / empty / loading) fall back to the full render.
  function softRender() {
    const v = view();
    if (!cache || err || !v.total) {
      render();
      return;
    }
    areaFits = [];
    const changed = FH.softSwap(content, buildHtml(v));
    if (!changed.length) return;
    changed.forEach(function (name) {
      const el = content.querySelector('[data-body="' + name + '"]');
      if (!el) return;
      C.bind(el);
      wire(el);
    });
    fitAreaCharts(
      areaFits.filter(function (f) { return changed.indexOf(f.panel) !== -1; })
    );
  }

  function wire(root) {
    const scope = root || content;
    scope.querySelectorAll("[data-ede-open]").forEach(function (b) {
      b.addEventListener("click", function () {
        const edeCodeValue = b.getAttribute("data-ede-open") || "";
        if (!edeCodeValue) return;
        openQueryLogWithFilters({ ede_code: edeCodeValue });
      });
    });
    scope.querySelectorAll("[data-range]").forEach((b) => {
      b.addEventListener("click", function () {
        range = b.dataset.range;
        loadHist(range);
        render();
      });
    });
    scope.querySelectorAll("[data-toptab]").forEach((b) => {
      b.addEventListener("click", function () {
        topTab = b.dataset.toptab;
        render();
      });
    });
    // The range aggregate fetch failed: retry that fetch (all three panels
    // share the one cached result).
    scope.querySelectorAll("[data-hist-retry]").forEach((b) => {
      b.addEventListener("click", function () {
        delete histCache[range];
        loadHist(range);
        render();
      });
    });
  }

  // Redraw the narrow-cell area charts registered in areaFits at their
  // container's measured width. The fixed 860-wide viewBox shrinks them to a
  // thin band with unreadable axis text inside 3-column cells, and the row is
  // stretched taller by the server-share donut, leaving dead space below. Drawing
  // at the container width renders them 1:1 — legible axis text — at a real
  // height that fills the panel. Runs once per render, after wire() has bound the
  // initial charts; the redraw rebinds the replaced svg (tabindex + tooltips).
  function fitAreaCharts(fits) {
    (fits || areaFits).forEach(function (fit) {
      const svg = content.querySelector(
        'svg[data-fhc="area"][aria-label="' + fit.ariaLabel + '"]'
      );
      if (!svg) return;
      // The svg lays out at width:100% of its cell regardless of viewBox, so its
      // rendered width is the container width the chart should draw at.
      const w = Math.round(svg.getBoundingClientRect().width);
      if (!w) return;
      svg.outerHTML = C.area(fit.series, Object.assign({}, fit.opts, { width: w }));
      const next = content.querySelector(
        'svg[data-fhc="area"][aria-label="' + fit.ariaLabel + '"]'
      );
      if (next && next.parentNode) C.bind(next.parentNode);
    });
    areaFits = [];
  }

  // Topbar refresh: drop the cached payload and per-range series, refetch.
  FH.onRefresh(function () {
    cache = null;
    err = null;
    Object.keys(histCache).forEach(function (k) { delete histCache[k]; });
    load(true);
  });

  // Background auto-refresh: poll the same endpoints load()/loadHist() use and
  // swap the fresh payload in panel by panel (softRender) — no loading state,
  // no full re-render. The topbar interval select (persisted per page) drives
  // the cadence via the shared scheduler in app.js; failed polls keep the last
  // good data on screen and go stale in the topbar.
  FH.autoRefresh.register({
    id: "dashboard",
    fetch: function () {
      const r = range;
      const cfg = RANGES[r];
      const end = new Date();
      const start = new Date(end.getTime() - cfg.seconds * 1000);
      const base =
        "interval=" + cfg.interval +
        "&interval_units=" + cfg.units +
        "&start=" + encodeURIComponent(isoZ(start)) +
        "&end=" + encodeURIComponent(isoZ(end));
      // Bucket width is interval × unit; rate = count / bucket seconds.
      const perSec = (cfg.interval || 1) * (UNIT_SECONDS[cfg.units] || 60);
      return Promise.all([
        FH.api.json("/api/v1/stats?top=10"),
        FH.api.json("/api/v1/upstream_status"),
        FH.api.json("/api/v1/cache"),
        FH.api.json("/api/v1/query_log/aggregate?" + base),
        FH.api.json("/api/v1/query_log/aggregate?" + base + "&group_by=status"),
        FH.api.json("/api/v1/query_log/aggregate?" + base + "&group_by=server_id"),
      ]).then(function (res) {
        return {
          range: r,
          stats: res[0],
          upstreams: res[1],
          cacheInfo: res[2],
          hist: deriveHist(res[3], res[4], res[5], perSec),
        };
      });
    },
    apply: function (payload) {
      if (!payload || !payload.stats) return; // nothing usable: keep last good
      cache = { stats: payload.stats, upstreams: payload.upstreams, cacheInfo: payload.cacheInfo };
      err = null;
      // Only take the range series when it still matches the selected range and
      // no loadHist() is in flight for it (that fetch renders on its own). An
      // errored range series is replaced — the poll recovers a transient failure.
      if (payload.range === range && histCache[range] !== "pending") {
        histCache[range] = payload.hist;
      }
      softRender();
    },
  });

  FH.onRender(render);
})();
