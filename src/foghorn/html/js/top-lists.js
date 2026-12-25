/* top-lists.js — Top lists page: ranked bars for the most-queried domains,
 * clients, subdomains, blocked names, plugin responses, query types,
 * NXDOMAIN names, cached and uncached domains and upstreams, plus the
 * slowest recorded queries as a table.
 *   GET /api/v1/stats?top=100           top_* pair lists, qtypes, totals,
 *                                       rcode_domains, upstreams
 *   GET /api/v1/query_log/top?kind=…    blocked names / slowest queries
 * Tab views, show-limit and search are client-side; payloads are cached and
 * the topbar refresh invalidates them. ?kind=<id> deep-links a tab — the URL
 * name stays "kind" to match the API wire parameter. */
(function () {
  "use strict";
  const FH = window.FH;
  const content = FH.boot();

  // Stats-backed tabs read a payload field (key) or derive from nested maps
  // (derive); the query-log top endpoint tabs (top) load lazily.
  const LIST_TABS = [
    { id: "domains", label: "Domains", key: "top_domains" },
    { id: "clients", label: "Clients", key: "top_clients" },
    { id: "subdomains", label: "Subdomains", key: "top_subdomains" },
    { id: "blocked", label: "Blocked", top: "blocked" },
    {
      id: "plugins",
      label: "Plugins",
      derive: "plugins",
      unit: "responses",
      searchPh: "Filter plugins…",
      aria: "Plugin responses by count",
    },
    { id: "types", label: "Query types", derive: "qtypes", searchPh: "Filter types…" },
    { id: "nxdomain", label: "NXDOMAIN names", derive: "nxdomain" },
    { id: "cached", label: "Cached", key: "cache_hit_domains" },
    { id: "uncached", label: "Uncached", key: "cache_miss_domains" },
    {
      id: "upstreams",
      label: "Upstreams",
      derive: "upstreams",
      unit: "upstreams",
      searchPh: "Filter upstreams…",
      aria: "Upstreams by successful queries",
    },
    { id: "slowest", label: "Slowest", top: "slowest", table: true, unit: "queries" },
  ];
  const LIMITS = [10, 25, 50, 100];

  let activeTab = "domains";
  let limit = 25;
  let search = "";
  let data = null; // stats payload
  let err = null;
  let statsSeq = 0; // generation counter; stale responses are dropped
  let statsInflight = -1; // generation whose fetch is running
  const topData = {}; // query-log top list -> payload
  const topSeq = {}; // per-list generation counters
  const topInflight = {}; // per-list generation whose fetch is running
  const topErr = {};

  // Deep link: top-lists.html?kind=blocked opens that tab.
  (function seedTabFromUrl() {
    try {
      const id = new URLSearchParams(window.location.search).get("kind");
      if (id && LIST_TABS.some(function (x) { return x.id === id; })) activeTab = id;
    } catch {
      /* Odd hosts may expose no search string; the default tab stands. */
    }
  })();

  function load(force) {
    if (force) {
      statsSeq += 1;
      data = null;
      err = null;
    }
    const seq = statsSeq;
    if (statsInflight === seq) return;
    statsInflight = seq;
    FH.api
      .json("/api/v1/stats?top=100")
      .then(
        function (d) {
          if (statsInflight !== seq) return; // superseded by a newer refresh
          data = d || {};
          err = null;
          render();
        },
        function (e) {
          if (statsInflight !== seq) return;
          err = e;
          render();
        }
      );
  }

  // Blocked/slowest lists come from the query-log top endpoint; fetch once per
  // list (limit 100, sliced client-side like the stats tabs) and cache.
  function loadTop(topList, force) {
    if (force) {
      topSeq[topList] = (topSeq[topList] || 0) + 1;
      topData[topList] = null;
      topErr[topList] = null;
    }
    const seq = topSeq[topList] || 0;
    if (topInflight[topList] === seq) return;
    topInflight[topList] = seq;
    FH.api
      .json("/api/v1/query_log/top?kind=" + encodeURIComponent(topList) + "&limit=100")
      .then(
        function (d) {
          if (topInflight[topList] !== seq) return; // superseded by a newer refresh
          topData[topList] = d || {};
          topErr[topList] = null;
          render();
        },
        function (e) {
          if (topInflight[topList] !== seq) return;
          topErr[topList] = e;
          render();
        }
      );
  }

  function tabDef() {
    return LIST_TABS.find(function (tab) { return tab.id === activeTab; }) || LIST_TABS[0];
  }

  function byCount(a, b) {
    return b[1] - a[1] || (String(a[0]) < String(b[0]) ? -1 : 1);
  }

  // Plugin rows from the totals map: every pre_deny_* / pre_override_* key
  // becomes "plugin — denied" / "plugin — overridden"; the raw plugin id and
  // the matching query-log status ride along as a third pair element for the
  // deep link.
  function pluginPairs(totals) {
    const out = [];
    Object.keys(totals || {}).forEach(function (key) {
      const value = Number(totals[key]) || 0;
      if (key.indexOf("pre_deny_") === 0) {
        const plugin = key.slice("pre_deny_".length);
        out.push([plugin + " — denied", value, { plugin: plugin, status: "deny_pre" }]);
      } else if (key.indexOf("pre_override_") === 0) {
        const plugin = key.slice("pre_override_".length);
        out.push([plugin + " — overridden", value, { plugin: plugin, status: "override_pre" }]);
      }
    });
    return out.sort(byCount);
  }

  function pairsOf() {
    const s = data || {};
    const t = tabDef();
    if (t.top) {
      const d = topData[t.top];
      const items = (d && d.items) || [];
      if (t.top === "slowest") {
        return items.map(function (it) {
          return [String((it && it.qname) || ""), Number(it && it.latency_ms) || 0];
        });
      }
      return items.map(function (it) {
        return [String((it && it.name) || ""), Number(it && it.count) || 0];
      });
    }
    if (t.derive === "qtypes") {
      const q = s.qtypes || {};
      return Object.keys(q)
        .map(function (name) { return [name, Number(q[name]) || 0]; })
        .sort(byCount);
    }
    if (t.derive === "plugins") return pluginPairs(s.totals);
    if (t.derive === "nxdomain") {
      const pairs = (s.rcode_domains || {}).NXDOMAIN || [];
      return Array.isArray(pairs) ? pairs.slice().sort(byCount) : [];
    }
    if (t.derive === "upstreams") {
      const u = s.upstreams || {};
      return Object.keys(u)
        .map(function (addr) { return [addr, Number((u[addr] || {}).success) || 0]; })
        .sort(byCount);
    }
    const list = s[t.key];
    return Array.isArray(list) ? list : [];
  }

  // Ranked rows for the active bar tab: search-filtered, cut to the limit,
  // with share of all queries and bar width relative to the top entry.
  function rows() {
    const s = data || {};
    const total = ((s.totals || {}).total_queries) || 0;
    const q = search.trim().toLowerCase();
    let items = pairsOf().map(function (p) {
      return {
        name: String((p && p[0]) || ""),
        count: Number(p && p[1]) || 0,
        extra: p && p[2] ? p[2] : null,
      };
    });
    const max = items.reduce(function (m, it) { return Math.max(m, it.count); }, 0);
    if (q) {
      items = items.filter(function (it) { return it.name.toLowerCase().indexOf(q) !== -1; });
    }
    return items.slice(0, limit).map(function (it, i) {
      return {
        rank: i + 1,
        name: it.name,
        count: it.count,
        extra: it.extra,
        barPct: max > 0 ? (it.count / max) * 100 : 0,
        sharePct: total > 0 ? (it.count / total) * 100 : 0,
      };
    });
  }

  // Slowest-query rows for the table tab: search-filtered on the qname, cut
  // to the limit.
  function slowRows() {
    const d = topData.slowest;
    const items = (d && d.items) || [];
    const q = search.trim().toLowerCase();
    let list = items;
    if (q) {
      list = list.filter(function (it) {
        return String((it && it.qname) || "").toLowerCase().indexOf(q) !== -1;
      });
    }
    return list.slice(0, limit).map(function (it, i) {
      return Object.assign({ rank: i + 1 }, it);
    });
  }

  function matchedCount() {
    const q = search.trim().toLowerCase();
    const pairs = pairsOf();
    if (!q) return pairs.length;
    return pairs.filter(function (p) {
      return String((p && p[0]) || "").toLowerCase().indexOf(q) !== -1;
    }).length;
  }

  function unitWord(n) {
    const unit = tabDef().unit || "names";
    return n === 1 ? unit.replace(/s$/, "") : unit;
  }

  function shareText(p) {
    if (p > 0 && p < 0.1) return "&lt;0.1%";
    if (p >= 100) return Math.round(p) + "%";
    return p.toFixed(1) + "%";
  }

  function countText() {
    const n = matchedCount();
    if (!n) return search.trim() ? "no matches" : "0 " + unitWord(0);
    return (
      FH.fmt(n) + " " + unitWord(n) +
      (search.trim() ? " matching" : "") + " · showing top " + Math.min(limit, n || limit)
    );
  }

  // Each counted row is also a query-log filter: domains, subdomains, blocked
  // and cached names open the log pre-filtered to that qname, clients to that
  // client_ip, query types to that qtype, NXDOMAIN names to qname + rcode,
  // and plugin rows to the plugin's result source plus its decision status.
  // Upstreams have no query-log field, so they render as plain text. range=all
  // because the top lists count every recorded query, while the log's default
  // 6h window could show nothing for an older entry.
  function hrefOf(it) {
    const t = tabDef();
    const name = String(it.name || "");
    if (t.id === "clients") {
      return "query-log.html?client_ip=" + encodeURIComponent(name) + "&range=all";
    }
    if (t.id === "types") {
      return "query-log.html?qtype=" + encodeURIComponent(name) + "&range=all";
    }
    if (t.id === "nxdomain") {
      return (
        "query-log.html?qname=" + encodeURIComponent(name) + "&rcode=NXDOMAIN&range=all"
      );
    }
    if (t.id === "plugins") {
      const extra = it.extra;
      if (!extra || !extra.plugin) return null;
      return (
        "query-log.html?source=" + encodeURIComponent(extra.plugin) +
        "&status=" + encodeURIComponent(extra.status) + "&range=all"
      );
    }
    if (t.id === "upstreams") return null;
    return "query-log.html?qname=" + encodeURIComponent(name) + "&range=all";
  }

  const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
  // Time cell: time-only within the last day ("09:12:04Z"), month and day
  // beyond that; the relative age rides in the title (same as the query log).
  function stamp(ts) {
    const iso = new Date(ts).toISOString();
    const time = iso.slice(11, 19) + "Z";
    if (Date.now() - ts < 86400000) return time;
    return MONTHS[Number(iso.slice(5, 7)) - 1] + " " + iso.slice(8, 10) + " " + time;
  }

  function rcodeTone(row) {
    const r = String((row && row.rcode) || "").toUpperCase();
    if (r === "SERVFAIL") return "danger";
    if (r === "NXDOMAIN" || r === "REFUSED") return "warn";
    return null;
  }

  function noMatchHtml() {
    return (
      '<div class="empty-wrap">' +
      FH.stateBlock("empty", {
        title: "No matches",
        text: "Nothing in this top list contains “" + search.trim() + "”. Try a shorter fragment, or clear the search.",
      }) +
      '<div class="text-center mt-3"><button class="btn btn--ghost btn--sm" type="button" id="tl-clear-inline">Clear search</button></div>' +
      "</div>"
    );
  }

  function emptyListHtml() {
    if (search.trim()) return noMatchHtml();
    const t = tabDef();
    if (t.top === "slowest") {
      return (
        '<div class="empty-wrap">' +
        FH.stateBlock("empty", {
          title: "No slow queries recorded",
          text: "Queries with recorded latency appear here once the query log fills.",
        }) +
        "</div>"
      );
    }
    if (t.top === "blocked") {
      return (
        '<div class="empty-wrap">' +
        FH.stateBlock("empty", {
          title: "Nothing blocked yet",
          text: "Denied, locally blocked, dropped and refused queries appear here once foghorn starts blocking names.",
        }) +
        "</div>"
      );
    }
    if (t.id === "plugins") {
      return (
        '<div class="empty-wrap">' +
        FH.stateBlock("empty", {
          title: "No plugin responses yet",
          text: "Plugin denials and overrides appear here once plugins start acting on queries.",
        }) +
        "</div>"
      );
    }
    if (t.id === "nxdomain") {
      return (
        '<div class="empty-wrap">' +
        FH.stateBlock("empty", {
          title: "No NXDOMAIN names yet",
          text: "Names that fail to resolve appear here once queries hit them.",
        }) +
        "</div>"
      );
    }
    if (t.id === "upstreams") {
      return (
        '<div class="empty-wrap">' +
        FH.stateBlock("empty", {
          title: "No upstream activity recorded yet",
          text: "Upstreams appear here once queries start going out to them.",
        }) +
        "</div>"
      );
    }
    return (
      '<div class="empty-wrap">' +
      FH.stateBlock("empty", {
        title: "No entries yet",
        text: "Names appear here once queries start flowing through foghorn.",
      }) +
      "</div>"
    );
  }

  function slowTableHtml() {
    const items = slowRows();
    if (!items.length) return emptyListHtml();
    const max = items.reduce(function (m, r) {
      return Math.max(m, Number(r.latency_ms) || 0);
    }, 0) || 1;
    const columns = [
      { key: "rank", label: "#", num: true },
      {
        key: "qname",
        label: "QName",
        name: true,
        render: function (r) {
          return (
            '<a href="query-log.html?qname=' + encodeURIComponent(r.qname || "") + '&range=all">' +
            FH.esc(r.qname || "—") +
            "</a>"
          );
        },
      },
      { key: "qtype", label: "Type", mono: true },
      { key: "client_ip", label: "Client", mono: true },
      {
        key: "latency_ms",
        label: "Latency (ms)",
        render: function (r) {
          const ms = Number(r.latency_ms) || 0;
          return (
            '<span class="bar-cell"><span class="num is-num">' +
            FH.fmt(ms, 1) +
            "</span>" +
            FH.meter((ms / max) * 100) +
            "</span>"
          );
        },
      },
      { key: "rcode", label: "Rcode", badge: true, tone: rcodeTone },
      {
        key: "timestamp",
        label: "When",
        render: function (r) {
          const ts = Date.parse(r.timestamp || "") || Number(r.ts || 0) * 1000;
          return (
            '<span class="mono text-soft" title="' +
            FH.esc(FH.relTime(ts)) +
            '">' +
            FH.esc(stamp(ts)) +
            "</span>"
          );
        },
      },
    ];
    return FH.table(columns, items, { caption: "Slowest recorded queries" });
  }

  function listHtml() {
    const t = tabDef();
    if (t.table) return slowTableHtml();
    const items = rows();
    if (!items.length) return emptyListHtml();
    const list = items
      .map(function (it) {
        const href = hrefOf(it);
        const nameCell = href
          ? '<a class="ranklist__name" href="' + href + '" title="' + FH.esc(it.name) + '">' + FH.esc(it.name) + "</a>"
          : '<span class="ranklist__name" title="' + FH.esc(it.name) + '">' + FH.esc(it.name) + "</span>";
        return (
          '<li class="ranklist__item">' +
          '<span class="ranklist__rank num">' + it.rank + "</span>" +
          nameCell +
          '<span class="ranklist__bar">' + FH.meter(it.barPct) + "</span>" +
          '<span class="ranklist__count num">' + FH.fmt(it.count) + "</span>" +
          '<span class="ranklist__share num">' + shareText(it.sharePct) + "</span>" +
          "</li>"
        );
      })
      .join("");
    return (
      '<ol class="ranklist" aria-label="' +
      FH.esc(t.aria || t.label + " by query count") +
      '">' +
      list +
      "</ol>"
    );
  }

  function toolbarHtml() {
    const t = tabDef();
    const ph = t.searchPh || "Filter names…";
    return (
      '<div class="toolbar">' +
      '<div class="tabs" role="tablist" aria-label="Top lists">' +
      LIST_TABS.map(function (tab) {
        return (
          '<button class="tab" type="button" role="tab" data-tlk="' + tab.id +
          '" aria-selected="' + (tab.id === activeTab) + '">' + tab.label + "</button>"
        );
      }).join("") +
      "</div>" +
      '<div class="tl-controls">' +
      '<div class="segmented" role="group" aria-label="Rows shown">' +
      LIMITS.map(function (n) {
        return (
          '<button type="button" data-tll="' + n + '" aria-pressed="' + (n === limit) + '">' + n + "</button>"
        );
      }).join("") +
      "</div>" +
      '<input class="input tl-search" type="search" id="tl-search" placeholder="' + FH.esc(ph) +
      '" aria-label="' + FH.esc(ph.replace(/…$/, "")) +
      '" value="' + FH.esc(search) + '">' +
      "</div>" +
      "</div>"
    );
  }

  function introHtml() {
    const total = ((data.totals || {}).total_queries) || 0;
    const t = tabDef();
    const shares = "Shares are of all " + FH.fmt(total) + " queries.";
    if (t.id === "blocked") {
      return "Names foghorn refused to resolve — plugin denials, local blocks, drops and refuse-any — from the retained query log. " + shares;
    }
    if (t.id === "plugins") {
      return "What each plugin decided across all recorded queries — denied before resolving, or overridden to allow. " + shares;
    }
    if (t.id === "types") return "Query types seen across all recorded queries. " + shares;
    if (t.id === "nxdomain") {
      return "The most-queried names that don't exist (NXDOMAIN responses). " + shares;
    }
    if (t.id === "cached") return "Top domains served from cache. " + shares;
    if (t.id === "uncached") return "Top domains that missed the cache and went upstream. " + shares;
    if (t.id === "upstreams") {
      return "Upstream servers by successful queries — where the answers come from. " + shares;
    }
    if (t.id === "slowest") {
      return "The slowest recorded queries from the retained query log; bars are relative to the top entry.";
    }
    return "The most-queried names on this foghorn instance since the first DB record. Bars are relative to the top entry; " + shares;
  }

  function errorText(e) {
    if (e && e.kind === "auth") {
      return "HTTP 401 from the admin API. Set the Foghorn API token with the key button in the top bar, then retry.";
    }
    const msg = e && e.message ? e.message : "Request failed";
    if (tabDef().top && String(msg).indexOf("404") !== -1) {
      return "This foghorn build doesn't serve the query-log top endpoint yet — the Blocked and Slowest lists need a server update.";
    }
    return msg + " — check that the foghorn webserver is running and reachable.";
  }

  function render() {
    const t = tabDef();
    const e = err || (t.top ? topErr[t.top] : null);
    if (e) {
      content.innerHTML =
        '<section class="panel"><div class="panel__body">' +
        FH.stateBlock("error", {
          title: "Could not load top lists",
          text: errorText(e),
        }) +
        "</div></section>";
      const retry = content.querySelector("[data-retry]");
      if (retry) {
        retry.addEventListener("click", function () {
          load(true);
          if (t.top) loadTop(t.top, true);
        });
      }
      return;
    }
    if (!data) {
      load(false);
      content.innerHTML =
        '<section class="panel"><div class="panel__body">' +
        FH.stateBlock("loading", { rows: 8 }) +
        "</div></section>";
      return;
    }
    if (t.top && !topData[t.top]) {
      loadTop(t.top, false);
      content.innerHTML =
        '<section class="panel"><div class="panel__body">' +
        FH.stateBlock("loading", { rows: 8 }) +
        "</div></section>";
      return;
    }
    content.innerHTML = buildHtml();
    wire();
  }

  // The populated page as one markup string. The intro, count and list carry
  // data-body anchors so a background poll can swap them in place (softRender);
  // the toolbar (tabs, search input, limit buttons) is unanchored and never
  // swapped between polls, so the search input keeps focus and its typed value.
  function buildHtml() {
    const t = tabDef();
    return (
      '<p class="page-intro" data-body="intro">' + introHtml() + "</p>" +
      '<section class="panel" aria-label="Top lists">' +
      '<div class="panel__head"><div><span class="panel__title">' + FH.esc(t.label) + "</span>" +
      '<span class="panel__sub" id="tl-count" data-body="count">' + FH.esc(countText()) + "</span></div></div>" +
      '<div class="panel__body">' + toolbarHtml() + "</div>" +
      '<div class="panel__body panel__body--flush" id="tl-list" data-body="list">' + listHtml() + "</div>" +
      "</section>"
    );
  }

  // Background refresh: swap the fresh payload into the intro, count and list
  // in place. State transitions (error / loading) fall back to the full render.
  function softRender() {
    const t = tabDef();
    const e = err || (t.top ? topErr[t.top] : null);
    if (e || !data || (t.top && !topData[t.top])) {
      render();
      return;
    }
    const changed = FH.softSwap(content, buildHtml());
    if (!changed.length) return;
    // The list can carry a "Clear search" button when the search matches
    // nothing; rebind it after a swap (rows are plain links, nothing else).
    if (changed.indexOf("list") !== -1) {
      const ci = content.querySelector("#tl-clear-inline");
      if (ci) ci.addEventListener("click", function () { search = ""; render(); });
    }
  }

  // Search re-renders only the list and the count so the input keeps focus.
  function refreshList() {
    const list = content.querySelector("#tl-list");
    const count = content.querySelector("#tl-count");
    if (list) list.innerHTML = listHtml();
    if (count) count.textContent = countText();
    const ci = content.querySelector("#tl-clear-inline");
    if (ci) ci.addEventListener("click", function () { search = ""; render(); });
  }

  function wire() {
    content.querySelectorAll("[data-tlk]").forEach(function (b) {
      b.addEventListener("click", function () {
        activeTab = b.dataset.tlk;
        try {
          history.replaceState(null, "", "?kind=" + encodeURIComponent(activeTab));
        } catch {
          /* Deep link is best-effort; the tab still switches. */
        }
        render();
      });
    });
    content.querySelectorAll("[data-tll]").forEach(function (b) {
      b.addEventListener("click", function () {
        limit = Number(b.dataset.tll);
        render();
      });
    });
    const inp = content.querySelector("#tl-search");
    if (inp) {
      inp.addEventListener("input", function () {
        search = inp.value;
        refreshList();
      });
    }
    const ci = content.querySelector("#tl-clear-inline");
    if (ci) ci.addEventListener("click", function () { search = ""; render(); });
  }

  // Topbar refresh: drop the payloads and refetch.
  FH.onRefresh(function () {
    data = null;
    err = null;
    Object.keys(topData).forEach(function (key) {
      topData[key] = null;
      topErr[key] = null;
    });
    load(true);
    const t = tabDef();
    if (t.top) loadTop(t.top, true);
  });

  // Background auto-refresh: poll the stats payload (plus the active tab's
  // query-log top list when it has one) and swap the fresh rows in place. The
  // topbar interval select (persisted per page) drives the cadence via the
  // shared scheduler in app.js; failed polls keep the last good data on screen
  // and go stale in the topbar.
  FH.autoRefresh.register({
    id: "top-lists",
    fetch: function () {
      const t = tabDef();
      const stats = FH.api.json("/api/v1/stats?top=100");
      if (!t.top) return stats.then(function (d) { return { stats: d }; });
      const top = FH.api.json(
        "/api/v1/query_log/top?kind=" + encodeURIComponent(t.top) + "&limit=100"
      );
      return Promise.all([stats, top]).then(function (res) {
        return { stats: res[0], top: { kind: t.top, data: res[1] } };
      });
    },
    apply: function (payload) {
      if (!payload || !payload.stats) return; // nothing usable: keep last good
      // Bump the generation counters so any in-flight load()/loadTop() response
      // is superseded, then take the payload as the new state.
      statsSeq += 1;
      statsInflight = -1;
      data = payload.stats;
      err = null;
      if (payload.top) {
        const k = payload.top.kind;
        topSeq[k] = (topSeq[k] || 0) + 1;
        topInflight[k] = -1;
        topData[k] = payload.top.data || {};
        topErr[k] = null;
      }
      softRender();
    },
  });

  FH.onRender(render);
})();
