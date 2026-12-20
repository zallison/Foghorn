/* plugins.js — live plugin registry.
 * Index (plugins.html, data-page="plugins"):
 *   one card per plugin, merged from GET /api/v1/plugins/ui (snapshot
 *   descriptors) and GET /api/v1/plugin_pages (plugin-provided pages):
 *   the card links to the plugin; smaller footer links open its pages.
 * Detail (plugin.html, data-page="plugin", ?p=<name>[&page=<slug>]):
 *   - p only: descriptor-driven view. kv sections (Summary/Settings) render
 *     first, as two columns of pairs; table sections use the server-side
 *     paged table endpoints (search / sort / filters / pagination); kv
 *     sections resolve a path against the snapshot; no sections falls back
 *     to a pretty-print of the snapshot payload.
 *   - p + page: render the plugin's html_left / html_right fragments
 *     (one_column or two_column layout).
 */
(function () {
  "use strict";
  const FH = window.FH;
  const params = new URLSearchParams(location.search);
  const bodyPage = (document.body.dataset && document.body.dataset.page) || "";
  const content = FH.boot();

  // ---------- collapsible sections ----------
  // Every panel on the plugin detail page gets a collapse toggle in its
  // head; settings-shaped kv sections (Summary/Settings/Activity) start
  // collapsed so the page leads with live numbers, while tables and ops
  // panels start open.
  const PANEL_CHEVRON =
    '<span class="panel__chevron" aria-hidden="true">' +
    '<svg width="12" height="12" viewBox="0 0 16 16" fill="none" stroke="currentColor" ' +
    'stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><path d="M4 6l4 4 4-4"/></svg>' +
    "</span>";

  function markCollapsiblePanel(panel) {
    if (!panel || panel.hasAttribute("data-collapsible")) return;
    const head = panel.querySelector(":scope > .panel__head");
    const body = panel.querySelector(":scope > .panel__body");
    if (!head || !body) return;
    panel.setAttribute("data-collapsible", "");
    head.setAttribute("role", "button");
    head.setAttribute("tabindex", "0");
    head.insertAdjacentHTML("beforeend", PANEL_CHEVRON);
    const collapsed = panel.classList.contains("panel--kv");
    if (collapsed) panel.setAttribute("data-collapsed", "");
    head.setAttribute("aria-expanded", collapsed ? "false" : "true");
  }

  function toggleCollapsiblePanel(panel) {
    const head = panel.querySelector(":scope > .panel__head");
    const collapsed = panel.hasAttribute("data-collapsed");
    if (collapsed) panel.removeAttribute("data-collapsed");
    else panel.setAttribute("data-collapsed", "");
    if (head) head.setAttribute("aria-expanded", collapsed ? "true" : "false");
  }

  if (bodyPage === "plugin" && typeof MutationObserver !== "undefined") {
    const panelObserver = new MutationObserver(function (records) {
      records.forEach(function (rec) {
        (rec.addedNodes || []).forEach(function (node) {
          if (!node || node.nodeType !== 1) return;
          if (node.matches("section.panel")) markCollapsiblePanel(node);
          node.querySelectorAll("section.panel").forEach(markCollapsiblePanel);
        });
      });
    });
    panelObserver.observe(content, { childList: true, subtree: true });

    content.addEventListener("click", function (ev) {
      const target = ev.target;
      if (!target || !target.closest) return;
      if (target.closest("button, a, input, select, textarea, label")) return;
      const head = target.closest(".panel__head");
      if (!head) return;
      const panel = head.parentElement;
      if (!panel || !panel.hasAttribute("data-collapsible")) return;
      toggleCollapsiblePanel(panel);
    });

    content.addEventListener("keydown", function (ev) {
      if (ev.key !== "Enter" && ev.key !== " ") return;
      const head = ev.target;
      if (!head || head.nodeType !== 1) return;
      if (!head.matches(".panel__head[role='button']")) return;
      const panel = head.parentElement;
      if (!panel || !panel.hasAttribute("data-collapsible")) return;
      ev.preventDefault();
      toggleCollapsiblePanel(panel);
    });
  }

  // Caches invalidated on topbar refresh.
  let uiCache = null; // Promise<{items:[]}>
  let pagesCache = null; // Promise<{pages:[]}>
  let hooksCache = null; // Promise<Map<id, string[]>>
  const snapshotCache = Object.create(null); // url -> Promise<payload>
  // Rate-limit ops state, keyed by plugin name (gated by admin capabilities).
  const rlState = Object.create(null); // name -> {page, search, armed, msg, seq, keysPromise}

  const PAGE_SIZES = [25, 50, 100, 200];
  const FILTER_DEFAULTS = {
    hide_zero_calls: true,
    hide_zero_hits: true,
    show_down_services: false,
    hide_hash_like: true,
  };

  function errorText(e) {
    if (!e) return "";
    if (e.kind === "auth")
      return "The admin API rejected the stored token (HTTP 401). Set a valid token with the key button in the topbar.";
    if (e.status) return "HTTP " + e.status + " from " + (e.message || "the admin API") + ".";
    return e.message || "Could not reach the admin API.";
  }

  // ---------- shared fetches ----------
  function getUi() {
    if (!uiCache) uiCache = FH.api.json("/api/v1/plugins/ui");
    return uiCache;
  }
  function getPages() {
    if (!pagesCache) pagesCache = FH.api.json("/api/v1/plugin_pages");
    return pagesCache;
  }
  function getSnapshot(url) {
    if (!snapshotCache[url]) snapshotCache[url] = FH.api.json(url);
    return snapshotCache[url];
  }

  // Pipeline wiring: which resolve hook each plugin runs under comes from
  // the sanitized config (plugins[] entries carry id + hooks). Descriptor
  // names match config plugin ids, so the two join on that. Best-effort:
  // unreachable config simply means no hook labels are shown.
  function getHooksMap() {
    if (!hooksCache) {
      hooksCache = FH.api
        .json("/api/v1/config.json")
        .then(function (body) {
          const cfg = body && body.config ? body.config : {};
          const list = Array.isArray(cfg.plugins) ? cfg.plugins : [];
          const map = new Map();
          list.forEach(function (p) {
            if (!p || typeof p !== "object") return;
            const id = String(p.id != null ? p.id : p.type || "");
            if (!id || !p.hooks || typeof p.hooks !== "object") return;
            const entries = [];
            ["setup", "pre_resolve", "post_resolve"].forEach(function (h) {
              const raw = p.hooks[h];
              if (raw == null || raw === false) return;
              let priority = null;
              if (typeof raw === "number") {
                priority = raw;
              } else if (raw === true) {
                priority = 100;
              } else if (typeof raw === "object") {
                if (raw.enabled === false) return;
                priority = typeof raw.priority === "number" ? raw.priority : 100;
              }
              if (priority != null) entries.push({ hook: h, priority: priority });
            });
            if (entries.length) map.set(id, entries);
          });
          return map;
        })
        .catch(function () {
          return new Map();
        });
    }
    return hooksCache;
  }

  // Card/detail meta: the resolve hooks a plugin is wired into, one chip per
  // hook carrying its priority — e.g. "setup: 1" and "pre_resolve: 40".
  // Hook priority IS pipeline order, so the number earns its place here
  // (unlike the descriptor's admin-list sort number, which is not). Each hook
  // gets a color modifier class (hook-chip--setup / --pre-resolve /
  // --post-resolve) so the three pipeline stages read as distinct colors.
  function hookMeta(entries) {
    if (!entries || !entries.length) return "";
    return (
      '<span class="hook-chips">' +
      entries
        .map(function (e) {
          return (
            '<span class="hook-chip hook-chip--' + e.hook.replace(/_/g, "-") + '">' +
            FH.esc(e.hook) + ": " + e.priority + "</span>"
          );
        })
        .join("") +
      "</span>"
    );
  }
  function invalidate() {
    uiCache = null;
    pagesCache = null;
    hooksCache = null;
    for (const k of Object.keys(snapshotCache)) delete snapshotCache[k];
    for (const k of Object.keys(rlState)) delete rlState[k];
  }

  // ---------- formatting ----------
  function resolvePath(obj, path) {
    if (!path) return obj;
    let cur = obj;
    for (const part of String(path).split(".")) {
      if (cur == null) return undefined;
      cur = cur[part];
    }
    return cur;
  }

  const JSON_TOKEN_RE =
    /("(?:\\.|[^"\\])*")(\s*:)?|\b(true|false|null)\b|(-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)/g;

  // Pretty-printed, lightly highlighted JSON for object values.
  function jsonHtml(v) {
    let text;
    try {
      text = JSON.stringify(v, null, 2);
    } catch {
      text = String(v);
    }
    if (text == null) text = "null";
    let out = "";
    let last = 0;
    JSON_TOKEN_RE.lastIndex = 0;
    let m;
    while ((m = JSON_TOKEN_RE.exec(text)) !== null) {
      out += FH.esc(text.slice(last, m.index));
      if (m[1] !== undefined) {
        out +=
          '<span class="json-' + (m[2] !== undefined ? "key" : "str") + '">' +
          FH.esc(m[1]) + "</span>";
        if (m[2] !== undefined) out += FH.esc(m[2]);
      } else if (m[3] !== undefined) {
        out += '<span class="json-lit">' + m[3] + "</span>";
      } else {
        out += '<span class="json-num">' + m[4] + "</span>";
      }
      last = JSON_TOKEN_RE.lastIndex;
    }
    out += FH.esc(text.slice(last));
    return '<pre class="json mono">' + out + "</pre>";
  }

  function fmtValue(v) {
    if (v == null || v === "") return '<span class="dim">–</span>';
    if (typeof v === "boolean") return v ? "yes" : "no";
    if (typeof v === "number") return FH.fmt(v, Number.isInteger(v) ? 0 : 1);
    if (Array.isArray(v)) return v.length ? v.map(fmtScalar).join(", ") : '<span class="dim">–</span>';
    if (typeof v === "object") return jsonHtml(v);
    if (typeof v === "string") {
      // Config tables carry JSON-encoded values as strings; format those too.
      const t = v.trim();
      if (t && (t[0] === "{" || t[0] === "[")) {
        try {
          const parsed = JSON.parse(t);
          if (parsed && typeof parsed === "object") return jsonHtml(parsed);
        } catch {
          /* not JSON after all — fall through to plain text */
        }
      }
      return FH.esc(v);
    }
    return FH.esc(v);
  }
  function fmtScalar(v) {
    if (v == null) return "";
    if (typeof v === "object") return JSON.stringify(v);
    return String(v);
  }

  // Plugin copy sometimes quotes API paths or URL templates (e.g.
  // /api/v1/plugins/{name}/mdns). The UI never needs to show them.
  function stripApiUrls(text) {
    return String(text == null ? "" : text)
      .replace(/\s*(?:https?:\/\/\S+|\/api\/\S+)/g, "")
      .replace(/\s{2,}/g, " ")
      .trim();
  }

  // ---------- index ----------
  // One card per plugin: the main area links to the plugin view, and the
  // plugin's provided pages (GET /api/v1/plugin_pages) become smaller
  // footer links instead of a separate list of page cards.
  function pageLink(plugin, page) {
    const slug = String(page.slug || "");
    const title = String(page.title || slug);
    // Make the destination explicit: these links open the plugin's docs.
    const label = /documentation\s*$/i.test(title) ? title : title + " Documentation";
    return (
      '<a class="plugin-card__link" href="plugin.html?p=' + encodeURIComponent(plugin) + "&page=" + encodeURIComponent(slug) +
      '" aria-label="Open ' + FH.esc(label) + '">' +
      FH.icons.doc + "<span>" + FH.esc(label) + "</span></a>"
    );
  }

  function descCard(desc, pages, hooksMap) {
    const name = String(desc.name || "");
    // Kind drives the icon only: the title already names the plugin, so a
    // kind badge beside it would repeat the same words. Prefer the
    // descriptor's kind, fall back to the plugin's own pages.
    const kind = desc.kind
      ? String(desc.kind)
      : pages.length && pages[0] && pages[0].kind
        ? String(pages[0].kind)
        : "";
    // Appearing on this page means the plugin is loaded, so "active" needs
    // no badge; only an explicitly disabled plugin is marked, in red.
    const inactive = desc.enabled === false;
    const links = pages.length
      ? '<span class="plugin-card__links">' + pages.map(function (p) { return pageLink(name, p); }).join("") + "</span>"
      : "";
    return (
      '<div class="plugin-card">' +
      '<a class="plugin-card__main" href="plugin.html?p=' + encodeURIComponent(name) + '" aria-label="Open ' + FH.esc(desc.title || name) + '">' +
      '<span class="plugin-card__title"><span class="plugin-icon">' + FH.pluginIcon({ kind: kind }) + "</span>" +
      FH.esc(desc.title || name) + "</span>" +
      '<span class="plugin-card__desc">' +
      '<span class="plugin-id">' + FH.esc(name) + "</span>" +
      "</span>" +
      '<span class="plugin-card__meta">' +
      hookMeta(hooksMap.get(name)) +
      (inactive ? '<span class="badge badge--danger push-right">inactive</span>' : "") +
      "</span>" +
      "</a>" +
      links +
      "</div>"
    );
  }

  // Plugins that provide pages but no descriptor keep a card of their own;
  // its main link opens the first page. Same shape as descCard: icon, title,
  // id chip and hook meta. These plugins are always loaded, so no status
  // badge.
  function pageOnlyCard(plugin, pages, hooksMap) {
    const first = pages[0] || {};
    const rest = pages.slice(1);
    const kind = first.kind ? String(first.kind) : "";
    const links = rest.length
      ? '<span class="plugin-card__links">' + rest.map(function (p) { return pageLink(plugin, p); }).join("") + "</span>"
      : "";
    return (
      '<div class="plugin-card">' +
      '<a class="plugin-card__main" href="plugin.html?p=' + encodeURIComponent(plugin) + "&page=" + encodeURIComponent(String(first.slug || "")) +
      '" aria-label="Open ' + FH.esc(first.title || plugin) + '">' +
      '<span class="plugin-card__title"><span class="plugin-icon">' + FH.pluginIcon({ kind: kind }) + "</span>" +
      FH.esc(first.title || plugin) + "</span>" +
      '<span class="plugin-card__desc">' +
      '<span class="plugin-id">' + FH.esc(plugin) + "</span>" +
      "</span>" +
      '<span class="plugin-card__meta">' +
      hookMeta(hooksMap.get(plugin)) +
      "</span>" +
      "</a>" +
      links +
      "</div>"
    );
  }

  let idxSeq = 0;
  function renderIndex() {
    const seq = ++idxSeq;
    content.innerHTML =
      '<div aria-busy="true" aria-label="Loading plugins" class="plugin-grid">' +
      Array.from({ length: 4 }, function () {
        return '<div class="skeleton skeleton--card"></div>';
      }).join("") +
      '<p class="state-block__text span-all">Loading plugin registry…</p></div>';

    Promise.allSettled([getUi(), getPages(), getHooksMap()]).then(function (results) {
      if (seq !== idxSeq) return;
      const uiRes = results[0];
      const pagesRes = results[1];
      const hooksMap = results[2].status === "fulfilled" ? results[2].value : new Map();
      const items = uiRes.status === "fulfilled" && uiRes.value && Array.isArray(uiRes.value.items) ? uiRes.value.items : [];
      const pages =
        pagesRes.status === "fulfilled" && pagesRes.value && Array.isArray(pagesRes.value.pages) ? pagesRes.value.pages : [];

      if (uiRes.status === "rejected" && pagesRes.status === "rejected") {
        content.innerHTML =
          '<section class="panel"><div class="panel__body">' +
          FH.stateBlock("error", {
            title: "Could not load plugin registry",
            text: errorText(uiRes.reason),
          }) +
          "</div></section>";
        bindRetry(renderIndex);
        return;
      }

      // Merge both registries into one card per plugin: descriptor cards
      // carry the plugin's pages as footer links; plugins with pages but no
      // descriptor keep a card whose main link opens its first page.
      const pagesByPlugin = new Map();
      pages.forEach(function (pg) {
        const key = String((pg && pg.plugin) || "");
        if (!key) return;
        if (!pagesByPlugin.has(key)) pagesByPlugin.set(key, []);
        pagesByPlugin.get(key).push(pg);
      });
      const cards = items.map(function (desc) {
        const name = String((desc && desc.name) || "");
        const own = pagesByPlugin.get(name) || [];
        pagesByPlugin.delete(name);
        return descCard(desc, own, hooksMap);
      });
      pagesByPlugin.forEach(function (pgs, name) {
        cards.push(pageOnlyCard(name, pgs, hooksMap));
      });
      FH.setNavCount("plugins", cards.length);
      FH.setNavPlugins(items); // sidebar lists every plugin with type + ID

      let html =
        '<section class="panel"><div class="panel__body">' +
        '<p class="page-intro">Plugins discovered on this foghorn instance. Click a card to open the plugin; ' +
        "the links below a card open the pages that plugin provides. Every page shows live data from the plugin. " +
        "Each card labels the resolve hook the plugin runs under (setup, pre_resolve, post_resolve).</p>" +
        "</div></section>";
      if (cards.length) {
        html += '<div class="plugin-grid">' + cards.join("") + "</div>";
      } else {
        html =
          '<section class="panel"><div class="panel__body">' +
          FH.stateBlock("empty", {
            title: "No plugins loaded",
            text: "foghorn started with no plugins exposing admin UI. Enable plugins in the config and reload to populate this index.",
          }) +
          "</div></section>";
      }
      content.innerHTML = html;
    });
  }

  function bindRetry(fn) {
    const retry = content.querySelector("[data-retry]");
    if (retry) retry.addEventListener("click", fn);
  }

  // ---------- detail: descriptor-driven ----------
  // Head: icon, title, the instance-id badge and hook chips. No kind badge:
  // the title says what the plugin is and the id badge identifies the
  // instance — the kind text would only repeat the label above it (same
  // reasoning as the sidebar nav).
  function detailHead(desc, hooks) {
    return (
      '<div class="plugin-page-head">' +
      '<span class="plugin-icon" aria-hidden="true">' + FH.pluginIcon(desc) + "</span>" +
      "<div><h2>" + FH.esc(desc.title || desc.name) + "</h2>" +
      '<p><span class="plugin-id">' + FH.esc(desc.name) + "</span>" +
      (hooks && hooks.length ? " " + hookMeta(hooks) : "") +
      "</p></div></div>"
    );
  }

  function tableUrl(desc, sectionId) {
    const ep = desc && desc.endpoints && desc.endpoints.snapshot ? String(desc.endpoints.snapshot) : "";
    const sid = encodeURIComponent(String(sectionId || ""));
    if (!sid) return "";
    if (ep.indexOf("/api/v1/cache") === 0) return "/api/v1/cache/table/" + sid;
    if (ep.indexOf("/api/v1/stats") === 0) return "/api/v1/stats/table/" + sid;
    const name = desc && desc.name ? String(desc.name) : "";
    if (!name) return "";
    return "/api/v1/plugins/" + encodeURIComponent(name) + "/table/" + sid;
  }

  function defaultSortDir(items, key) {
    const vals = (items || []).map(function (r) { return r ? r[key] : null; }).filter(function (v) { return v != null && v !== ""; });
    return vals.length && vals.every(function (v) { return typeof v === "number"; }) ? "desc" : "asc";
  }

  function tableQuery(st) {
    const q = [];
    q.push("page=" + st.page);
    q.push("page_size=" + st.pageSize);
    if (st.sortKey) {
      q.push("sort_key=" + encodeURIComponent(st.sortKey));
      q.push("sort_dir=" + encodeURIComponent(st.sortDir));
    }
    if (st.search) q.push("search=" + encodeURIComponent(st.search));
    Object.keys(st.filters).forEach(function (k) {
      if (st.filters[k]) q.push(encodeURIComponent(k) + "=1");
    });
    return q.join("&");
  }

  function defaultFilterState(section) {
    const filters = Object.create(null);
    (Array.isArray(section.filters) ? section.filters : []).forEach(function (f) {
      if (f && f.id) {
        const id = String(f.id);
        filters[id] = Object.hasOwn(FILTER_DEFAULTS, id) ? FILTER_DEFAULTS[id] : true;
      }
    });
    return filters;
  }

  function pagedTableHtml(desc, section) {
    const url = tableUrl(desc, section.id);
    if (!url) return "";
    const filters = defaultFilterState(section);

    const title = section.title || "Items";
    const columns = Array.isArray(section.columns) ? section.columns : [];
    if (!columns.length) return "";

    const filtersHtml = Object.keys(filters).length
      ? '<div class="toolbar mt-3">' +
        Object.keys(filters).map(function (fid) {
          const f = (section.filters || []).find(function (x) { return x && String(x.id) === fid; }) || {};
          return (
            '<label class="check-label">' +
            '<input type="checkbox" data-ptfilter="' + FH.esc(fid) + '" class="check-input"' +
            (filters[fid] ? " checked" : "") + ">" +
            FH.esc(f.label || fid) +
            "</label>"
          );
        }).join("") +
        "</div>"
      : "";

    return (
      '<section class="panel mb-4" data-ptable="' + FH.esc(section.id) + '">' +
      '<div class="panel__head"><span class="panel__title">' + FH.esc(title) + "</span>" +
      '<span class="panel__sub" data-ptcount></span></div>' +
      '<div class="panel__body">' +
      '<div class="search search--wide">' + FH.icons.search +
      '<input class="input" type="search" data-ptsearch placeholder="Search…" aria-label="Search ' + FH.esc(title) + '" value=""></div>' +
      filtersHtml +
      '<div data-ptbody class="mt-3"></div>' +
      "</div></section>"
    );
  }

  function loadPagedTable(panel, desc, section) {
    if (!panel || !panel.isConnected) return;
    const body = panel.querySelector("[data-ptbody]");
    const countEl = panel.querySelector("[data-ptcount]");
    const st = panelStates.get(panel);
    if (!st || !body) return;

    const url = tableUrl(desc, section.id);
    const seq = ++st.seq;
    st.loading = true;
    st.error = null;
    body.innerHTML = FH.stateBlock("loading", { rows: 4 });

    FH.api.json(url + "?" + tableQuery(st))
      .then(function (d) {
        if (seq !== st.seq) return;
        st.loading = false;
        st.items = Array.isArray(d.items) ? d.items : [];
        st.total = d.total || 0;
        st.totalPages = Math.max(1, d.total_pages || 1);
        if (countEl) countEl.textContent = FH.fmt(st.total) + (st.total === 1 ? " row" : " rows");
        renderPagedBody(panel, desc, section, st, body);
      })
      .catch(function (err) {
        if (seq !== st.seq) return;
        st.loading = false;
        st.error = err;
        body.innerHTML = FH.stateBlock("error", { title: "Could not load table", text: errorText(err) });
        const retry = body.querySelector("[data-retry]");
        if (retry) retry.addEventListener("click", function () { loadPagedTable(panel, desc, section); });
      });
  }

  const panelStates = new WeakMap();

  function renderPagedBody(panel, desc, section, st, body) {
    const columns = Array.isArray(section.columns) ? section.columns : [];
    if (st.error) return; // error block already rendered by caller
    if (!st.items.length) {
      body.innerHTML =
        '<p class="state-block__text">' +
        (st.search || Object.keys(st.filters).some(function (k) { return st.filters[k]; })
          ? "No rows match the current search and filters."
          : "This table is empty.") +
        "</p>";
      return;
    }

    let head = "<tr>";
    columns.forEach(function (col) {
      const key = String(col.key || "");
      const label = col.label || key;
      const isSorted = st.sortKey && key === st.sortKey;
      const arrow = isSorted ? (st.sortDir === "desc" ? " ▼" : " ▲") : "";
      head +=
        "<th" + (col.align === "right" ? ' class="is-num"' : "") +
        (isSorted ? ' aria-sort="' + (st.sortDir === "desc" ? "descending" : "ascending") + '"' : "") +
        ">" +
        (key
          ? '<button type="button" data-ptsort="' + FH.esc(key) + '" aria-label="Sort by ' + FH.esc(label) + '">' +
            FH.esc(label) + arrow + "</button>"
          : FH.esc(label)) +
        "</th>";
    });
    head += "</tr>";

    let rows = "";
    st.items.forEach(function (row) {
      rows += "<tr>";
      columns.forEach(function (col) {
        const key = String(col.key || "");
        const v = key ? resolvePath(row, key) : null;
        // Columns the descriptor marks html:true carry server-rendered markup
        // (e.g. instance_html with <strong>/<a>); insert it as-is.
        const cell = col.html === true && typeof v === "string" && v !== "" ? v : fmtValue(v);
        rows += "<td" + (col.align === "right" ? ' class="is-num"' : "") + ">" + cell + "</td>";
      });
      rows += "</tr>";
    });

    const from = st.total ? (st.page - 1) * st.pageSize + 1 : 0;
    const to = Math.min(st.page * st.pageSize, st.total);
    const pager =
      '<div class="pagination mt-3">' +
      '<button class="btn btn--ghost btn--sm" type="button" data-ptpage="prev"' + (st.page <= 1 ? " disabled" : "") + ">&#8592; Prev</button>" +
      '<span class="pagination__info">' + FH.fmt(from) + "&#8211;" + FH.fmt(to) + " of " + FH.fmt(st.total) + "</span>" +
      '<button class="btn btn--ghost btn--sm" type="button" data-ptpage="next"' + (st.page >= st.totalPages ? " disabled" : "") + ">Next &#8594;</button>" +
      '<select class="select" data-ptsize aria-label="Rows per page">' +
      PAGE_SIZES.map(function (n) {
        return '<option value="' + n + '"' + (n === st.pageSize ? " selected" : "") + ">" + n + " / page</option>";
      }).join("") +
      "</select></div>";

    body.innerHTML =
      '<div class="table-wrap table-wrap--scroll"><table class="table"><caption class="visually-hidden">' +
      FH.esc(section.title || "Data table") +
      "</caption><thead>" + head + "</thead><tbody>" + rows + "</tbody></table></div>" + pager;

    // wire events
    body.querySelectorAll("[data-ptsort]").forEach(function (btn) {
      btn.addEventListener("click", function () {
        const key = btn.getAttribute("data-ptsort");
        if (st.sortKey === key) st.sortDir = st.sortDir === "asc" ? "desc" : "asc";
        else {
          st.sortKey = key;
          st.sortDir = defaultSortDir(st.items, key);
        }
        st.page = 1;
        loadPagedTable(panel, desc, section);
      });
    });
    body.querySelectorAll("[data-ptpage]").forEach(function (btn) {
      btn.addEventListener("click", function () {
        if (btn.getAttribute("data-ptpage") === "prev" && st.page > 1) st.page -= 1;
        else if (btn.getAttribute("data-ptpage") === "next" && st.page < st.totalPages) st.page += 1;
        else return;
        loadPagedTable(panel, desc, section);
      });
    });
    const sizeSel = body.querySelector("[data-ptsize]");
    if (sizeSel) {
      sizeSel.addEventListener("change", function () {
        st.pageSize = parseInt(sizeSel.value, 10) || 50;
        st.page = 1;
        loadPagedTable(panel, desc, section);
      });
    }
  }

  function wirePagedTable(panel, desc, section) {
    if (!panel) return;
    const st = {
      page: 1,
      pageSize: 50,
      sortKey: "",
      sortDir: "",
      search: "",
      filters: defaultFilterState(section),
      items: [],
      total: 0,
      totalPages: 1,
      loading: false,
      error: null,
      seq: 0,
    };
    panelStates.set(panel, st);

    const searchInput = panel.querySelector("[data-ptsearch]");
    let searchTimer = null;
    if (searchInput) {
      searchInput.addEventListener("input", function () {
        st.search = searchInput.value.trim();
        if (searchTimer) clearTimeout(searchTimer);
        searchTimer = setTimeout(function () {
          st.page = 1;
          loadPagedTable(panel, desc, section);
        }, 400);
      });
    }
    panel.querySelectorAll("[data-ptfilter]").forEach(function (cb) {
      cb.addEventListener("change", function () {
        st.filters[cb.getAttribute("data-ptfilter")] = cb.checked;
        st.page = 1;
        loadPagedTable(panel, desc, section);
      });
    });
    loadPagedTable(panel, desc, section);
  }

  function kvSectionHtml(valueMap, section) {
    const title = section.title || "Stats";
    let specRows = Array.isArray(section.rows) ? section.rows.filter(function (r) { return r && r.key; }) : [];
    if (!specRows.length && valueMap && typeof valueMap === "object") {
      specRows = Object.keys(valueMap).sort().map(function (k) { return { key: k, label: k }; });
    }
    if (!specRows.length) {
      return (
        '<section class="panel panel--kv mb-4"><div class="panel__head"><span class="panel__title">' +
        FH.esc(title) + '</span></div><div class="panel__body"><p class="state-block__text">No data reported.</p></div></section>'
      );
    }
    const alignRight = section.align === "right";
    function dlHtml(rows) {
      let dl = '<dl class="kv">';
      rows.forEach(function (r) {
        const key = String(r.key);
        const has = valueMap && typeof valueMap === "object" && Object.prototype.hasOwnProperty.call(valueMap, key);
        const v = has ? valueMap[key] : r.value;
        dl +=
          "<dt>" + FH.esc(r.label || key) + "</dt>" +
          "<dd" + (alignRight ? ' class="text-right"' : "") + ">" + fmtValue(v) + "</dd>";
      });
      return dl + "</dl>";
    }
    // Summary/settings panels read as two columns of pairs once there are
    // enough rows; short ones stay single-column.
    let body = dlHtml(specRows);
    if (specRows.length > 2) {
      const half = Math.ceil(specRows.length / 2);
      body =
        '<div class="kv-cols">' + dlHtml(specRows.slice(0, half)) + dlHtml(specRows.slice(half)) + "</div>";
    }
    return (
      '<section class="panel panel--kv mb-4"><div class="panel__head"><span class="panel__title">' +
      FH.esc(title) + '</span></div><div class="panel__body">' + body + "</div></section>"
    );
  }

  function renderDescriptor(name) {
    content.innerHTML =
      '<div class="plugin-page-head"><span class="plugin-icon">' + FH.icons.plugins + '</span>' +
      '<div><h2>' + FH.esc(name) + '</h2><p>loading…</p></div></div>' +
      '<section class="panel"><div class="panel__body">' + FH.stateBlock("loading", { rows: 5 }) + "</div></section>";

    Promise.all([getUi(), getHooksMap()])
      .then(function (results) {
        const ui = results[0];
        const hooksMap = results[1];
        const items = ui && Array.isArray(ui.items) ? ui.items : [];
        FH.setNavPlugins(items); // keep the sidebar list fresh on detail pages too
        const desc = items.find(function (d) { return String(d.name) === name; });
        if (!desc) {
          document.title = "Unknown plugin · foghorn";
          content.innerHTML =
            '<section class="panel"><div class="panel__body">' +
            FH.stateBlock("error", {
              title: "Unknown plugin",
              text: 'No plugin named "' + name + '" is registered on this foghorn instance.',
              action: '<a class="btn" href="plugins.html">Back to all plugins</a>',
            }) +
            "</div></section>";
          return;
        }
        document.title = (desc.title || name) + " · foghorn";
        const topTitle = document.querySelector(".topbar__title");
        if (topTitle) topTitle.textContent = desc.title || name;

        const sections = desc.layout && Array.isArray(desc.layout.sections) ? desc.layout.sections : [];
        const kvSections = sections.filter(function (s) { return s && (!s.type || s.type === "kv"); });
        const tableSections = sections.filter(function (s) { return s && s.type === "table"; });
        const needSnapshot = kvSections.length || !sections.length;

        // Summary/settings panels come first: reserve the kv slot before the
        // table panels land, so the async snapshot fills it above the tables.
        let html = detailHead(desc, hooksMap.get(String(desc.name || "")));
        if (needSnapshot) html += '<div data-kvslot></div>';
        content.innerHTML = html;

        // Blocking plugins (filter, access control) get an activity panel
        // (block totals, deny-rate chart, top blocked domains) fed by the
        // query log; it loads independently and lands between the kv
        // sections and tables.
        const activityLabel = ACTIVITY_KIND_LABELS[String(desc.kind || "")];
        if (activityLabel) {
          content.insertAdjacentHTML("beforeend", '<div data-activityslot></div>');
          loadActivity(name, activityLabel);
        }

        function placeSnapshotHtml(markup) {
          const slot = content.querySelector("[data-kvslot]");
          if (slot) slot.innerHTML = markup;
          else content.insertAdjacentHTML("beforeend", markup);
        }

        // Tables load independently of the snapshot.
        tableSections.forEach(function (section) {
          if (!section.id) return;
          const markup = pagedTableHtml(desc, section);
          if (!markup) return;
          content.insertAdjacentHTML("beforeend", markup);
          const panels = content.querySelectorAll("[data-ptable]");
          wirePagedTable(panels[panels.length - 1], desc, section);
        });

        // Rate-limit ops panel, gated by admin capabilities.
        rlAttach(name);

        if (!needSnapshot) return;

        const snapUrl = desc.endpoints && desc.endpoints.snapshot ? String(desc.endpoints.snapshot) : "";
        if (!snapUrl) {
          placeSnapshotHtml(
            '<section class="panel"><div class="panel__body">' +
            FH.stateBlock("error", { title: "No snapshot endpoint", text: "This plugin descriptor does not declare endpoints.snapshot." }) +
            "</div></section>"
          );
          return;
        }
        getSnapshot(snapUrl)
          .then(function (payload) {
            const data = payload && payload.data ? payload.data : payload;
            if (String(desc.kind || "") === "rate_limit") {
              // Rate-limit plugins headline RPS plus an all-time denied
              // count. The denied total comes from the stats snapshot
              // (pre_deny_<instance>): the query log undercounts rate-limit
              // denials (episode suppression), while that counter counts
              // every denial regardless of logging. A backend without the
              // counter simply omits the card.
              return FH.api
                .json("/api/v1/stats")
                .catch(function () {
                  return null;
                })
                .then(function (statsBody) {
                  const totals = (statsBody && statsBody.totals) || {};
                  const denied = totals["pre_deny_" + name];
                  placeSnapshotHtml(
                    rateLimitKpisHtml(
                      data && data.activity,
                      typeof denied === "number" && isFinite(denied) ? denied : null
                    ) + snapshotBodyHtml(data, sections, kvSections)
                  );
                });
            }
            placeSnapshotHtml(
              kindKpisHtml(desc, data) + snapshotBodyHtml(data, sections, kvSections)
            );
          })
          .catch(function (err) {
            placeSnapshotHtml(
              '<section class="panel"><div class="panel__body">' +
              FH.stateBlock("error", { title: "Could not load snapshot", text: errorText(err) }) +
              "</div></section>"
            );
            const retry = content.querySelector("[data-retry]");
            if (retry) retry.addEventListener("click", function () { renderDescriptor(name); });
          });
      })
      .catch(function (err) {
        content.innerHTML =
          '<section class="panel"><div class="panel__body">' +
          FH.stateBlock("error", { title: "Could not load plugin registry", text: errorText(err) }) +
          "</div></section>";
        bindRetry(function () { renderDescriptor(name); });
      });
  }

  // ---------- detail: rate-limit KPIs ----------
  // Rate-limit plugins headline their live measurements above the kv
  // sections. The backend keeps RPS apart in data.activity; a missing
  // activity dict (e.g. a backend that predates the split) renders no row
  // for it. The all-time denied count comes from the stats snapshot
  // (pre_deny_<instance>) — null omits the card.
  function fmtRps(v) {
    if (typeof v !== "number" || !isFinite(v)) return "—";
    return String(Math.round(v * 10) / 10);
  }

  function rateLimitKpisHtml(activity, denied) {
    const cards = [];
    if (activity && typeof activity === "object") {
      cards.push(
        activityKpi("Current RPS", fmtRps(activity.current_rps), "live enforcement window", true),
        activityKpi("Max RPS (total)", fmtRps(activity.total_max_rps), "highest recorded RPS"),
        activityKpi("Average RPS (total)", fmtRps(activity.total_avg_rps), "across all recorded windows")
      );
    }
    if (typeof denied === "number" && isFinite(denied)) {
      cards.push(
        activityKpi(
          "Denied · all time",
          FH.fmt(denied),
          "rate-limited queries since stats began",
          !cards.length
        )
      );
    }
    if (!cards.length) return "";
    return (
      '<div class="grid grid--kpi mb-4" aria-label="Rate limit activity">' +
      cards.join("") +
      "</div>"
    );
  }

  // The kv sections (or the raw-payload fallback when a plugin declares
  // none) that follow the KPI strip on a plugin page.
  function snapshotBodyHtml(data, sections, kvSections) {
    if (!sections.length) {
      // Fallback: pretty-print the raw payload.
      return (
        '<section class="panel"><div class="panel__head"><span class="panel__title">Snapshot</span></div>' +
        '<div class="panel__body">' + jsonHtml(data) + "</div></section>"
      );
    }
    let out = "";
    kvSections.forEach(function (section) {
      const value = resolvePath(data, section.path);
      if (value && typeof value === "object") out += kvSectionHtml(value, section);
    });
    return out;
  }

  // ---------- detail: blocking-plugin activity ----------
  // Filter and access-control plugins surface what the query log knows
  // about them: block totals, the deny-rate chart and the most blocked
  // domains, fed by /api/v1/plugins/{name}/activity. Instances without a
  // query-log store answer status "disabled"; the panel explains itself
  // instead of pretending to be empty.
  const ACTIVITY_KIND_LABELS = {
    filter: "filter",
    access_control: "access control",
  };
  function fmtPct(v) {
    if (typeof v !== "number" || !isFinite(v)) return "—";
    if (v === 0) return "0%";
    if (v < 1) return v.toFixed(2) + "%";
    return v.toFixed(1) + "%";
  }

  function windowLabel(payload) {
    const w = payload && payload.window;
    if (!w || !w.start_ts || !w.end_ts) return "";
    const secs = w.end_ts - w.start_ts;
    if (secs >= 86400 && secs % 86400 === 0) {
      const d = Math.round(secs / 86400);
      return d + (d === 1 ? " day" : " days");
    }
    const h = Math.max(1, Math.round(secs / 3600));
    return h + (h === 1 ? " hour" : " hours");
  }

  function bucketLabel(payload) {
    const w = payload && payload.window;
    const secs = w && w.bucket_seconds;
    if (!secs) return "";
    if (secs % 86400 === 0) {
      const d = secs / 86400;
      return d === 1 ? "1 day" : d + " days";
    }
    if (secs % 3600 === 0) {
      const h = secs / 3600;
      return h === 1 ? "1 hour" : h + " hours";
    }
    return Math.max(1, Math.round(secs / 60)) + " min";
  }

  function activityKpi(label, value, sub, accent) {
    return (
      '<div class="kpi' + (accent ? " kpi--accent" : "") + '">' +
      '<span class="kpi__label">' + FH.esc(label) + "</span>" +
      '<span class="kpi__value">' + FH.esc(String(value)) + "</span>" +
      (sub ? '<span class="kpi__delta">' + FH.esc(sub) + "</span>" : "") +
      "</div>"
    );
  }

  function activityHtml(payload, label) {
    label = label || "filter";
    if (!payload || payload.status === "disabled") {
      return (
        '<section class="panel"><div class="panel__body">' +
        FH.stateBlock("empty", {
          title: "Activity tracking is off",
          text: "This instance is not recording a query log, so " + label + " activity cannot be charted.",
        }) +
        "</div></section>"
      );
    }
    const range = windowLabel(payload);
    const bl = range ? "last " + range : "window";
    const blocks = payload.blocks || {};
    const series = Array.isArray(payload.series) ? payload.series : [];
    const tops = Array.isArray(payload.top_domains) ? payload.top_domains : [];

    let out =
      '<div class="grid grid--kpi mb-4" aria-label="' + FH.esc(label) + ' activity">' +
      activityKpi("Blocked · " + bl, FH.fmt(blocks.window || 0), "denied by this plugin", true) +
      activityKpi("Deny rate", fmtPct(payload.deny_rate_pct), "blocked / all queries") +
      activityKpi("Blocked · all time", FH.fmt(blocks.all_time || 0), "since logging began") +
      "</div>";

    // Deny-rate chart: blocked share of all queries per bucket.
    const points = series.map(function (s) {
      return { t: s.t, v: s.queries > 0 ? (s.blocks / s.queries) * 100 : 0 };
    });
    let chartBody;
    if (!points.length || !(blocks.window || 0)) {
      chartBody =
        '<p class="panel__empty">No blocked queries recorded in the ' +
        FH.esc(bl) +
        ".</p>";
    } else if (window.FHCharts) {
      chartBody = window.FHCharts.area(
        [{ name: "deny rate", color: "var(--warn)", points: points }],
        {
          height: 220,
          yUnit: "%",
          unit: "% blocked",
          ariaLabel: label + " deny rate over time",
          xWithDate: true,
        }
      );
    } else {
      chartBody =
        '<p class="panel__empty">Charts are unavailable on this page.</p>';
    }
    const bucket = bucketLabel(payload);
    out +=
      '<section class="panel mb-4" aria-label="' + FH.esc(label) + ' deny rate">' +
      '<div class="panel__head"><span class="panel__title">Deny rate</span>' +
      (bucket
        ? ' <span class="panel__sub">share of queries blocked per ' + FH.esc(bucket) + "</span>"
        : "") +
      "</div>" +
      '<div class="panel__body">' + chartBody + "</div></section>";

    // Most blocked domains, ranked by block count within the window.
    let topBody;
    if (!tops.length) {
      topBody =
        '<p class="panel__empty">No blocked domains in the ' +
        FH.esc(bl) +
        ".</p>";
    } else {
      let max = 0;
      tops.forEach(function (t) {
        if ((t.count || 0) > max) max = t.count || 0;
      });
      const total = blocks.window || 0;
      const list = tops
        .map(function (it, i) {
          const count = it.count || 0;
          const sharePct = total > 0 ? (count / total) * 100 : 0;
          return (
            '<li class="ranklist__item">' +
            '<span class="ranklist__rank num">' + (i + 1) + "</span>" +
            '<span class="ranklist__name" title="' + FH.esc(it.name) + '">' + FH.esc(it.name) + "</span>" +
            '<span class="ranklist__bar">' + FH.meter(max > 0 ? (count / max) * 100 : 0) + "</span>" +
            '<span class="ranklist__count num">' + FH.fmt(count) + "</span>" +
            '<span class="ranklist__share num">' +
            (sharePct >= 10 ? sharePct.toFixed(0) : sharePct.toFixed(1)) +
            "%</span>" +
            "</li>"
          );
        })
        .join("");
      topBody = '<ol class="ranklist" aria-label="Most blocked domains">' + list + "</ol>";
    }
    out +=
      '<section class="panel" aria-label="Most blocked domains">' +
      '<div class="panel__head"><span class="panel__title">Most blocked domains</span> ' +
      '<span class="panel__sub">by blocks in the ' + FH.esc(bl) + "</span></div>" +
      '<div class="panel__body">' + topBody + "</div></section>";
    return out;
  }

  function loadActivity(name, label) {
    label = label || "filter";
    const slot = content.querySelector("[data-activityslot]");
    if (!slot) return;
    FH.api
      .json("/api/v1/plugins/" + encodeURIComponent(name) + "/activity")
      .then(function (payload) {
        slot.innerHTML = activityHtml(payload, label);
        if (window.FHCharts && window.FHCharts.bind) window.FHCharts.bind(slot);
      })
      .catch(function (err) {
        slot.innerHTML =
          '<section class="panel"><div class="panel__body">' +
          FH.stateBlock("error", { title: "Could not load " + label + " activity", text: errorText(err) }) +
          "</div></section>";
      });
  }

  // ---------- detail: per-kind KPI strip ----------
  // Dynamic host modules headline what they resolved (containers, guests,
  // hosts, endpoints); zone/file/cache plugins headline their managed-object
  // counts. Keyed off the descriptor kind and the snapshot payload the page
  // already fetched — kinds with nothing structured in the snapshot render
  // no row (evidence omitted), and blocking plugins headline their activity
  // instead (see above).
  function num(v) {
    return typeof v === "number" && isFinite(v) ? v : 0;
  }

  function kindKpisHtml(desc, data) {
    const kind = String((desc && desc.kind) || "");
    const summary =
      data && data.summary && typeof data.summary === "object" ? data.summary : {};
    const cards = [];
    const endpoints = function () {
      return Array.isArray(summary.endpoints) ? summary.endpoints.length : 0;
    };

    if (kind === "docker_hosts") {
      cards.push(
        activityKpi("Containers", FH.fmt(num(summary.total_containers)), "resolved host names", true),
        activityKpi("Endpoints", FH.fmt(endpoints()), "docker APIs polled")
      );
    } else if (kind === "proxmox_hosts") {
      const guests = Array.isArray(data && data.guests) ? data.guests : [];
      const running = guests.filter(function (g) {
        return String((g && g.status) || "").toLowerCase() === "running";
      }).length;
      cards.push(
        activityKpi("Guests", FH.fmt(num(summary.total_guests)), running + " running", true),
        activityKpi("Endpoints", FH.fmt(endpoints()), "Proxmox APIs polled")
      );
    } else if (kind === "unifi_hosts") {
      cards.push(
        activityKpi("Hosts", FH.fmt(num(summary.total_hosts)), "DNS hosts", true),
        activityKpi("Clients", FH.fmt(num(summary.total_clients)), "UniFi clients"),
        activityKpi("Devices", FH.fmt(num(summary.total_devices)), "UniFi devices"),
        activityKpi("Endpoints", FH.fmt(endpoints()), "UniFi controllers")
      );
    } else if (kind === "kubernetes_hosts") {
      cards.push(
        activityKpi("Entries", FH.fmt(num(summary.total_entries)), "resolved names", true),
        activityKpi("Services", FH.fmt(num(summary.services)), "cluster services"),
        activityKpi("Pods", FH.fmt(num(summary.pods)), "cluster pods")
      );
    } else if (kind === "mdns") {
      const up = Array.isArray(data && data.services) ? data.services.length : 0;
      const down = Array.isArray(data && data.down_services) ? data.down_services.length : 0;
      const domains = Array.isArray(summary.domains) ? summary.domains.length : 0;
      cards.push(
        activityKpi("Services", FH.fmt(num(summary.total_services)), up + " up · " + down + " down", true),
        activityKpi("Hosts", FH.fmt(num(summary.total_hosts)), "seen on the network"),
        activityKpi("Domains", FH.fmt(domains), "discovery + DNS suffixes")
      );
    } else if (kind === "etc_hosts") {
      const entries = Array.isArray(data && data.entries) ? data.entries : [];
      const sources = {};
      entries.forEach(function (e) {
        if (e && e.source) sources[String(e.source)] = true;
      });
      cards.push(
        activityKpi(
          "Entries",
          FH.fmt(num(summary.total_entries)),
          num(summary.ipv4_entries) + " IPv4 · " + num(summary.ipv6_entries) + " IPv6",
          true
        ),
        activityKpi("Source files", FH.fmt(Object.keys(sources).length), "hosts files read"),
        activityKpi("Reverse", FH.fmt(num(summary.reverse_entries)), "PTR entries")
      );
    } else if (kind === "zone_records") {
      cards.push(
        activityKpi("Zones", FH.fmt(num(summary.zones)), "loaded zones", true),
        activityKpi("RRsets", FH.fmt(num(summary.rrsets)), "resource record sets"),
        activityKpi("Records", FH.fmt(num(summary.records)), "total records")
      );
    } else if (kind === "file_downloader") {
      const dl =
        data && data.downloader && typeof data.downloader === "object" ? data.downloader : {};
      const lists = Array.isArray(data && data.lists) ? data.lists : [];
      const failing = lists.filter(function (l) {
        return l && l.status === "failing";
      }).length;
      cards.push(
        activityKpi("Lists", FH.fmt(num(dl.url_count)), "download URLs", true),
        activityKpi("Present", FH.fmt(num(dl.files_present)), "files on disk")
      );
      if (failing > 0) {
        cards.push(activityKpi("Failing", FH.fmt(failing), "lists from the last run"));
      }
    } else if (kind === "cache_memory" || kind === "cache_sqlite") {
      const hits = num(summary.cache_hits);
      const misses = num(summary.cache_misses);
      const ratio = hits + misses ? Math.round((hits / (hits + misses)) * 1000) / 10 : 0;
      cards.push(
        activityKpi(
          "Hit ratio",
          ratio + "%",
          FH.fmt(hits) + " hits · " + FH.fmt(misses) + " misses",
          true
        ),
        activityKpi(
          "Live entries",
          FH.fmt(num(summary.live_entries)),
          "of " + FH.fmt(num(summary.total_entries)) + " total"
        )
      );
    }

    if (!cards.length) return "";
    return (
      '<div class="grid grid--kpi mb-4" aria-label="Plugin KPIs">' +
      cards.join("") +
      "</div>"
    );
  }

  // ---------- detail: plugin-provided pages ----------
  // Pages without HTML fragments fall back to the plugin's Markdown
  // documentation, bundled under docs/plugins/ (copied from the foghorn
  // repo by build.mjs). Kind maps to the doc file; mdns lives in
  // mdns_bridge.md upstream.
  const DOC_BY_KIND = {
    rate_limit: "rate_limit.md",
    access_control: "access_control.md",
    docker_hosts: "docker_hosts.md",
    proxmox_hosts: "proxmox_hosts.md",
    unifi_hosts: "unifi_hosts.md",
    mdns: "mdns_bridge.md",
  };

  // True when a string quotes an API endpoint or a URL template (a
  // {placeholder} or <placeholder> inside an http(s)/versioned path). Plain
  // example URLs and DNS-name templates stay untouched.
  function isApiRef(s) {
    const t = String(s == null ? "" : s);
    if (/\/api\//.test(t)) return true;
    if (/\/v1\//.test(t)) return true;
    if (/\{[A-Za-z_][A-Za-z0-9_]*\}/.test(t) && /\/(api|v1)\//.test(t)) return true;
    if (/\b(GET|POST|PUT|DELETE)\b/.test(t) && /\/(api|v1)\//.test(t)) return true;
    if (/https?:\/\/[^`]*<[a-z][a-z-]*>/.test(t)) return true;
    return false;
  }

  // Drop API endpoints and URL templates from plugin docs before rendering:
  // "exposes a snapshot at `ref`" loses the "at `ref`", list items that are
  // pure API references go away, and the intros/headings they leave behind
  // are pruned. Fenced code blocks are never touched.
  function scrubApiRefs(md) {
    const blocks = [];
    let cur = [];
    let fence = false;
    String(md == null ? "" : md).split("\n").forEach(function (line) {
      if (/^\s*```/.test(line)) {
        fence = !fence;
        cur.push(line);
        return;
      }
      if (!fence && !line.trim()) {
        if (cur.length) {
          blocks.push(cur.join("\n"));
          cur = [];
        }
        return;
      }
      cur.push(line);
    });
    if (cur.length) blocks.push(cur.join("\n"));

    const kept = [];
    const dropped = [];
    blocks.forEach(function (block) {
      if (/^\s*```/.test(block.trim())) {
        // Fenced examples: shell demos that quote API endpoints or URL
        // templates are dropped; config examples (yaml/json/…) stay as-is.
        const first = block.trim().split("\n")[0];
        const inner = block.split("\n").slice(1, -1).join("\n");
        if (/^```(?:bash|sh|shell|console|zsh)\b/.test(first) && isApiRef(inner)) {
          kept.push("");
          dropped.push(true);
          return;
        }
        kept.push(block);
        dropped.push(false);
        return;
      }
      if (!isApiRef(block)) {
        kept.push(block);
        dropped.push(false);
        return;
      }
      const isList =
        /^\s*(?:[-*]|\d+\.)\s/.test(block) || /\n\s*(?:[-*]|\d+\.)\s/.test(block);
      if (isList) {
        const items = block.split(/\n(?=\s*(?:[-*]|\d+\.))/);
        const ok = items.filter(function (it) {
          return !isApiRef(it);
        });
        if (ok.length) {
          kept.push(ok.join("\n"));
          dropped.push(false);
        } else {
          kept.push("");
          dropped.push(true);
        }
        return;
      }
      // Paragraph or heading: drop the "at `ref`" citation, then drop the
      // block outright if it still only quotes API references.
      const text = block.replace(/\s+at\s+`[^`]*`/g, function (m) {
        return isApiRef(m) ? "" : m;
      });
      if (isApiRef(text)) {
        kept.push("");
        dropped.push(true);
        return;
      }
      kept.push(text);
      dropped.push(false);
    });

    // Prune: headings and "…:" intros whose immediately following block
    // was dropped above.
    const alive = kept.map(function (_, i) {
      return !dropped[i];
    });
    kept.forEach(function (block, i) {
      const trimmed = block.trim();
      if (!alive[i]) return;
      const isHeading = /^#{1,6}\s/.test(trimmed);
      const isIntro = /:\s*$/.test(trimmed) && !isHeading;
      if (!isHeading && !isIntro) return;
      if (i + 1 < kept.length && dropped[i + 1]) alive[i] = false;
    });

    return kept
      .filter(function (_, i) {
        return alive[i];
      })
      .join("\n\n");
  }

  function loadPluginDoc(page) {
    const file =
      DOC_BY_KIND[page.kind] ||
      (page.kind ? page.kind + ".md" : "") ||
      (page.slug ? page.slug + ".md" : "");
    if (!file) return Promise.resolve(null);
    const bare = file.replace(/\.md$/, "");
    // Prefer the server-side docs endpoint when the API exposes it; the
    // bundled copy under docs/plugins/ is the fallback (older servers).
    return FH.api
      .json("/api/v1/plugin_docs/" + encodeURIComponent(bare))
      .then(function (d) {
        return d && typeof d.markdown === "string" ? scrubApiRefs(d.markdown) : null;
      })
      .catch(function () {
        return fetch("docs/plugins/" + encodeURIComponent(file), { cache: "no-cache" })
          .then(function (r) {
            return r.ok ? r.text().then(scrubApiRefs) : null;
          })
          .catch(function () {
            return null;
          });
      });
  }

  function renderPluginPage(plugin, slug) {
    content.innerHTML =
      '<div class="plugin-page-head"><span class="plugin-icon">' + FH.icons.plugins + '</span>' +
      '<div><h2>' + FH.esc(slug) + "</h2><p>loading…</p></div></div>" +
      '<section class="panel"><div class="panel__body">' + FH.stateBlock("loading", { rows: 5 }) + "</div></section>";

    FH.api.json("/api/v1/plugin_pages/" + encodeURIComponent(plugin) + "/" + encodeURIComponent(slug))
      .then(function (d) {
        const page = d && d.page ? d.page : null;
        if (!page) throw new Error("malformed page payload");
        document.title = (page.title || slug) + " · foghorn";
        const topTitle = document.querySelector(".topbar__title");
        if (topTitle) topTitle.textContent = page.title || slug;

        let html =
          '<div class="plugin-page-head"><span class="plugin-icon" aria-hidden="true">' +
          FH.pluginIcon({ kind: page.kind }) + "</span>" +
          "<div><h2>" + FH.esc(page.title || slug) + "</h2><p>" +
          '<span class="plugin-id">' + FH.esc(plugin) + "</span>" +
          (stripApiUrls(page.description) ? " · " + FH.esc(stripApiUrls(page.description)) : "") +
          (page.kind ? " · " + FH.badge(page.kind, "info") : "") +
          "</p></div></div>";

        const left = page.html_left || "";
        const right = page.html_right || "";
        if (!left && !right) {
          loadPluginDoc(page).then(function (md) {
            const body = md
              ? '<div class="md-doc">' + FH.markdown(md) + "</div>"
              : FH.stateBlock("empty", {
                  title: "Nothing to show",
                  text: "This plugin page reported no content.",
                });
            html += '<section class="panel"><div class="panel__body">' + body + "</div></section>";
            content.innerHTML = html;
          });
          return;
        }
        if (page.layout === "two_column" && right) {
          html +=
            '<div class="grid--cards">' +
            '<section class="panel"><div class="panel__body">' + left + "</div></section>" +
            '<section class="panel"><div class="panel__body">' + right + "</div></section>" +
            "</div>";
        } else {
          html += '<section class="panel"><div class="panel__body">' + (left || right) + "</div></section>";
        }
        content.innerHTML = html;
      })
      .catch(function (err) {
        content.innerHTML =
          '<section class="panel"><div class="panel__body">' +
          FH.stateBlock("error", {
            title: "Unknown plugin page",
            text:
              err && err.status === 404
                ? 'No page "' + slug + '" for plugin "' + plugin + '" on this foghorn instance.'
                : errorText(err),
            action: '<a class="btn" href="plugins.html">Back to all plugins</a>',
          }) +
          "</div></section>";
      });
  }

  // ---------- detail: rate-limit operations ----------
  // Plugins that are RateLimit instances (name matched against
  // caps.rate_limit.plugins) get an ops panel on their descriptor detail:
  //   GET  /api/v1/admin/rate_limit/keys?plugin=<name>  learned profile keys
  //   POST /api/v1/admin/rate_limit/reset_counters      clear active windows
  //   POST /api/v1/admin/rate_limit/clear               delete profile+window rows
  // Both POSTs are two-step: first press arms, second press confirms.
  function rlSt(name) {
    return (rlState[name] || (rlState[name] = {
      page: 1, search: "", armed: "", msg: null, seq: 0, keysPromise: null,
      sortKey: "", sortDir: "",
    }));
  }

  // The keys endpoint takes no sort parameter, so every matching key is
  // fetched up front (1000 per request, capped) and sorted in the browser;
  // Prev/Next then page the sorted list client-side.
  const RL_FETCH_PAGE = 1000;
  const RL_MAX_PAGES = 20;
  const RL_PAGE_SIZE = 50;

  function rlKeysUrl(name, search, page) {
    let url = "/api/v1/admin/rate_limit/keys?plugin=" + encodeURIComponent(name) +
      "&page=" + page + "&page_size=" + RL_FETCH_PAGE;
    if (search) url += "&search=" + encodeURIComponent(search);
    return url;
  }

  function rlLoadKeys(name, force) {
    const st = rlSt(name);
    if (force || !st.keysPromise) {
      st.keysPromise = FH.api.json(rlKeysUrl(name, st.search, 1)).then(function (d) {
        const data = (d && d.items && d.items[0] && d.items[0].data) || {};
        const items = Array.isArray(data.items) ? data.items.slice() : [];
        const pages = Math.max(1, Number(data.total_pages) || 1);
        if (pages <= 1)
          return { items: items, total: Number(data.total) || items.length };
        const rest = [];
        let chain = Promise.resolve();
        for (let p = 2; p <= pages && p <= RL_MAX_PAGES; p++) {
          chain = chain.then(function () {
            return FH.api.json(rlKeysUrl(name, st.search, p)).then(function (d2) {
              const dd = (d2 && d2.items && d2.items[0] && d2.items[0].data) || {};
              if (Array.isArray(dd.items)) rest.push.apply(rest, dd.items);
            });
          });
        }
        return chain.then(function () {
          return {
            items: items.concat(rest),
            total: Number(data.total) || items.length + rest.length,
          };
        });
      });
    }
    return st.keysPromise;
  }

  const RL_COLUMNS = [
    { key: "key", label: "Key", numeric: false },
    { key: "current_rps", label: "Current RPS", numeric: true },
    { key: "avg_rps", label: "Avg RPS", numeric: true },
    { key: "max_rps", label: "Max RPS", numeric: true },
    { key: "samples", label: "Samples", numeric: true },
    { key: "last_update", label: "Last update", numeric: true },
  ];

  // Nulls sort last regardless of direction; numeric columns compare
  // numerically, the key column as strings.
  function rlCompare(a, b, key, dir) {
    const av = a ? a[key] : null;
    const bv = b ? b[key] : null;
    if (av == null || bv == null) {
      if (av == null && bv == null) return 0;
      return av == null ? 1 : -1;
    }
    const r = key === "key"
      ? String(av).localeCompare(String(bv))
      : Number(av) - Number(bv);
    return dir === "desc" ? -r : r;
  }

  // Same convention as the paged tables: numeric columns start descending.
  function rlDefaultDir(key) {
    for (let i = 0; i < RL_COLUMNS.length; i++)
      if (RL_COLUMNS[i].key === key) return RL_COLUMNS[i].numeric ? "desc" : "asc";
    return "asc";
  }

  // RPS values arrive from the server as floats; older servers omit them
  // entirely, so render a dash instead of a fake zero.
  function rlFmtRps(v) {
    if (v == null || !isFinite(Number(v)))
      return '<span class="dim">–</span>';
    const n = Number(v);
    const s = String(Math.round(n * 100) / 100);
    return '<span class="mono">' + s + "</span>";
  }

  function rlFmtTs(v) {
    const n = Number(v);
    if (!n) return '<span class="dim">–</span>';
    const ms = n > 1e12 ? n : n * 1000; // last_update arrives as epoch seconds
    return '<span class="mono text-xs">' +
      new Date(ms).toISOString().slice(0, 19).replace("T", " ") + "Z</span>";
  }

  function rlPanelHtml(name, caps) {
    const rl = (caps && caps.rate_limit) || {};
    const showKeys = rl.list_keys_supported !== false;
    const showClear = rl.clear_supported !== false;
    let actions = "";
    if (showClear)
      actions += '<button class="btn btn--sm" type="button" data-rlact="clear">Clear profiles</button>';
    actions += '<button class="btn btn--ghost btn--sm" type="button" data-rlact="reset">Reset counters</button>';
    return (
      '<section class="panel mt-4" data-rlpanel>' +
      '<div class="panel__head"><div><span class="panel__title">Rate-limit operations</span> ' +
      '<span class="panel__sub">Learned profiles and active windows for <span class="mono">' + FH.esc(name) + "</span></span></div></div>" +
      '<div class="panel__body">' +
      (showKeys
        ? '<div class="toolbar">' +
          '<input class="input input--sm" type="search" data-rlsearch placeholder="Search keys…" aria-label="Search rate-limit keys">' +
          '<span class="push-right inline-flex">' + actions + "</span></div>" +
          '<div data-rlkeys aria-busy="true" class="mt-3"></div>'
        : '<div class="toolbar toolbar--end">' + actions + "</div>") +
      '<div data-rlmsg></div>' +
      "</div></section>"
    );
  }

  function rlMsgHtml(st) {
    const m = st.msg;
    if (!m) return "";
    return (
      '<div class="state-block' + (m.kind === "err" ? " state-block--error" : "") +
      ' state-block--left items-start pt-3">' +
      '<p class="state-block__title">' + FH.esc(m.title) + "</p>" +
      (m.text ? '<p class="state-block__text">' + FH.esc(m.text) + "</p>" : "") +
      "</div>"
    );
  }

  function rlRenderKeys(name) {
    const st = rlSt(name);
    const box = content.querySelector("[data-rlkeys]");
    if (!box) return;
    const mySeq = ++st.seq;
    rlLoadKeys(name, false).then(function (data) {
      if (mySeq !== st.seq) return;
      box.removeAttribute("aria-busy");
      const items = Array.isArray(data.items) ? data.items : [];
      if (!items.length) {
        box.innerHTML = '<p class="state-block__text">No rate-limit keys recorded for this plugin.</p>';
        return;
      }
      let sorted = items;
      if (st.sortKey) {
        sorted = items.slice().sort(function (a, b) {
          return rlCompare(a, b, st.sortKey, st.sortDir);
        });
      }
      const pages = Math.max(1, Math.ceil(sorted.length / RL_PAGE_SIZE));
      const cur = Math.min(Math.max(1, st.page), pages);
      st.page = cur;
      const slice = sorted.slice((cur - 1) * RL_PAGE_SIZE, cur * RL_PAGE_SIZE);

      let head = "<tr>";
      RL_COLUMNS.forEach(function (col) {
        const isSorted = st.sortKey === col.key;
        const arrow = isSorted ? (st.sortDir === "desc" ? " ▼" : " ▲") : "";
        head +=
          "<th" + (col.numeric ? ' class="is-num"' : "") +
          (isSorted ? ' aria-sort="' + (st.sortDir === "desc" ? "descending" : "ascending") + '"' : "") +
          ">" +
          '<button type="button" data-rlsort="' + col.key + '" aria-label="Sort by ' + FH.esc(col.label) + '">' +
          FH.esc(col.label) + arrow + "</button>" +
          "</th>";
      });
      head += "</tr>";

      let rows = "";
      slice.forEach(function (it) {
        rows +=
          '<tr><td class="mono">' + FH.esc(it.key) + "</td>" +
          '<td class="is-num">' + rlFmtRps(it.current_rps) + "</td>" +
          '<td class="is-num">' + rlFmtRps(it.avg_rps) + "</td>" +
          '<td class="is-num">' + rlFmtRps(it.max_rps) + "</td>" +
          '<td class="is-num">' +
          (it.samples == null ? '<span class="dim">–</span>' : FH.fmt(Number(it.samples))) +
          "</td>" +
          '<td class="is-num">' + rlFmtTs(it.last_update) + "</td></tr>";
      });

      box.innerHTML =
        '<div class="table-wrap table-wrap--scroll"><table class="table"><thead>' + head + "</thead><tbody>" +
        rows + "</tbody></table></div>" +
        '<div class="pagination">' +
        '<button class="btn btn--ghost btn--sm" type="button" data-rlpage="prev"' + (cur <= 1 ? " disabled" : "") +
        '>&#8592; Prev</button>' +
        '<span class="pagination__info">' + FH.fmt(Number(sorted.length)) +
        " keys · page " + cur + " of " + pages + "</span>" +
        '<button class="btn btn--ghost btn--sm" type="button" data-rlpage="next"' + (cur >= pages ? " disabled" : "") +
        ">Next &#8594;</button></div>";

      box.querySelectorAll("[data-rlsort]").forEach(function (btn) {
        btn.addEventListener("click", function () {
          const key = btn.getAttribute("data-rlsort");
          if (st.sortKey === key) st.sortDir = st.sortDir === "asc" ? "desc" : "asc";
          else {
            st.sortKey = key;
            st.sortDir = rlDefaultDir(key);
          }
          st.page = 1;
          rlRenderKeys(name);
        });
      });
      box.querySelectorAll("[data-rlpage]").forEach(function (b) {
        b.addEventListener("click", function () {
          st.page += b.dataset.rlpage === "next" ? 1 : -1;
          if (st.page < 1) st.page = 1;
          rlRenderKeys(name);
        });
      });
    }).catch(function (e) {
      if (mySeq !== st.seq) return;
      box.removeAttribute("aria-busy");
      box.innerHTML = FH.stateBlock("error", {
        title: "Could not load rate-limit keys",
        text: errorText(e),
      });
    });
  }

  function rlSetMsg(st, kind, title, text) {
    st.msg = { kind: kind, title: title, text: text || "" };
    const box = content.querySelector("[data-rlmsg]");
    if (box) box.innerHTML = rlMsgHtml(st);
  }

  function rlUpdateButtons(name) {
    const st = rlSt(name);
    content.querySelectorAll("[data-rlact]").forEach(function (btn) {
      const kind = btn.getAttribute("data-rlact");
      const armed = st.armed === kind;
      btn.className = "btn btn--sm" + (armed ? " btn--danger" : kind === "clear" ? "" : " btn--ghost");
      btn.textContent = armed
        ? (kind === "clear" ? "Confirm clear" : "Confirm reset")
        : (kind === "clear" ? "Clear profiles" : "Reset counters");
    });
  }

  function rlAction(name, kind) {
    const st = rlSt(name);
    if (st.armed !== kind) {
      st.armed = kind;
      rlUpdateButtons(name);
      return;
    }
    st.armed = "";
    rlUpdateButtons(name);
    const endpoint = kind === "reset" ? "reset_counters" : "clear";
    FH.api.post("/api/v1/admin/rate_limit/" + endpoint, { plugin: name }).then(function (r) {
      if (!r.ok) {
        const d = r.body && (r.body.detail || r.body.message || r.body.error);
        rlSetMsg(st, "err", (kind === "reset" ? "Reset" : "Clear") + " failed (HTTP " + r.status + ")", d ? String(d) : "");
        return;
      }
      const item = ((r.body || {}).items || [])[0] || {};
      const data = item.data || {};
      if (kind === "reset") {
        rlSetMsg(st, "ok", "Counters reset",
          FH.fmt(Number(item.active_window_keys_cleared || 0)) + " active window keys cleared.");
      } else {
        rlSetMsg(st, "ok", "Profiles cleared",
          FH.fmt(Number(data.deleted_profiles || 0)) + " profiles and " +
          FH.fmt(Number(data.deleted_windows || 0)) + " window rows deleted.");
        rlLoadKeys(name, true);
        rlRenderKeys(name);
      }
    }).catch(function (e) {
      rlSetMsg(st, "err", (kind === "reset" ? "Reset" : "Clear") + " failed", errorText(e));
    });
  }

  function rlWire(name) {
    const st = rlSt(name);
    const search = content.querySelector("[data-rlsearch]");
    if (search) {
      let timer = null;
      search.addEventListener("input", function () {
        if (timer) clearTimeout(timer);
        timer = setTimeout(function () {
          st.search = search.value.trim();
          st.page = 1;
          rlLoadKeys(name, true);
          rlRenderKeys(name);
        }, 400);
      });
    }
    content.querySelectorAll("[data-rlact]").forEach(function (btn) {
      btn.addEventListener("click", function () {
        rlAction(name, btn.getAttribute("data-rlact"));
      });
    });
    rlRenderKeys(name);
  }

  // Attach the ops panel when (and only when) this plugin is a RateLimit
  // instance according to admin capabilities. No-op when caps are unreachable.
  function rlAttach(name) {
    FH.caps().then(function (caps) {
      const rl = (caps && caps.rate_limit) || {};
      const plugins = Array.isArray(rl.plugins) ? rl.plugins.map(String) : [];
      if (plugins.indexOf(String(name)) === -1) return;
      if (content.querySelector("[data-rlpanel]")) return;
      content.insertAdjacentHTML("beforeend", rlPanelHtml(name, caps));
      rlWire(name);
    }).catch(function () {
      /* capabilities unreachable: skip the ops panel, descriptor still renders */
    });
  }

  // ---------- dispatch ----------
  function render() {
    const p = params.get("p") || "";
    if (bodyPage === "plugin") {
      if (!p) {
        content.innerHTML =
          '<section class="panel"><div class="panel__body">' +
          FH.stateBlock("error", {
            title: "Missing plugin parameter",
            text: "Open a plugin from the All plugins index.",
            action: '<a class="btn" href="plugins.html">Back to all plugins</a>',
          }) +
          "</div></section>";
        return;
      }
      const pageSlug = params.get("page");
      if (pageSlug) renderPluginPage(p, pageSlug);
      else renderDescriptor(p);
    } else {
      renderIndex();
    }
  }

  FH.onRefresh(invalidate);
  FH.onRender(render);
})();
