/* records.js — live record-management ops (etc_hosts / zone_records).
 * GET  /api/v1/admin/capabilities            gates targets, plugins, validate/apply/delete
 * POST /api/v1/admin/records/{target}/list   tracked temporary records
 * POST /api/v1/admin/records/{target}/validate | apply | delete | purge_expired
 * Destructive actions use a two-step armed confirm (like the config save guard).
 */
(function () {
  "use strict";
  const FH = window.FH;
  const content = FH.boot();

  const TARGETS = [
    { id: "etc_hosts", label: "etc_hosts" },
    { id: "zone_records", label: "zone_records" },
  ];
  const QTYPES = ["A", "AAAA", "CNAME", "TXT", "MX", "PTR"];
  const COLS = {
    etc_hosts: [
      { key: "plugin", label: "Backend" },
      { key: "name", label: "Name" },
      { key: "value", label: "Value", mono: true },
      { key: "expires_at", label: "Expires" },
      { key: "created_at", label: "Created" },
    ],
    zone_records: [
      { key: "plugin", label: "Backend" },
      { key: "owner", label: "Owner" },
      { key: "qtype", label: "Type" },
      { key: "value", label: "Value", mono: true },
      { key: "ttl", label: "TTL", num: true },
      { key: "expires_at", label: "Expires" },
      { key: "created_at", label: "Created" },
    ],
  };

  // ---------- live state ----------
  let caps = null;
  let capsErr = null;
  let capsPromise = null;
  const listCache = Object.create(null); // "target|plugin" -> Promise
  const st = {
    target: "etc_hosts",
    curTarget: null,
    plugin: Object.create(null), // target -> plugin name
    form: Object.create(null), // target -> {field: value}
    msg: Object.create(null), // target -> {kind, title, body}
    armed: Object.create(null), // "apply" | "del:<idx>" | "purge" -> true
    listSeq: 0,
    rowsCache: Object.create(null),
    seq: 0,
  };

  function errorText(e) {
    if (!e) return "";
    if (e.kind === "auth")
      return "The admin API rejected the stored token (HTTP 401). Set a valid token with the key button in the topbar.";
    if (e.status) return "HTTP " + e.status + " from " + (e.message || "the admin API") + ".";
    return e.message || "Could not reach the admin API.";
  }

  function getCaps() {
    if (!capsPromise) {
      capsPromise = FH.api.json("/api/v1/admin/capabilities").then(function (d) {
        caps = d || {};
        capsErr = null;
        return caps;
      });
    }
    return capsPromise;
  }
  function invalidate() {
    caps = null;
    capsErr = null;
    capsPromise = null;
    for (const k of Object.keys(listCache)) delete listCache[k];
    st.msg = Object.create(null);
    st.armed = Object.create(null);
  }

  function pluginsFor(target) {
    const rec = (caps && caps.records) || {};
    const list =
      target === "etc_hosts"
        ? rec.etc_hosts_plugins
        : target === "zone_records"
          ? rec.zone_records_plugins
          : [];
    return Array.isArray(list) ? list.filter(Boolean).map(String) : [];
  }
  function activeTargets() {
    return TARGETS.filter(function (t) { return pluginsFor(t.id).length > 0; });
  }
  function capsGate() {
    const rec = (caps && caps.records) || {};
    return {
      validate: rec.validate_supported !== false,
      apply: rec.apply_supported !== false,
      delete: rec.delete_supported !== false,
    };
  }

  function listKey(target, plugin) {
    return target + "|" + plugin;
  }
  function getRows(target, plugin) {
    const key = listKey(target, plugin);
    if (!listCache[key]) {
      listCache[key] = FH.api.post("/api/v1/admin/records/" + target + "/list", {
        plugin: plugin,
        include_expired: true,
        limit: 500,
      }).then(function (r) {
        if (!r.ok) throw new Error("HTTP " + r.status + " " + (r.body && r.body.detail));
        const d = r.body || {};
        return Array.isArray(d.items) ? d.items : [];
      });
    }
    return listCache[key];
  }

  function postOp(op, target, body) {
    return FH.api.post("/api/v1/admin/records/" + target + "/" + op, body);
  }

  function fmtTs(v) {
    if (!v) return '<span style="color:var(--meta)">–</span>';
    const raw = String(v);
    let ts = Date.parse(raw);
    if (isNaN(ts)) ts = Date.parse(raw + "Z");
    const rel = isNaN(ts) ? "" : FH.relTime(ts);
    return (
      '<span class="mono" style="font-size:var(--text-xs)" title="' + FH.esc(raw) + '">' +
      FH.esc(rel || String(v).slice(0, 19) + "Z") + "</span>"
    );
  }
  function fmtCell(v) {
    if (v == null || v === "") return '<span style="color:var(--meta)">–</span>';
    return FH.esc(v);
  }

  // ---------- result rendering ----------
  function resultHtml(res) {
    if (res == null) return "";
    if (typeof res === "object" && res.allowed !== undefined) {
      const ok = !!res.allowed;
      let out =
        FH.badge(ok ? "allowed" : "denied", ok ? "success" : "error") +
        (res.reason ? " <span>" + FH.esc(res.reason) + "</span>" : "");
      return out;
    }
    if (typeof res === "object") {
      let dl = '<dl class="kv">';
      Object.keys(res).sort().forEach(function (k) {
        dl += "<dt>" + FH.esc(k) + "</dt><dd>" + fmtCell(res[k]) + "</dd>";
      });
      return dl + "</dl>";
    }
    return '<span class="mono">' + FH.esc(res) + "</span>";
  }

  function msgHtml(target) {
    const m = st.msg[target];
    if (!m) return "";
    return (
      '<div class="state-block' + (m.kind === "err" ? " state-block--error" : "") + '" data-rmsg ' +
      'style="text-align:left;align-items:flex-start;padding:var(--space-3) 0">' +
      '<p class="state-block__title">' + FH.esc(m.title) + "</p>" +
      (m.body ? '<div style="margin-top:8px">' + m.body + "</div>" : "") +
      "</div>"
    );
  }

  // ---------- sections ----------
  function formHtml(target, plugins, plugin) {
    const gate = capsGate();
    const zone = target === "zone_records";
    const field = function (label, input) {
      return '<label class="field"><span class="field__label">' + label + "</span>" + input + "</label>";
    };
    const inputs = zone
      ? field(
          "Owner",
          '<input class="input" data-rf="owner" placeholder="api.example.com." required>'
        ) +
          field(
            "Type",
            '<select class="select" data-rf="qtype">' +
              QTYPES.map(function (q) { return "<option>" + q + "</option>"; }).join("") +
              "</select>"
          ) +
          field("Value", '<input class="input" data-rf="value" placeholder="10.0.0.1" required>') +
          field(
            "TTL (s)",
            '<input class="input" data-rf="ttl" type="number" value="300" min="1" style="width:100px">'
          ) +
          '<div class="field">' +
          '<span class="field__label">Persist</span>' +
          '<label class="check-label" title="Write the record into the plugin first editable zone file (admin_editable_file_paths). Persisted records are committed to the zone but are not tracked in the list below.">' +
          '<input type="checkbox" data-rf="persist" class="check-input">to file' +
          "</label>" +
          '<span style="color:var(--muted);font-size:var(--text-xs)">not tracked below</span>' +
          "</div>"
      : field("Name", '<input class="input" data-rf="name" placeholder="host.example.com." required>') +
          field("Value", '<input class="input" data-rf="value" placeholder="10.0.0.1" required>');
    const actions =
      (gate.validate
        ? '<button class="btn btn--ghost" type="button" data-ract="validate">Validate</button>'
        : "") +
      (gate.apply
        ? '<button class="btn' + (st.armed["apply"] ? " btn--danger" : "") + '" type="button" data-ract="apply">' +
          (st.armed["apply"] ? "Confirm apply" : "Apply record") +
          "</button>"
        : "");
    return (
      '<section class="panel" style="margin-bottom:16px">' +
      '<div class="panel__head"><span class="panel__title">Add record</span>' +
      '<span class="panel__sub">' + FH.esc(plugin || plugins[0] || target) + "</span></div>" +
      '<div class="panel__body"><form data-rform>' +
      '<div class="toolbar" style="align-items:flex-end;flex-wrap:wrap;gap:12px">' + inputs +
      '<div style="margin-left:auto;display:inline-flex;gap:8px">' + actions + "</div>" +
      "</div></form>" + msgHtml(target) + "</div></section>"
    );
  }

  function rowsHtml(target, plugin, items) {
    const gate = capsGate();
    const cols = COLS[target] || [];
    let head = "<tr>";
    cols.forEach(function (c) {
      head += "<th" + (c.num ? ' class="is-num"' : "") + ">" + FH.esc(c.label) + "</th>";
    });
    if (gate.delete) head += "<th></th>";
    head += "</tr>";
    let rows = "";
    items.forEach(function (item, idx) {
      rows += "<tr>";
      cols.forEach(function (c) {
        const v = item[c.key];
        const cell = c.key === "expires_at" || c.key === "created_at" ? fmtTs(v) : fmtCell(v);
        rows += "<td" + (c.num ? ' class="is-num"' : "") + (c.mono ? ' class="mono"' : "") + ">" + cell + "</td>";
      });
      if (gate.delete) {
        const armed = st.armed["del:" + idx] === true;
        rows +=
          '<td style="text-align:right"><button class="btn btn--ghost btn--sm" type="button" data-rdel="' + idx +
          '"' + (armed ? ' data-armed="1" style="color:var(--danger)"' : "") + ">" +
          (armed ? "Confirm" : "Delete") + "</button></td>";
      }
      rows += "</tr>";
    });
    return (
      '<div class="table-wrap table-wrap--scroll"><table class="table"><thead>' + head + "</thead><tbody>" + rows + "</tbody></table></div>"
    );
  }

  function listPanel(target, plugins) {
    const plugin = st.plugin[target] || plugins[0];
    const sel =
      plugins.length > 1
        ? '<select class="select" data-rplugin style="width:auto;margin-left:8px">' +
          plugins
            .map(function (p) {
              return '<option value="' + FH.esc(p) + '"' + (p === plugin ? " selected" : "") + ">" + FH.esc(p) + "</option>";
            })
            .join("") +
          "</select>"
        : "";
    return (
      '<section class="panel" data-rlist style="margin-bottom:16px">' +
      '<div class="panel__head"><span class="panel__title">Tracked records</span>' +
      '<span class="panel__sub" data-rlistcount></span>' + sel +
      '<span style="margin-left:auto;display:inline-flex;gap:8px">' +
      '<button class="btn btn--ghost btn--sm" type="button" data-ract="reload">Reload</button>' +
      '<button class="btn' + (st.armed["purge"] ? " btn--danger" : "") + ' btn--sm" type="button" data-ract="purge">' +
      (st.armed["purge"] ? "Confirm purge" : "Purge expired") + "</button></span></div>" +
      '<div class="panel__body"><div data-rlistbody aria-busy="true">' + FH.stateBlock("loading", { rows: 3 }) + "</div></div></section>"
    );
  }

  // ---------- actions ----------
  function formValues(target) {
    return st.form[target] || Object.create(null);
  }

  function setMsg(target, kind, title, body) {
    st.msg[target] = { kind: kind, title: title, body: body || "" };
  }

  function runAction(target, plugin, act) {
    const values = formValues(target);
    const body = { plugin: plugin };
    if (target === "etc_hosts") {
      body.name = values.name || "";
      body.value = values.value || "";
    } else {
      body.owner = values.owner || "";
      body.qtype = values.qtype || "";
      body.value = values.value || "";
      body.ttl = parseInt(values.ttl, 10) || 300;
      body.persist = !!values.persist;
    }

    if (act === "validate") {
      if (!body.name && !body.owner) return setMsg(target, "err", "Fill in the record fields first.");
      postOp("validate", target, body).then(function (r) {
        if (!r.ok) return setMsg(target, "err", "Validate failed (HTTP " + r.status + ")", detailBody(r.body));
        const res = r.body && r.body.result;
        setMsg(target, "ok", "Validation result", resultHtml(res));
        render();
      }).catch(function (e) { setMsg(target, "err", "Validate failed", '<span class="mono">' + FH.esc(errorText(e)) + "</span>"); render(); });
      return;
    }

    if (act === "apply") {
      if (!st.armed["apply"]) {
        st.armed["apply"] = true;
        render();
        return;
      }
      st.armed["apply"] = false;
      postOp("apply", target, body).then(function (r) {
        if (!r.ok) return setMsg(target, "err", "Apply failed (HTTP " + r.status + ")", detailBody(r.body));
        setMsg(target, "ok", "Record applied", resultHtml(r.body && r.body.result));
        refreshList(target, plugin);
        render();
      }).catch(function (e) { setMsg(target, "err", "Apply failed", '<span class="mono">' + FH.esc(errorText(e)) + "</span>"); render(); });
      return;
    }
  }

  function detailBody(body) {
    const d = body && (body.detail || body.message || body.error);
    return d ? '<span class="mono">' + FH.esc(String(d)) + "</span>" : "";
  }

  function deleteRow(target, plugin, idx, el) {
    const key = "del:" + idx;
    if (!st.armed[key]) {
      st.armed[key] = true;
      render();
      return;
    }
    st.armed[key] = false;
    const items = st.rowsCache && st.rowsCache[target] ? st.rowsCache[target] : [];
    const item = items[idx] || {};
    const body = { plugin: plugin, persist: false };
    if (target === "etc_hosts") body.name = item.name;
    else { body.owner = item.owner; body.qtype = item.qtype; body.value = item.value; }
    postOp("delete", target, body).then(function (r) {
      if (!r.ok) return setMsg(target, "err", "Delete failed (HTTP " + r.status + ")", detailBody(r.body));
      setMsg(target, "ok", "Record deleted", resultHtml(r.body && r.body.result));
      refreshList(target, plugin);
      render();
    }).catch(function (e) { setMsg(target, "err", "Delete failed", '<span class="mono">' + FH.esc(errorText(e)) + "</span>"); render(); });
  }

  function purge(target, plugin) {
    if (!st.armed["purge"]) {
      st.armed["purge"] = true;
      render();
      return;
    }
    st.armed["purge"] = false;
    postOp("purge_expired", target, { plugin: plugin }).then(function (r) {
      if (!r.ok) return setMsg(target, "err", "Purge failed (HTTP " + r.status + ")", detailBody(r.body));
      const b = r.body || {};
      setMsg(
        target,
        "ok",
        "Purge complete",
        '<span class="mono">' + FH.fmt(Number(b.removed || 0)) + " expired removed" +
          (Number(b.failed || 0) ? " · " + FH.fmt(Number(b.failed)) + " failed" : "") + "</span>"
      );
      refreshList(target, plugin);
      render();
    }).catch(function (e) { setMsg(target, "err", "Purge failed", '<span class="mono">' + FH.esc(errorText(e)) + "</span>"); render(); });
  }

  function refreshList(target, plugin) {
    delete listCache[listKey(target, plugin)];
  }

  // ---------- render ----------
  let seq = 0;
  function render() {
    st.rowsCache = st.rowsCache || Object.create(null);
    if (!caps) {
      content.innerHTML =
        '<section class="panel"><div class="panel__body">' + FH.stateBlock("loading", { rows: 4 }) + "</div></section>";
      getCaps().then(function () { render(); }).catch(function (e) {
        capsErr = e;
        caps = {};
        render();
      });
      return;
    }
    if (capsErr) {
      content.innerHTML =
        '<section class="panel"><div class="panel__body">' +
        FH.stateBlock("error", { title: "Could not load admin capabilities", text: errorText(capsErr) }) +
        "</div></section>";
      const retry = content.querySelector("[data-retry]");
      if (retry) retry.addEventListener("click", function () { capsErr = null; capsPromise = null; render(); });
      return;
    }

    const targets = activeTargets();
    if (!targets.length) {
      content.innerHTML =
        '<section class="panel"><div class="panel__body">' +
        FH.stateBlock("empty", {
          title: "No record-management plugins",
          text: "This foghorn instance has no etc_hosts or zone_records plugins loaded, so there are no records to manage.",
        }) +
        "</div></section>";
      return;
    }

    let target = targets.find(function (t) { return t.id === st.target; });
    if (!target) target = targets[0];
    const plugins = pluginsFor(target.id);
    const plugin = st.plugin[target.id] || plugins[0];
    st.plugin[target.id] = plugin;

    let html =
      '<section class="panel"><div class="panel__body">' +
      '<div class="page-intro">Temporary and persisted DNS records managed through plugin admin endpoints. ' +
      "Apply and delete are runtime changes unless persisted by the plugin.</div>" +
      "</div></section>" +
      '<div class="tabs" role="tablist" style="margin-bottom:16px">' +
      targets
        .map(function (t) {
          return (
            '<button class="tab" type="button" role="tab" data-rtab="' + t.id + '"' +
            (t.id === target.id ? ' aria-selected="true"' : " aria-selected=\"false\"") +
            ">" + t.label + "</button>"
          );
        })
        .join("") +
      "</div>" +
      formHtml(target.id, plugins, plugin) +
      listPanel(target.id, plugins);
    content.innerHTML = html;

    st.curTarget = target.id;
    const fstate = st.form[target.id] || (st.form[target.id] = Object.create(null));
    content.querySelectorAll("[data-rf]").forEach(function (el) {
      const k = el.getAttribute("data-rf");
      if (el.type === "checkbox") {
        if (fstate[k] !== undefined) el.checked = !!fstate[k];
        else fstate[k] = false;
        return;
      }
      if (fstate[k]) {
        el.value = fstate[k];
      } else if (el.value) {
        // Seed untouched fields from their rendered defaults (the select's
        // first option, the TTL input's value) so Apply/Validate don't send
        // empty values for fields the user never touched.
        fstate[k] = el.value.trim();
      }
    });

    bind(target.id, plugins, plugin);
    loadList(target.id, plugin);
  }

  function bind(target, plugins, plugin) {
    content.querySelectorAll("[data-rtab]").forEach(function (btn) {
      btn.addEventListener("click", function () {
        st.target = btn.getAttribute("data-rtab");
        st.armed = Object.create(null);
        render();
      });
    });
    const sel = content.querySelector("[data-rplugin]");
    if (sel)
      sel.addEventListener("change", function () {
        st.plugin[target] = sel.value;
        st.armed = Object.create(null);
        render();
      });

    content.querySelectorAll("[data-ract]").forEach(function (btn) {
      btn.addEventListener("click", function () {
        const act = btn.getAttribute("data-ract");
        if (act === "reload") {
          refreshList(target, plugin);
          loadList(target, plugin);
          return;
        }
        if (act === "purge") return purge(target, plugin);
        return runAction(target, plugin, act);
      });
    });
  }

  function loadList(target, plugin) {
    const mySeq = ++st.listSeq;
    const bodyEl = content.querySelector("[data-rlist] [data-rlistbody]");
    const countEl = content.querySelector("[data-rlist] [data-rlistcount]");
    if (!bodyEl) return;
    getRows(target, plugin).then(function (items) {
      if (mySeq !== st.listSeq) return;
      st.rowsCache[target] = items;
      if (countEl) countEl.textContent = items.length + (items.length === 1 ? " record" : " records");
      bodyEl.removeAttribute("aria-busy");
      if (!items.length) {
        bodyEl.innerHTML =
          '<p class="state-block__text">No tracked records for this plugin. Applied records appear here until they expire or are deleted.</p>';
        return;
      }
      bodyEl.innerHTML = rowsHtml(target, plugin, items);
      bodyEl.querySelectorAll("[data-rdel]").forEach(function (btn) {
        btn.addEventListener("click", function () {
          deleteRow(target, plugin, parseInt(btn.getAttribute("data-rdel"), 10), btn);
        });
      });
    }).catch(function (e) {
      if (mySeq !== st.listSeq) return;
      bodyEl.removeAttribute("aria-busy");
      bodyEl.innerHTML =
        FH.stateBlock("error", { title: "Could not load records", text: errorText(e) }) +
        '<div style="margin-top:8px"><button class="btn btn--ghost btn--sm" type="button" data-retry>Retry</button></div>';
      const retry = bodyEl.querySelector("[data-retry]");
      if (retry) retry.addEventListener("click", function () { refreshList(target, plugin); loadList(target, plugin); });
    });
  }

  FH.onRefresh(invalidate);
  FH.onRender(render);

  // Form fields survive re-renders: mirror input events into st.form.
  content.addEventListener("input", function (ev) {
    const el = ev.target;
    if (!el || !el.getAttribute) return;
    const k = el.getAttribute("data-rf");
    if (!k || !st.curTarget) return;
    const fstate = st.form[st.curTarget] || (st.form[st.curTarget] = Object.create(null));
    fstate[k] = el.type === "checkbox" ? !!el.checked : el.value.trim();
  });
})();
