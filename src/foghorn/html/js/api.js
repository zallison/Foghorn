/* api.js — live data layer: authenticated fetch against Foghorn /api/v1/*.
 * Supports both auth mechanisms Foghorn accepts (token mode with
 * auth.username/auth.password configured):
 *   - Bearer token: sessionStorage "foghorn-api-token"
 *     -> "Authorization: Bearer <token>"
 *   - Basic credentials: sessionStorage "foghorn-basic-auth" ("user:pass")
 *     -> "Authorization: Basic base64(user:pass)"; preferred when both stored
 *   - on 401, prompt once (shared across concurrent 401s) and retry the request
 *     once; the prompt accepts a bare token or user:pass credentials
 * Failures are normalised to FH.api.ApiError so pages can map them onto the shared
 * state blocks (loading / error / empty). A {"status":"disabled"} body is an empty
 * state, not a failure — see FH.api.isDisabled. */
(function () {
  "use strict";
  const FH = (window.FH = window.FH || {});

  const API_TOKEN_STORAGE_KEY = "foghorn-api-token";
  const API_BASIC_STORAGE_KEY = "foghorn-basic-auth";
  let promptInFlight = null;

  // ---------- token storage ----------
  function getStoredToken() {
    try {
      const t = String(sessionStorage.getItem(API_TOKEN_STORAGE_KEY) || "").trim();
      if (t) return t;
      // One-time migrate from older localStorage persistence.
      const legacy = String(localStorage.getItem(API_TOKEN_STORAGE_KEY) || "").trim();
      if (legacy) {
        try { sessionStorage.setItem(API_TOKEN_STORAGE_KEY, legacy); } catch {}
        try { localStorage.removeItem(API_TOKEN_STORAGE_KEY); } catch {}
        return legacy;
      }
      return "";
    } catch {
      return "";
    }
  }

  function setStoredToken(token) {
    const next = token == null ? "" : String(token).trim();
    try {
      if (next) sessionStorage.setItem(API_TOKEN_STORAGE_KEY, next);
      else sessionStorage.removeItem(API_TOKEN_STORAGE_KEY);
    } catch {}
    // Drop any legacy durable copy so tokens do not outlive the tab session.
    try { localStorage.removeItem(API_TOKEN_STORAGE_KEY); } catch {}
    return next;
  }

  // ---------- Basic credentials storage ("user:pass") ----------
  function getStoredBasic() {
    try {
      return String(sessionStorage.getItem(API_BASIC_STORAGE_KEY) || "").trim();
    } catch {
      return "";
    }
  }

  function setStoredBasic(creds) {
    const next = creds == null ? "" : String(creds).trim();
    try {
      if (next) sessionStorage.setItem(API_BASIC_STORAGE_KEY, next);
      else sessionStorage.removeItem(API_BASIC_STORAGE_KEY);
    } catch {}
    return next;
  }

  // UTF-8-safe base64 for the Basic credential payload.
  function b64Utf8(str) {
    try {
      const bytes = new TextEncoder().encode(str);
      let bin = "";
      for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
      return btoa(bin);
    } catch {
      return btoa(str);
    }
  }

  function promptForToken(reason) {
    if (promptInFlight) return promptInFlight;
    promptInFlight = Promise.resolve()
      .then(function () {
        const existing = getStoredBasic() || getStoredToken();
        const message =
          "Foghorn API credentials required" + (reason ? " (" + reason + ")" : "") + ".\n" +
          "Enter a Bearer token (server.http.auth.token), or Basic\n" +
          "credentials as user:pass (server.http.auth.username / password).\n" +
          "Leave blank to clear stored credentials.";
        let entered;
        try { entered = window.prompt(message, existing); } catch { entered = null; }
        if (entered === null) return getStoredBasic() || getStoredToken(); // cancelled — keep current
        const val = String(entered).trim();
        if (!val) {
          setStoredToken("");
          setStoredBasic("");
          return "";
        }
        if (val.indexOf(":") !== -1) {
          // Basic credentials — store them and drop any stale token.
          setStoredBasic(val);
          setStoredToken("");
          return val;
        }
        // Bare token — store it and drop any stale Basic credentials.
        setStoredToken(val);
        setStoredBasic("");
        return val;
      })
      .then(function (value) {
        promptInFlight = null;
        return value;
      }, function (err) {
        promptInFlight = null;
        throw err;
      });
    return promptInFlight;
  }

  // ---------- fetch ----------
  function buildInit(init) {
    const next = Object.assign({}, init || {});
    let headers;
    try {
      headers = new Headers(next.headers || {});
    } catch {
      headers = new Headers();
      const raw = next.headers || {};
      if (raw && typeof raw === "object") {
        Object.keys(raw).forEach(function (k) { headers.set(k, raw[k]); });
      }
    }
    const basic = getStoredBasic();
    const token = getStoredToken();
    if (!headers.has("Authorization") && !headers.has("X-API-Key")) {
      if (basic) headers.set("Authorization", "Basic " + b64Utf8(basic));
      else if (token) headers.set("Authorization", "Bearer " + token);
    }
    next.headers = headers;
    if (next.cache == null) next.cache = "no-store";
    return next;
  }

  function apiFetch(path, init, allowPrompt) {
    if (allowPrompt === undefined) allowPrompt = true;
    return fetch(path, buildInit(init)).then(function (resp) {
      if (resp.status !== 401 || !allowPrompt) return resp;
      // Credentials required: prompt once, store, retry this request exactly once.
      // The prompt text stays path-free (DESIGN.md: no endpoint URLs in content).
      return promptForToken("Sign in required (HTTP 401)").then(function (value) {
        if (!value) return resp;
        return fetch(path, buildInit(init));
      });
    });
  }

  // ---------- error classification ----------
  class ApiError extends Error {
    constructor(message, kind, status, path) {
      super(message);
      this.name = "ApiError";
      this.kind = kind || "network"; // "network" | "http" | "auth"
      this.status = status || 0;
      // The request path lives on the error for the console only — page
      // content must never carry endpoint URLs (DESIGN.md), so messages
      // below stay path-free.
      this.path = path || "";
    }
  }

  // Browser fetch failures can quote the request URL (CORS/DNS messages).
  // Scrub anything URL-shaped before it becomes an ApiError message.
  function scrubUrl(msg) {
    return String(msg == null ? "" : msg)
      .replace(/https?:\/\/[^\s'"()]+/gi, "")
      .replace(/\/api\/v1\/[^\s'"()]+/g, "")
      .replace(/\s{2,}/g, " ")
      .trim();
  }

  function fetchJson(path, init) {
    return apiFetch(path, init)
      .then(function (resp) {
        if (resp.status === 401) throw new ApiError("HTTP 401", "auth", 401, path);
        if (!resp.ok) throw new ApiError("HTTP " + resp.status, "http", resp.status, path);
        return resp.json();
      })
      .catch(function (err) {
        if (err instanceof ApiError) throw err;
        throw new ApiError(scrubUrl(err && err.message ? err.message : "Network error"), "network", 0, path);
      });
  }

  // Raw text responses — GET /api/v1/config serves YAML, not JSON.
  function fetchText(path, init) {
    return apiFetch(path, init)
      .then(function (resp) {
        if (resp.status === 401) throw new ApiError("HTTP 401", "auth", 401, path);
        if (!resp.ok) throw new ApiError("HTTP " + resp.status, "http", resp.status, path);
        return resp.text();
      })
      .catch(function (err) {
        if (err instanceof ApiError) throw err;
        throw new ApiError(scrubUrl(err && err.message ? err.message : "Network error"), "network", 0, path);
      });
  }

  /* JSON POST that does not throw on non-2xx: config mutations answer with a
   * JSON body the caller must render (400 {detail}, 409 {status,message,
   * analysis}), so resolving with {ok,status,body} beats an exception here. */
  function postJson(path, body) {
    const init = {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body == null ? {} : body),
    };
    return apiFetch(path, init)
      .then(function (resp) {
        return resp.text().then(function (txt) {
          let parsed = null;
          if (txt) {
            try {
              parsed = JSON.parse(txt);
            } catch {
              parsed = { detail: txt };
            }
          }
          return { ok: resp.ok && resp.status < 400, status: resp.status, body: parsed };
        });
      })
      .catch(function (err) {
        if (err instanceof ApiError) throw err;
        throw new ApiError(scrubUrl(err && err.message ? err.message : "Network error"), "network", 0, path);
      });
  }

  // Many optional-feature endpoints return {"status":"disabled"} when the backing
  // feature is not enabled/configured — that is an empty state, not a failure.
  function isDisabled(body) {
    return !!body && typeof body === "object" && body.status === "disabled";
  }

  // ---------- admin capabilities (shared, cached) ----------
  // GET /api/v1/admin/capabilities gates every destructive/admin surface
  // (query-log maintenance, rate-limit ops, records). One cached promise per
  // load; the topbar refresh invalidates it via FH.invalidateCaps().
  let capsPromise = null;
  FH.caps = function () {
    if (!capsPromise) {
      capsPromise = fetchJson("/api/v1/admin/capabilities").catch(function (e) {
        capsPromise = null; // a failed load must not wedge later retries
        throw e;
      });
    }
    return capsPromise;
  };
  FH.invalidateCaps = function () {
    capsPromise = null;
  };

  // ---------- public surface ----------
  FH.api = {
    fetch: apiFetch,
    json: fetchJson,
    text: fetchText,
    post: postJson,
    isDisabled: isDisabled,
    ApiError: ApiError,
    token: {
      get: getStoredToken,
      set: setStoredToken,
      clear: function () { return setStoredToken(""); },
      has: function () { return !!getStoredToken(); },
      prompt: promptForToken,
    },
    basic: {
      get: getStoredBasic,
      set: setStoredBasic,
      clear: function () { return setStoredBasic(""); },
      has: function () { return !!getStoredBasic(); },
      prompt: promptForToken,
    },
  };
})();
