from __future__ import annotations

import base64
import binascii
import hmac
import json
import logging
import mimetypes
import os
import secrets
import signal
import string
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Awaitable, Callable, Dict, List, Optional

from fastapi import HTTPException, Request, status
from pydantic import ValidationError

from .stats_helpers import _utc_now_iso

logger = logging.getLogger("foghorn.webserver")

# Attribute name used by the audit middleware to signal that it consumed an
# oversized request body without stashing it (request._body) for handlers;
# downstream body readers check it to return 413 instead of a stream error.
_AUDIT_BODY_OMITTED_ATTR = "_audit_body_omitted_too_large"


def _format_validation_error(exc: ValidationError) -> str:
    """Brief: Format the first pydantic validation error as a 'loc: msg' detail.

    Inputs:
      - exc: Pydantic ValidationError raised by model_validate.

    Outputs:
      - Detail string combining the first error's location and message.
    """

    first: Any = {}
    if exc.errors():
        first = exc.errors()[0]
    loc = ".".join(str(x) for x in first.get("loc", ()))
    msg = first.get("msg", "invalid input")
    return f"{loc}: {msg}" if loc else str(msg)


def _validate_or_400(model_cls: Any, data: Any) -> Any:
    """Brief: Validate external input with a pydantic model, raising HTTP 400.

    Inputs:
      - model_cls: pydantic model class.
      - data: raw input dict/values.

    Outputs:
      - Validated model instance.

    Raises:
      - HTTPException(400) when validation fails.
    """

    try:
        return model_cls.model_validate(data)
    except ValidationError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=_format_validation_error(exc),
        ) from exc


# Multi-page admin UI asset extensions and content-type fallbacks.
_STATIC_CONTENT_TYPE_BY_EXT: dict[str, str] = {
    ".css": "text/css",
    ".html": "text/html",
    ".htm": "text/html",
    ".ico": "image/x-icon",
    ".js": "text/javascript",
    ".json": "application/json",
    ".map": "application/json",
    ".png": "image/png",
    ".svg": "image/svg+xml",
    ".txt": "text/plain",
    ".woff": "font/woff",
    ".woff2": "font/woff2",
}
_STATIC_TEXTUAL_MIME_TYPES: frozenset[str] = frozenset(
    {
        "application/javascript",
        "application/json",
        "image/svg+xml",
        "text/css",
        "text/html",
        "text/javascript",
        "text/plain",
    }
)


def _json_safe(value: Any) -> Any:
    """Brief: Return a JSON-serializable representation of value.

    Inputs:
      - value: Arbitrary Python object that may not be JSON serializable.

    Outputs:
      - JSON-serializable structure where non-serializable objects (including
        exceptions) have been converted to strings or simple dicts.
    """

    # Fast path for primitives
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value

    # Preserve mapping and sequence structure
    if isinstance(value, dict):
        return {str(k): _json_safe(v) for k, v in value.items()}
    if isinstance(value, (list, tuple, set)):
        return [_json_safe(v) for v in value]

    # Represent exceptions explicitly
    if isinstance(value, Exception):
        return {"type": type(value).__name__, "message": str(value)}

    # Fallback: string representation for anything else (e.g., datetime, Path).
    return str(value)


def resolve_www_root(config: dict[str, Any] | None = None) -> str:
    """Brief: Resolve absolute html root directory for static admin assets.

    Inputs:
      - config: Optional full configuration mapping (e.g. loaded from YAML).

    Outputs:
      - str absolute path to the directory from which static files are served.
    """

    # 1) Config override: server.http.www_root
    if isinstance(config, dict):
        server_cfg = config.get("server") or {}
        http_cfg = server_cfg.get("http") or {}
        if isinstance(http_cfg, dict):
            candidate = http_cfg.get("www_root")
            if isinstance(candidate, str) and candidate:
                cfg_path = Path(candidate).expanduser()
                if cfg_path.is_dir():
                    return str(cfg_path.resolve())

    # 2) Environment variable override
    env_root = os.environ.get("FOGHORN_WWW_ROOT")
    if env_root:
        env_path = Path(env_root).expanduser()
        if env_path.is_dir():
            return str(env_path.resolve())

    # 3) Current working directory ./html
    cwd_html = Path(os.getcwd()) / "html"
    if cwd_html.is_dir():
        return str(cwd_html.resolve())

    # 4) Fallback to package-relative html directory within the installed
    #    foghorn package. This resolves to:
    #      - src/foghorn/html when running from source, or
    #      - <site-packages>/foghorn/html when installed.
    here = Path(__file__).resolve()
    try:
        import foghorn  # type: ignore[import]

        pkg_root = Path(foghorn.__file__).resolve().parent
    except Exception:  # pragma: no cover - defensive: import/path edge cases
        # Fallback to resolving relative to this module:
        # .../foghorn/servers/webserver/http_helpers.py -> .../foghorn
        pkg_root = here.parent.parent
    pkg_html = pkg_root / "html"
    return str(pkg_html.resolve())


def resolve_www_file(www_root: str, rel_path: str) -> str | None:
    """Brief: Resolve a path under www_root to an existing file, safely.

    Inputs:
      - www_root: Absolute or relative static root directory.
      - rel_path: Request path relative to www_root (leading '/' optional).

    Outputs:
      - Absolute filesystem path when the candidate is a regular file under
        www_root; None when missing, not a file, or outside www_root.

    Notes:
      - Rejects empty paths, lexical path-traversal attempts, and symlinks
        whose resolved target escapes www_root (realpath containment).
      - www_root must contain public admin UI assets only: the static
        catch-all route is unauthenticated, so any file reachable under
        www_root is readable without credentials.
      - Used by FastAPI and threaded static handlers for the multi-page admin
        UI (html/, js/, assets/, css).
    """

    if not isinstance(rel_path, str):
        return None
    rel = rel_path.lstrip("/")
    if not rel:
        return None

    root_abs = os.path.abspath(str(www_root or ""))
    candidate = os.path.abspath(os.path.join(root_abs, rel))
    if not candidate.startswith(root_abs + os.sep):
        return None
    root_real = os.path.realpath(root_abs)
    candidate_real = os.path.realpath(candidate)
    if candidate_real != root_real and not candidate_real.startswith(
        root_real + os.sep
    ):
        return None
    if not os.path.isfile(candidate):
        return None
    return candidate


def guess_static_content_type(path: str) -> str:
    """Brief: Guess a Content-Type for a static admin UI asset path.

    Inputs:
      - path: Filesystem path or filename (extension drives the type).

    Outputs:
      - Content-Type string; textual types include ``charset=utf-8``.

    Notes:
      - Prefers ``mimetypes.guess_type``, then extension fallbacks for common
        multi-page UI assets (``.js``, ``.css``, ``.html``, images, fonts).
    """

    content_type, _encoding = mimetypes.guess_type(str(path or ""))
    if not content_type:
        ext = os.path.splitext(str(path or ""))[1].lower()
        content_type = _STATIC_CONTENT_TYPE_BY_EXT.get(ext, "application/octet-stream")

    base = content_type.split(";", 1)[0].strip().lower()
    if base.startswith("text/") or base in _STATIC_TEXTUAL_MIME_TYPES:
        if "charset=" not in content_type.lower():
            return f"{base}; charset=utf-8"
        return content_type
    return content_type


_AUTO_TOKEN_ALPHABET = string.ascii_letters + string.digits


def basic_auth_credentials_configured(auth_cfg: dict[str, Any] | None) -> bool:
    """Brief: Return True when Basic auth has a username and password material.

    Inputs:
      - auth_cfg: ``server.http.auth`` mapping (or None).

    Outputs:
      - bool: True when a non-empty username is set and at least one of:
          - non-blank string ``password``
          - mapping-form ``password`` (secret reference)
          - non-None ``password_secret``

    Notes:
      - Used by startup fail-closed / warning checks. Does not resolve secrets;
        request handlers resolve ``password_secret`` at auth time.
    """

    if not isinstance(auth_cfg, dict):
        return False
    username = str(auth_cfg.get("username") or "").strip()
    if not username:
        return False

    password = auth_cfg.get("password")
    if isinstance(password, str) and password.strip():
        return True
    if isinstance(password, dict) and password:
        return True
    if auth_cfg.get("password_secret") is not None:
        return True
    return False


def _token_secret_ref_labels(ref: object) -> str:
    """Brief: Describe a token_secret ref by identity fields only.

    Inputs:
      - ref: auth.token_secret value (mapping {id|backend, key} or string).

    Outputs:
      - Short label like "id=local-files key=admin-api" for error messages.
        Never includes secret material.
    """

    if isinstance(ref, dict):
        parts = []
        for field in ("id", "backend", "key"):
            value = ref.get(field)
            if value is not None and str(value).strip():
                parts.append(f"{field}={str(value).strip()}")
        return " ".join(parts) or "<unrecognized ref>"
    if ref is not None and str(ref).strip():
        return f"ref={str(ref).strip()}"
    return "<empty ref>"


def ensure_web_auth_token(
    web_cfg: dict[str, Any] | None,
    *,
    length: int = 32,
    token_file: str | None = None,
) -> str | None:
    """Brief: Ensure server.http.auth.token exists when auth.mode is token.

    Inputs:
      - web_cfg: server.http mapping (mutated in place when a token is generated).
      - length: Generated token length (default 32).
      - token_file: Optional path for a 0600 handoff file holding the generated
        token (see foghorn.utils.token_handoff); the ``foghorn token`` CLI
        action prints it. Never receives inline-configured or secret-resolved
        tokens.

    Outputs:
      - str | None: Newly generated token when one was created; otherwise None.

    Raises:
      - ValueError: when auth.token_secret is configured but cannot be resolved
        (backend error or empty result). Fail closed: never fall through to
        generating an unknown token that the operator did not configure.

    Notes:
      - Acts when auth.mode is 'token' (the default when unset) and token is
        missing/blank.
      - The generated token is never logged or printed; it is handed off via
        ``token_file`` (owner-only) when provided, and a secret-free warning
        points operators at ``foghorn token``.
    """

    if not isinstance(web_cfg, dict):
        return None

    auth_cfg = web_cfg.get("auth")
    if not isinstance(auth_cfg, dict):
        auth_cfg = {}
        web_cfg["auth"] = auth_cfg

    mode = str(auth_cfg.get("mode", "token") or "token").strip().lower()
    if mode != "token":
        return None

    # Prefer secrets-backed token when configured and inline token is blank.
    existing = str(auth_cfg.get("token") or "").strip()
    if not existing and auth_cfg.get("token_secret") is not None:
        ref_label = _token_secret_ref_labels(auth_cfg.get("token_secret"))
        try:
            from foghorn.plugins.secrets.resolve import resolve_token_value

            resolved = resolve_token_value(auth_cfg)
        except Exception as exc:
            raise ValueError(
                "server.http.auth.token_secret configured but could not be "
                f"resolved ({ref_label}): {exc}"
            ) from exc
        if not resolved or not str(resolved).strip():
            raise ValueError(
                "server.http.auth.token_secret configured but resolved to no "
                f"token ({ref_label}); set auth.token or fix the secret ref"
            )
        auth_cfg["token"] = str(resolved)
        web_cfg["auth"] = auth_cfg
        return None

    existing = str(auth_cfg.get("token") or "").strip()
    if existing:
        return None

    try:
        token_len = max(16, int(length))
    except Exception:
        token_len = 32

    generated = "".join(secrets.choice(_AUTO_TOKEN_ALPHABET) for _ in range(token_len))
    auth_cfg["token"] = generated
    web_cfg["auth"] = auth_cfg

    if token_file:
        try:
            from foghorn.utils.token_handoff import write_token_file

            write_token_file(token_file, generated)
        except OSError as exc:
            logger.warning(
                "Generated a temporary admin token but could not write the "
                "handoff file %s (%s); set server.http.auth.token explicitly "
                "or fix the file location",
                token_file,
                exc,
            )
            return generated

    logger.warning(
        "server.http.auth.mode=token but no token was configured; generated a "
        "temporary token that is never logged — retrieve it with: foghorn token"
    )
    return generated


# Fixed Basic username accepted in auth.mode=token when allow_basic_token
# (password must be the token).
_TOKEN_MODE_BASIC_USERNAME = "foghorn"
# 401 challenges for token mode (with/without optional Basic browser prompt).
_TOKEN_MODE_WWW_AUTHENTICATE_BEARER = "Bearer"
_TOKEN_MODE_WWW_AUTHENTICATE_BEARER_AND_BASIC = 'Bearer, Basic realm="foghorn"'

_BASIC_MODE_WITH_TOKEN_ERROR = (
    "server.http.auth.mode=basic must not set auth.token "
    "(token is only valid with mode=token); remove token or switch mode"
)


def validate_web_auth_config(web_cfg: dict[str, Any] | None) -> None:
    """Brief: Fail closed on unclear server.http.auth combinations.

    Inputs:
      - web_cfg: server.http mapping (or None).

    Outputs:
      - None when auth settings are coherent or absent.

    Raises:
      - ValueError: when mode=basic is combined with a non-empty token (ambiguous
        whether Basic password or token auth is intended).
    """

    if not isinstance(web_cfg, dict):
        return
    auth_cfg = web_cfg.get("auth")
    if not isinstance(auth_cfg, dict):
        return
    mode = str(auth_cfg.get("mode", "token") or "token").strip().lower()
    token = str(auth_cfg.get("token") or "").strip()
    if mode == "basic" and token:
        raise ValueError(_BASIC_MODE_WITH_TOKEN_ERROR)


def _auth_allow_basic_token(auth_cfg: dict[str, Any] | None) -> bool:
    """Brief: Whether token mode may accept Basic foghorn:<token>.

    Inputs:
      - auth_cfg: server.http.auth mapping (or None).

    Outputs:
      - True when allow_basic_token is enabled (default true when unset).
    """

    if not isinstance(auth_cfg, dict):
        return True
    if "allow_basic_token" not in auth_cfg:
        return True
    return bool(auth_cfg.get("allow_basic_token"))


def _extract_provided_auth_token(
    authorization_header: str | None,
    api_key_header: str | None,
    *,
    allow_basic_token: bool = True,
) -> str:
    """Brief: Extract a provided auth token from bearer, Basic, or API key headers.

    Inputs:
      - authorization_header: Raw Authorization header value.
      - api_key_header: Raw X-API-Key header value.
      - allow_basic_token: When true, accept Basic foghorn:<token>.

    Outputs:
      - Token string when present; empty string when absent.

    Notes:
      - Bearer and X-API-Key supply the token directly.
      - When allow_basic_token is true, Basic is accepted only as
        ``foghorn:<token>`` (username must be exactly ``foghorn``); the password
        is treated as the token for browser prompts.
    """

    auth_value = str(authorization_header or "")
    if auth_value.lower().startswith("bearer "):
        return auth_value[7:].strip()

    if allow_basic_token:
        basic = _decode_basic_credentials(authorization_header)
        if basic is not None:
            username, password = basic
            if hmac.compare_digest(
                username.encode("utf-8"),
                _TOKEN_MODE_BASIC_USERNAME.encode("utf-8"),
            ):
                return str(password)

    if api_key_header is None:
        return ""
    return str(api_key_header).strip()


def _decode_basic_credentials(
    authorization_header: str | None,
) -> tuple[str, str] | None:
    """Brief: Decode an Authorization: Basic header into (username, password).

    Inputs:
      - authorization_header: Raw Authorization header value.

    Outputs:
      - Tuple of (username, password) when the header is a well-formed
        ``Basic base64(user:pass)`` credential; None when the header is
        absent, uses another scheme, or fails to decode.

    Notes:
      - Scheme matching is case-insensitive per RFC 7235.
      - The decoded payload must contain at least one ':' (RFC 7617); a
        password may itself contain further ':' characters.
      - Decoding failures (bad base64, non-UTF-8) return None so callers can
        fail closed with HTTP 401 instead of raising.
    """

    auth_value = str(authorization_header or "").strip()
    if len(auth_value) < 7 or auth_value[:6].lower() != "basic ":
        return None
    token = auth_value[6:].strip()
    if not token:
        return None
    try:
        decoded = base64.b64decode(
            token.replace("-", "+").replace("_", "/"), validate=True
        ).decode("utf-8")
    except (binascii.Error, ValueError, UnicodeDecodeError):
        return None
    username, sep, password = decoded.partition(":")
    if not sep:
        return None
    return username, password


def _resolve_basic_auth_credentials(
    auth_cfg: dict[str, Any] | None,
) -> tuple[str, str] | None:
    """Brief: Resolve optional Basic username/password from auth config.

    Inputs:
      - auth_cfg: ``server.http.auth`` mapping (or None).

    Outputs:
      - Tuple of (username, password) when a non-empty username is set and a
        non-blank password can be resolved (plain string, secret-reference
        mapping, or ``password_secret``); None otherwise.

    Notes:
      - Used by token mode to additionally accept explicitly configured Basic
        credentials alongside Bearer/X-API-Key, so one server serves both
        mechanisms at the same time. Secret resolution failures return None
        (fail closed to 401), never raise.
    """

    if not isinstance(auth_cfg, dict):
        return None
    username = str(auth_cfg.get("username") or "").strip()
    if not username:
        return None
    password_raw = auth_cfg.get("password")
    if isinstance(password_raw, dict) and password_raw:
        try:
            from foghorn.plugins.secrets.resolve import resolve_secret_string

            password_raw = resolve_secret_string(
                password_raw, prefer=("token", "secret")
            )
        except Exception:
            password_raw = None
    elif (
        not isinstance(password_raw, str)
        and auth_cfg.get("password_secret") is not None
    ):
        try:
            from foghorn.plugins.secrets.resolve import resolve_secret_string

            password_raw = resolve_secret_string(
                auth_cfg.get("password_secret"), prefer=("token", "secret")
            )
        except Exception:
            password_raw = None
    password = str(password_raw or "").strip()
    if not password:
        return None
    return username, password


def _evaluate_web_auth(
    web_cfg: dict[str, Any] | None,
    *,
    authorization_header: str | None,
    api_key_header: str | None,
    default_mode: str = "token",
) -> tuple[bool, int | None, str | None, dict[str, str] | None]:
    """Brief: Evaluate configured web auth for a single request.

    Inputs:
      - web_cfg: webserver config dict from YAML (or {}).
      - authorization_header: Raw Authorization header value.
      - api_key_header: Raw X-API-Key header value.
      - default_mode: Fallback auth mode when webserver.auth.mode is unset.

    Outputs:
      - Tuple of:
          - authorized: True when request is allowed.
          - status_code: HTTP status for denied requests; None when authorized.
          - detail: Error detail for denied requests; None when authorized.
          - headers: Optional response headers for denied requests.

    Behaviour:
      - ``mode=none`` allows all requests.
      - ``mode=token`` (default) enforces a static token via Bearer or X-API-Key;
        when ``allow_basic_token`` is true (default), also accepts Basic
        ``foghorn:<token>`` and advertises Basic on 401. When
        ``auth.username``/``auth.password`` (or ``password_secret``) are also
        configured, matching Basic credentials are accepted alongside the
        token, so both mechanisms work at the same time.
      - ``mode=basic`` enforces HTTP Basic credentials
        (``Authorization: Basic base64(user:pass)``).
      - Unknown auth modes fail closed.
    """

    auth_cfg = (web_cfg.get("auth") or {}) if isinstance(web_cfg, dict) else {}
    mode = str(auth_cfg.get("mode", default_mode)).strip().lower()
    if mode in {"", "none"}:
        return True, None, None, None
    if mode not in {"token", "basic"}:
        return False, 500, f"unsupported webserver.auth.mode: {mode}", None

    if mode == "basic":
        username = str(auth_cfg.get("username") or "")
        password_raw = auth_cfg.get("password")
        if (not isinstance(password_raw, str) or not str(password_raw).strip()) and (
            auth_cfg.get("password_secret") is not None
        ):
            try:
                from foghorn.plugins.secrets.resolve import resolve_secret_string

                password_raw = resolve_secret_string(
                    auth_cfg.get("password_secret"),
                    prefer=("token", "secret"),
                )
            except Exception:
                password_raw = None
        elif isinstance(password_raw, dict):
            try:
                from foghorn.plugins.secrets.resolve import resolve_secret_string

                password_raw = resolve_secret_string(
                    password_raw, prefer=("token", "secret")
                )
            except Exception:
                password_raw = None
        password = str(password_raw or "")
        if not username.strip() or not password:
            return (
                False,
                500,
                "webserver.auth.username and webserver.auth.password must be set when auth.mode=basic",
                None,
            )

        provided = _decode_basic_credentials(authorization_header)
        if provided is None or not (
            hmac.compare_digest(provided[0].encode("utf-8"), username.encode("utf-8"))
            and hmac.compare_digest(
                provided[1].encode("utf-8"), password.encode("utf-8")
            )
        ):
            return (
                False,
                401,
                "unauthorized",
                {"WWW-Authenticate": 'Basic realm="foghorn"'},
            )

        return True, None, None, None

    # Token mode may additionally accept explicitly configured Basic
    # credentials (auth.username + auth.password / password_secret), so one
    # server serves Bearer tokens and Basic logins at the same time. Checked
    # before token resolution so Basic logins still work if no token is set.
    basic_creds = _resolve_basic_auth_credentials(auth_cfg)
    if basic_creds is not None:
        provided_basic = _decode_basic_credentials(authorization_header)
        if (
            provided_basic is not None
            and hmac.compare_digest(
                provided_basic[0].encode("utf-8"), basic_creds[0].encode("utf-8")
            )
            and hmac.compare_digest(
                provided_basic[1].encode("utf-8"), basic_creds[1].encode("utf-8")
            )
        ):
            return True, None, None, None

    token = auth_cfg.get("token")
    if not token and auth_cfg.get("token_secret") is not None:
        try:
            from foghorn.plugins.secrets.resolve import resolve_token_value

            token = resolve_token_value(auth_cfg)
        except Exception as exc:
            logger.warning(
                "token_secret resolution failed for admin auth (%s): %s",
                _token_secret_ref_labels(auth_cfg.get("token_secret")),
                exc,
            )
            token = None
    if not token:
        return False, 500, "webserver.auth.token not configured", None

    allow_basic_token = _auth_allow_basic_token(auth_cfg)
    provided_token = _extract_provided_auth_token(
        authorization_header=authorization_header,
        api_key_header=api_key_header,
        allow_basic_token=allow_basic_token,
    )
    token_text = str(token)
    if not provided_token or not hmac.compare_digest(provided_token, token_text):
        www_authenticate = (
            _TOKEN_MODE_WWW_AUTHENTICATE_BEARER_AND_BASIC
            if allow_basic_token
            else _TOKEN_MODE_WWW_AUTHENTICATE_BEARER
        )
        return (
            False,
            401,
            "unauthorized",
            {"WWW-Authenticate": www_authenticate},
        )

    return True, None, None, None


def _build_auth_dependency(
    web_cfg: dict[str, Any], *, default_mode: str = "token"
) -> Callable[[Request], Awaitable[None]]:
    """Build a FastAPI dependency enforcing optional admin auth.

    Inputs:
      - web_cfg: webserver config dict from YAML (or {}).
      - default_mode: Fallback auth mode when webserver.auth.mode is unset.

    Outputs:
      - Dependency callable usable with FastAPI Depends().

    Modes:
      - token (default): require Authorization: Bearer <token> or X-API-Key;
        with allow_basic_token (default true) also Basic foghorn:<token>;
        with auth.username/auth.password (or password_secret) configured,
        also those Basic credentials — Bearer and Basic work at the same time.
      - none: no authentication.
      - basic: require HTTP Basic credentials (Authorization: Basic base64(user:pass))
        matching server.http.auth.username/password.
    """

    async def _auth(request: Request) -> None:
        authorized, status_code, detail, headers = _evaluate_web_auth(
            web_cfg,
            authorization_header=request.headers.get("authorization"),
            api_key_header=request.headers.get("x-api-key"),
            default_mode=str(default_mode or "token"),
        )
        if authorized:
            return
        raise HTTPException(
            status_code=int(status_code or status.HTTP_401_UNAUTHORIZED),
            detail=str(detail or "unauthorized"),
            headers=headers,
        )

    return _auth


def _schedule_process_signal(
    sig: int,
    *,
    delay_seconds: float = 1.0,
    pid: int | None = None,
) -> None:
    """Brief: Schedule delivery of a Unix signal to this process.

    Inputs:
      - sig: Integer signal number (e.g., signal.SIGHUP).
      - delay_seconds: Seconds to wait before sending. When <= 0, sends
        synchronously.
      - pid: Optional explicit PID; defaults to os.getpid().

    Outputs:
      - None; best-effort scheduling of os.kill(pid, sig). Failures are logged.

    Notes:
      - The delayed mode is used by HTTP handlers so they can return a response
        before the signal terminates the process.
    """

    target_pid = int(pid or os.getpid())

    def _send() -> None:
        try:
            os.kill(target_pid, int(sig))
        except Exception as exc:  # pragma: no cover - platform specific
            logger.error("Failed to send signal %s to pid=%s: %s", sig, target_pid, exc)

    if delay_seconds <= 0:
        _send()
        return

    timer = threading.Timer(float(delay_seconds), _send)
    timer.daemon = True
    timer.start()


def _config_flag_enabled(value: object) -> bool:
    """Brief: Normalize config flag values to booleans.

    Inputs:
      - value: Any scalar-like config value.

    Outputs:
      - bool: True for truthy values such as true/1/yes/on.
    """

    if isinstance(value, bool):
        return bool(value)
    if isinstance(value, (int, float)):
        return bool(value)
    if isinstance(value, str):
        return value.strip().lower() in {"1", "true", "yes", "on"}
    return False


def _is_hex_hash_like(name: object) -> bool:
    """Brief: Return True for hash-like labels (12–64 hex characters).

    Inputs:
      - name: Hostname-like value; only the left-most label is inspected.

    Outputs:
      - bool: True when the first label looks like a short/long hex hash.
    """

    token = str(name or "").split(".", 1)[0].lower().strip()
    if len(token) < 12 or len(token) > 64:
        return False
    return all(ch in "0123456789abcdef" for ch in token)


def _table_path_from_descriptor(
    desc: object, table_id: str
) -> tuple[str, str | None, str]:
    """Brief: Resolve a table section path and default sort from an admin descriptor.

    Inputs:
      - desc: Plugin/cache admin UI descriptor (dict-like).
      - table_id: Section id from the frontend.

    Outputs:
      - (path, default_sort_key, default_sort_dir)
    """

    table_id_norm = str(table_id or "").strip()
    default_sort_key: str | None = None
    default_sort_dir = "asc"

    if not isinstance(desc, dict):
        return table_id_norm, default_sort_key, default_sort_dir

    layout = desc.get("layout")
    if not isinstance(layout, dict):
        return table_id_norm, default_sort_key, default_sort_dir

    sections = layout.get("sections")
    if not isinstance(sections, list):
        return table_id_norm, default_sort_key, default_sort_dir

    for sec in sections:
        if not isinstance(sec, dict):
            continue
        if str(sec.get("id") or "") != table_id_norm:
            continue
        if str(sec.get("type") or "") != "table":
            continue

        path = str(sec.get("path") or "").strip()

        sort_hint = sec.get("sort")
        if sort_hint == "by_calls":
            default_sort_key = "calls_total"
            default_sort_dir = "desc"

        return path, default_sort_key, default_sort_dir

    # Descriptor exists but does not define this table_id.
    return "", default_sort_key, default_sort_dir
