"""JSON Schema-based validation for Foghorn YAML configuration.

This module centralizes loading and validating the main ``config.yaml`` using
an external JSON Schema document stored under ``assets/config-schema.json``.
"""

from __future__ import annotations

import copy
import json
import logging
import re
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional
from urllib.parse import urlparse

from foghorn.utils.human_units import coerce_config_human_units

try:
    from jsonschema import Draft202012Validator, ValidationError
    from jsonschema.exceptions import SchemaError
except (
    Exception
):  # pragma: nocover defensive: allow import in environments without jsonschema installed
    Draft202012Validator = None  # type: ignore[assignment]
    ValidationError = Exception  # type: ignore[assignment]
    SchemaError = Exception  # type: ignore[assignment]

logger = logging.getLogger(__name__)
_PLUGIN_HOOK_ALLOWED_KEYS = {
    "priority",
    "pre_resolve",
    "post_resolve",
    "setup",
    "comment",
    "id",
}
_PLUGIN_HOOK_NODE_ALLOWED_KEYS = {"priority", "comment", "id"}
_UPSTREAM_URL_SCHEME_TO_TRANSPORT = {
    "udp": "udp",
    "tcp": "tcp",
    "dot": "dot",
    "doh": "doh",
    "http": "doh",
    "https": "doh",
}


def _validate_plugin_hooks_for_validation(
    hooks_obj: Any,
    *,
    entry_path: str,
) -> None:
    """Brief: Enforce strict key validation for plugins[].hooks objects.

    Inputs:
      - hooks_obj: Value of a plugin entry's hooks field.
      - entry_path: Human-readable config path prefix (for example, "plugins[0]").

    Outputs:
      - None.

    Raises:
      - ValueError: When hooks contains unsupported keys at the top level or
        under hooks.pre_resolve/hooks.post_resolve/hooks.setup mapping forms.
    """

    if hooks_obj is None:
        return
    if not isinstance(hooks_obj, dict):
        raise ValueError(f"{entry_path}.hooks must be a mapping when present")

    unknown_top_level = sorted(
        str(k) for k in hooks_obj.keys() if str(k) not in _PLUGIN_HOOK_ALLOWED_KEYS
    )
    if unknown_top_level:
        allowed = ", ".join(sorted(_PLUGIN_HOOK_ALLOWED_KEYS))
        found = ", ".join(repr(k) for k in unknown_top_level)
        raise ValueError(
            f"{entry_path}.hooks contains unsupported key(s): {found}. "
            + f"Supported keys: {allowed}"
        )

    for hook_name in ("pre_resolve", "post_resolve", "setup"):
        hook_value = hooks_obj.get(hook_name)
        if not isinstance(hook_value, dict):
            continue
        unknown_nested = sorted(
            str(k)
            for k in hook_value.keys()
            if str(k) not in _PLUGIN_HOOK_NODE_ALLOWED_KEYS
        )
        if unknown_nested:
            allowed_nested = ", ".join(sorted(_PLUGIN_HOOK_NODE_ALLOWED_KEYS))
            found_nested = ", ".join(repr(k) for k in unknown_nested)
            raise ValueError(
                f"{entry_path}.hooks.{hook_name} contains unsupported key(s): "
                + f"{found_nested}. Supported keys: {allowed_nested}"
            )


def _reject_obsolete_server_listen_keys(cfg: Dict[str, Any]) -> None:
    """Brief: Reject obsolete server.listen and listen.dns legacy keys.

    Inputs:
      - cfg: Parsed YAML configuration mapping.

    Outputs:
      - None.

    Raises:
      - ValueError: When deprecated server.listen.host/port or
        server.listen.dns.udp/tcp keys are present.
    """

    server_cfg = cfg.get("server")
    if not isinstance(server_cfg, dict):
        return

    listen_cfg = server_cfg.get("listen")
    if not isinstance(listen_cfg, dict):
        return

    obsolete_keys = [k for k in ("host", "port") if k in listen_cfg]
    dns_cfg = listen_cfg.get("dns")
    if isinstance(dns_cfg, dict):
        obsolete_keys.extend(f"dns.{k}" for k in ("udp", "tcp") if k in dns_cfg)
    if not obsolete_keys:
        return

    joined = ", ".join(f"server.listen.{k}" for k in obsolete_keys)
    raise ValueError(
        f"Invalid configuration: {joined} is obsolete and no longer supported. "
        "Use server.listen.dns.host/port and per-listener server.listen.{udp,tcp,dot,doh}.enabled/host/port."
    )


def _normalize_cache_config_for_validation(cfg: Dict[str, Any]) -> None:
    """Brief: Normalize cache config for backward-compatible schema validation.

    Inputs:
      - cfg: Parsed YAML configuration mapping (mutated in-place).

    Outputs:
      - None.

    Notes:
      - Some configuration templating patterns produce YAML like:

          cache:
            module:

        which is parsed as {"module": None}. The runtime cache loader treats an
        explicit null module as "disable caching" (i.e., the `none` cache plugin),
        but the JSON Schema expects either:
        - cache omitted entirely, or
        - cache: null, or
        - cache: <string>, or
        - cache: {module: <string>, config: <object>}

        To keep validation aligned with runtime behavior, treat an explicit
        null cache module value as if the user had configured `module=none`.
    """

    cache_cfg = cfg.get("cache")
    if not isinstance(cache_cfg, dict):
        return

    module = cache_cfg.get("module")
    if isinstance(module, str) and not module.strip():
        module = None

    # If cache.module is explicitly null, interpret it as the "none" cache
    # plugin alias (i.e., disable caching). This keeps schema validation aligned
    # with runtime behavior even when YAML templating emits an explicit null.
    if "module" in cache_cfg and cache_cfg.get("module") is None:
        cache_cfg["module"] = "none"
        module = "none"

    subcfg = cache_cfg.get("config")
    if subcfg is None:
        # Schema expects an object when present; keep validation permissive.
        cache_cfg.pop("config", None)


def _normalize_single_upstream_url_endpoint_for_validation(
    endpoint: Dict[str, Any], *, endpoint_path: str
) -> None:
    """Brief: Normalize one URL-form upstream endpoint in-place.

    Inputs:
      - endpoint: Upstream endpoint mapping.
      - endpoint_path: Human-readable endpoint path used in error messages.

    Outputs:
      - None. For non-DoH URL schemes, writes host/port/transport and removes
        the url key. For DoH URL schemes, normalizes transport=doh and keeps
        the url key.

    Raises:
      - ValueError: When URL form is invalid or conflicts with explicit fields.
    """

    raw_url = endpoint.get("url")
    if raw_url is None:
        return
    if not isinstance(raw_url, str) or not raw_url.strip():
        raise ValueError(f"{endpoint_path}.url must be a non-empty string")

    url_text = str(raw_url).strip()
    parsed = urlparse(url_text)
    scheme = str(parsed.scheme or "").strip().lower()
    if not scheme:
        raise ValueError(f"{endpoint_path}.url must include a URL scheme")
    if scheme not in _UPSTREAM_URL_SCHEME_TO_TRANSPORT:
        supported = ", ".join(sorted(_UPSTREAM_URL_SCHEME_TO_TRANSPORT.keys()))
        raise ValueError(
            f"{endpoint_path}.url uses unsupported scheme {scheme!r}; "
            + f"supported schemes: {supported}"
        )
    if parsed.username is not None or parsed.password is not None:
        raise ValueError(f"{endpoint_path}.url must not include userinfo")
    if not str(parsed.hostname or "").strip():
        raise ValueError(f"{endpoint_path}.url must include a hostname")

    expected_transport = _UPSTREAM_URL_SCHEME_TO_TRANSPORT[scheme]
    explicit_transport = endpoint.get("transport")
    if explicit_transport is not None:
        explicit_text = str(explicit_transport).strip().lower()
        if explicit_text != expected_transport:
            raise ValueError(
                f"{endpoint_path}.transport={explicit_transport!r} conflicts with "
                + f"{endpoint_path}.url scheme {scheme!r}"
            )
        endpoint["transport"] = explicit_text
    else:
        endpoint["transport"] = expected_transport

    if expected_transport == "doh":
        canonical_url = (
            parsed._replace(scheme="https").geturl() if scheme == "doh" else url_text
        )
        for disallowed_key in ("host", "port"):
            if disallowed_key in endpoint:
                raise ValueError(
                    f"{endpoint_path} must not set {disallowed_key!r} when "
                    + f"{endpoint_path}.url uses DoH scheme {scheme!r}"
                )
        endpoint["url"] = canonical_url
        return

    for disallowed_key in ("host", "port"):
        if disallowed_key in endpoint:
            raise ValueError(
                f"{endpoint_path} must not set {disallowed_key!r} when using "
                + f"{endpoint_path}.url form"
            )

    if parsed.path not in {"", "/"} or parsed.query or parsed.fragment:
        raise ValueError(
            f"{endpoint_path}.url for scheme {scheme!r} must not include path, "
            + "query, or fragment"
        )
    try:
        parsed_port = parsed.port
    except ValueError as exc:
        raise ValueError(f"{endpoint_path}.url has invalid port: {exc}") from exc
    if parsed_port is None:
        parsed_port = 853 if expected_transport == "dot" else 53
    if parsed_port < 1 or parsed_port > 65535:
        raise ValueError(f"{endpoint_path}.url port must be within 1..65535")

    endpoint["host"] = str(parsed.hostname).strip()
    endpoint["port"] = int(parsed_port)
    endpoint.pop("url", None)


def _normalize_upstream_urls_for_validation(cfg: Dict[str, Any]) -> None:
    """Brief: Normalize URL-form upstream endpoints in primary and backup lists.

    Inputs:
      - cfg: Parsed YAML configuration mapping (mutated in-place).

    Outputs:
      - None.
    """

    upstreams_cfg = cfg.get("upstreams")
    if not isinstance(upstreams_cfg, dict):
        return

    def _normalize_endpoints(raw: Any, *, path_prefix: str) -> None:
        if not isinstance(raw, list):
            return
        for idx, endpoint in enumerate(raw):
            if not isinstance(endpoint, dict):
                continue
            _normalize_single_upstream_url_endpoint_for_validation(
                endpoint,
                endpoint_path=f"{path_prefix}[{idx}]",
            )

    _normalize_endpoints(
        upstreams_cfg.get("endpoints"), path_prefix="upstreams.endpoints"
    )
    backup_cfg = upstreams_cfg.get("backup")
    if isinstance(backup_cfg, dict):
        _normalize_endpoints(
            backup_cfg.get("endpoints"),
            path_prefix="upstreams.backup.endpoints",
        )


_VAR_PATTERN = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")

# Keys allowed on a bare secrets consumer ref used as a vars value.
_SECRET_REF_KEYS = frozenset(
    {
        "id",
        "backend",
        "store",
        "key",
        "secret_key",
        "secret",
        "secret_id",
        "field",  # select username/password/token/... from a multi-field secret
        "attr",  # alias of field
        "comment",
    }
)
_SECRET_REF_WRAPPERS = frozenset({"secret", "from_secret", "secret_ref"})


def _looks_like_secret_ref(value: Any) -> bool:
    """Brief: Return True when value is a secrets consumer ref mapping.

    Inputs:
      - value: Candidate YAML/JSON value from vars.

    Outputs:
      - bool: True for ``{id|backend, key}`` refs (optional comment) or the
        wrapper forms ``{secret|from_secret|secret_ref: {id|backend, key}}``.

    Notes:
      - Deliberately rejects dicts with unrelated keys so ordinary nested
        vars mappings are not treated as secret refs.
    """

    if not isinstance(value, dict):
        return False
    keys = set(value.keys())
    for wrap in _SECRET_REF_WRAPPERS:
        if wrap not in keys:
            continue
        inner = value.get(wrap)
        # Only treat as a wrapper when the nested value is itself a ref mapping.
        # Bare refs may still carry a string ``secret`` field as the lookup key.
        if not isinstance(inner, dict):
            continue
        # Wrapper may only carry the nested ref plus optional comment/id meta.
        if keys - {wrap, "comment", "id"}:
            return False
        return _looks_like_secret_ref(inner)
    if not keys or not keys <= _SECRET_REF_KEYS:
        return False
    has_key = any(
        value.get(k) is not None and str(value.get(k)).strip()
        for k in ("key", "secret_key", "secret", "secret_id")
    )
    has_backend = any(
        value.get(k) is not None and str(value.get(k)).strip()
        for k in ("id", "backend", "store")
    )
    return bool(has_key and has_backend)


def _contains_secret_ref(value: Any) -> bool:
    """Brief: Recursively detect secret refs inside a vars value tree.

    Inputs:
      - value: Vars value (scalar/list/dict).

    Outputs:
      - bool: True when any nested node looks like a secret ref.
    """

    if _looks_like_secret_ref(value):
        return True
    if isinstance(value, list):
        return any(_contains_secret_ref(item) for item in value)
    if isinstance(value, dict):
        return any(_contains_secret_ref(item) for item in value.values())
    return False


def _unwrap_secret_ref(value: dict[str, Any]) -> dict[str, Any]:
    """Brief: Return the inner ``{id|backend, key}`` mapping from a ref/wrapper.

    Inputs:
      - value: Dict already known to look like a secret ref.

    Outputs:
      - dict: Bare consumer ref mapping passed to resolve_secret_string.
    """

    for wrap in _SECRET_REF_WRAPPERS:
        inner = value.get(wrap)
        if isinstance(inner, dict):
            return inner
    return value


def _resolve_secret_refs_in_obj(value: Any, *, router: Any, path: str) -> Any:
    """Brief: Replace secret refs in a vars value tree with resolved strings.

    Inputs:
      - value: Vars value tree.
      - router: SecretsRouter used for resolution (required when refs present).
      - path: Dotted path for error messages (for example, "vars.MYSQL_USER").

    Outputs:
      - value with secret refs replaced by non-empty secret strings.

    Raises:
      - ValueError: When a secret ref cannot be resolved.
    """

    if _looks_like_secret_ref(value):
        assert isinstance(value, dict)
        ref = _unwrap_secret_ref(value)
        try:
            from foghorn.plugins.secrets.resolve import resolve_secret_string
        except Exception as exc:  # pragma: no cover - package always present
            raise ValueError(
                f"{path}: secrets support unavailable while resolving secret ref"
            ) from exc
        # Optional field/attr selects which SecretRecord attribute to read
        # (e.g. username vs password on a type=credentials entry).
        field_raw = ref.get("field")
        if field_raw is None:
            field_raw = ref.get("attr")
        prefer: tuple[str, ...] | None = None
        if field_raw is not None and str(field_raw).strip():
            field_name = str(field_raw).strip().lower()
            if field_name in {"user"}:
                field_name = "username"
            prefer = (field_name,)
        resolved = (
            resolve_secret_string(ref, router=router, prefer=prefer)
            if prefer is not None
            else resolve_secret_string(ref, router=router)
        )
        if resolved is None or not str(resolved).strip():
            raise ValueError(
                f"{path}: could not resolve secret ref {ref!r} "
                f"(missing backend/key or empty secret)"
            )
        return str(resolved)
    if isinstance(value, list):
        return [
            _resolve_secret_refs_in_obj(item, router=router, path=f"{path}[{idx}]")
            for idx, item in enumerate(value)
        ]
    if isinstance(value, dict):
        return {
            k: _resolve_secret_refs_in_obj(v, router=router, path=f"{path}.{k}")
            for k, v in value.items()
        }
    return value


def _bootstrap_secrets_router_for_vars(
    cfg: Dict[str, Any],
    *,
    plain_variables: Dict[str, Any],
    expand_obj: Callable[[Any, Dict[str, None]], Any],
) -> Any:
    """Brief: Load secrets backends for vars secret-ref resolution.

    Inputs:
      - cfg: Full config mapping (reads cfg['secrets'] only).
      - plain_variables: Vars mapping with secret-ref values omitted so secrets
        backends can still use ${ENV}-style plain vars for their own config.
      - expand_obj: Closure that expands ${VAR} using the active variables map.

    Outputs:
      - SecretsRouter or None when no secrets backends are configured.

    Notes:
      - Expands a deep copy of the secrets section using plain_variables only.
      - Does not install the process-wide active router; callers pass the
        returned router explicitly to resolve_secret_string and should close it.
      - secrets.backends must not depend on vars whose values are secret refs.
    """

    secrets_raw = cfg.get("secrets")
    if not isinstance(secrets_raw, dict):
        return None

    # Expand secrets with plain vars only. expand_obj closes over `variables`;
    # temporarily swap in plain_variables for this bootstrap pass.
    expanded_secrets = expand_obj(copy.deepcopy(secrets_raw), {})
    try:
        from foghorn.plugins.secrets import load_secrets_router
    except Exception as exc:  # pragma: no cover - package always present
        raise ValueError(
            f"vars secret refs require secrets backends, but secrets support "
            f"failed to import: {exc}"
        ) from exc
    return load_secrets_router(expanded_secrets)


def _normalize_variables_for_validation(
    cfg: Dict[str, Any],
    *,
    whole_node_injection_allowlist: set[str] | None = None,
) -> None:
    """Brief: Expand top-level `vars` into the config and remove the group.

    Inputs:
      - cfg: Parsed YAML configuration mapping (mutated in-place).

    Outputs:
      - None.

    Behavior:
      - Reads cfg['variables'] / cfg['vars'] (a mapping of key -> YAML value).
      - Resolves secrets consumer refs used as vars values (``{id|backend, key}``
        or ``{secret: {id|backend, key}}``) by bootstrapping secrets.backends
        first (secrets config may still use plain ${ENV} vars).
      - Replaces `${KEY}` occurrences inside strings.
      - If a string value is exactly `$KEY` or `${KEY}`, the value is replaced
        with the variable's underlying YAML value (list/dict/int/etc.), but only
        when KEY is allowlisted as config-authored (not environment-sourced).
      - The `variables` group itself is removed after expansion so JSON Schema
        validation does not reject it.
      - The top-level `templates` key is stripped after expansion as a YAML
        authoring convenience (anchors/aliases) and is not part of the runtime
        schema.

    Notes:
      - Variable substitution is applied across the entire config (excluding the
        `variables` group). Keys are not substituted, only values.
      - Cycles in variables are detected and will raise ValueError.
      - secrets.backends must not depend on vars that are themselves secret refs.
    """

    variables = cfg.get("vars")
    # Backward compatibility: accept legacy top-level 'variables' as an alias
    # for 'vars' and normalize it before schema validation.
    if variables is None and "variables" in cfg:
        legacy = cfg.get("variables")
        if not isinstance(legacy, dict):
            raise ValueError("config.variables must be a mapping when present")
        cfg["vars"] = legacy
        cfg.pop("variables", None)
        variables = legacy
    if variables is None:
        return
    if not isinstance(variables, dict):
        raise ValueError("config.vars must be a mapping when present")

    # Enforce identifier-style variable keys to avoid accidentally treating
    # normal config fields or punctuation-heavy values as variables.
    for k in variables.keys():
        if not isinstance(k, str):
            raise ValueError("config.vars keys must be strings")
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", k):
            raise ValueError(f"config.vars key {k!r} must match [A-Za-z_][A-Za-z0-9_]*")

    if whole_node_injection_allowlist is None:
        whole_node_injection_allowlist = set(variables.keys())

    resolved: Dict[str, Any] = {}

    def _resolve_var(key: str, stack: dict[str, None]) -> Any:
        if key in resolved:
            return resolved[key]
        if key in stack:
            cycle = " -> ".join(list(stack.keys()) + [key])
            raise ValueError(f"config.variables contains a cycle: {cycle}")
        if key not in variables:
            raise KeyError(key)

        stack[key] = None
        resolved_value = _expand_obj(variables[key], stack)
        del stack[key]

        resolved[key] = resolved_value
        return resolved_value

    def _expand_string(text: str, stack: dict[str, None]) -> Any:
        # Whole-node injection: "$KEY" or "${KEY}" becomes the variable value.
        # Security: whole-node injection is restricted to variables authored in
        # the config file itself (not environment-sourced variables).
        if text.startswith("${") and text.endswith("}") and len(text) > 3:
            candidate = text[2:-1]
            if candidate in variables and candidate in whole_node_injection_allowlist:
                return copy.deepcopy(_resolve_var(candidate, stack))
        if text.startswith("$") and len(text) > 1:
            candidate2 = text[1:]
            if candidate2 in variables and candidate2 in whole_node_injection_allowlist:
                return copy.deepcopy(_resolve_var(candidate2, stack))

        # In-string substitution: replace `${KEY}` occurrences.
        def _repl(match: re.Match[str]) -> str:
            k = match.group(1)
            try:
                v = _resolve_var(k, stack)
            except KeyError:
                return match.group(0)

            if isinstance(v, bool):
                return "true" if v else "false"
            if v is None:
                return "null"
            if isinstance(v, (int, float, str)):
                return str(v)

            # Non-scalar values should be injected as whole nodes; when embedded
            # inside strings, emit a warning and fall back to JSON text.
            logger.warning(
                "config vars: non-scalar %s referenced inside a string; embedding JSON text. "
                "Consider using whole-node injection ($%s) instead.",
                k,
                k,
            )
            try:
                return json.dumps(v)
            except Exception:
                return str(v)

        return _VAR_PATTERN.sub(_repl, text)

    def _injection_var_name(text: str) -> str | None:
        if text.startswith("${") and text.endswith("}") and len(text) > 3:
            candidate = text[2:-1]
            if candidate in variables and candidate in whole_node_injection_allowlist:
                return candidate
        if text.startswith("$") and len(text) > 1:
            candidate2 = text[1:]
            if candidate2 in variables and candidate2 in whole_node_injection_allowlist:
                return candidate2
        return None

    def _expand_obj(obj: Any, stack: dict[str, None]) -> Any:
        if isinstance(obj, str):
            return _expand_string(obj, stack)
        if isinstance(obj, list):
            out: list[Any] = []
            for item in obj:
                # Support splicing a variable list into a list, enabling config like:
                #   blocked_ips:
                #     - $BLOCKED_IPS
                #     - {ip: 4.3.2.1, action: remove}
                if isinstance(item, str):
                    var_name = _injection_var_name(item)
                    expanded = _expand_string(item, stack)
                    if var_name is not None and isinstance(expanded, list):
                        out.extend(expanded)
                        continue
                    out.append(expanded)
                    continue
                out.append(_expand_obj(item, stack))
            return out
        if isinstance(obj, dict):
            return {k: _expand_obj(v, stack) for k, v in obj.items()}
        return obj

    # Phase 1: when ALL_CAPS interpolation vars include secret refs, bootstrap
    # secrets.backends (expanded with plain vars only) and materialize those
    # refs to strings before the normal ${VAR} expansion pass.
    #
    # Lowercase vars keys are YAML-anchor helpers only (for example tls_cert
    # secret-ref mappings for cert_secret consumers) and are left unresolved so
    # structured consumers still receive {id|backend, key} refs.
    def _is_interpolation_key(name: object) -> bool:
        return (
            isinstance(name, str)
            and bool(re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name))
            and name.upper() == name
        )

    secret_ref_keys = [
        str(k)
        for k, v in variables.items()
        if _is_interpolation_key(k) and _contains_secret_ref(v)
    ]
    bootstrap_router = None
    if secret_ref_keys:
        plain_variables = {
            k: v
            for k, v in variables.items()
            if not (_is_interpolation_key(k) and _contains_secret_ref(v))
        }
        # Point expand_obj at plain vars while bootstrapping secrets.
        saved_variables = dict(variables)
        variables.clear()
        variables.update(plain_variables)
        try:
            bootstrap_router = _bootstrap_secrets_router_for_vars(
                cfg,
                plain_variables=plain_variables,
                expand_obj=_expand_obj,
            )
        finally:
            variables.clear()
            variables.update(saved_variables)
            resolved.clear()

        if bootstrap_router is None:
            raise ValueError(
                "config.vars contains secret refs but no secrets.backends are "
                "configured (or none loaded successfully)"
            )
        try:
            for key in secret_ref_keys:
                variables[key] = _resolve_secret_refs_in_obj(
                    variables[key],
                    router=bootstrap_router,
                    path=f"vars.{key}",
                )
        finally:
            try:
                bootstrap_router.close_all()
            except Exception:
                logger.debug(
                    "Failed closing bootstrap secrets router after vars resolution",
                    exc_info=True,
                )

    # Resolve all variables first (so missing references are caught early).
    for k in list(variables.keys()):
        _resolve_var(str(k), {})

    # Expand the rest of the config. Do not expand inside the vars mapping.
    for top_key in list(cfg.keys()):
        if top_key == "vars":
            continue
        cfg[top_key] = _expand_obj(cfg[top_key], {})

    # Remove variable groups after expansion so JSON Schema validation accepts
    # configs that used either 'vars' (new) or 'variables' (legacy/public).
    cfg.pop("vars", None)
    cfg.pop("variables", None)

    # templates is a YAML authoring convenience (anchors/aliases) and is not part
    # of the runtime config schema. Strip it after expansion so that:
    #  - ${VARS} are expanded inside templates
    #  - JSON Schema validation does not warn/fail on the extra property
    cfg.pop("templates", None)


def _normalize_dnssec_config_for_validation(cfg: Dict[str, Any]) -> None:
    """Brief: Normalize DNSSEC config fields for schema/runtime compatibility.

    Inputs:
      - cfg: Parsed YAML configuration mapping (mutated in-place).

    Outputs:
      - None.

    Behavior:
      - Accept a legacy key 'validate' as an alias for 'validation' when
        'validation' is not already set.
      - Canonicalize the 'validation' string to lowercase (e.g. LOCAL_EXTENDED ->
        local_extended) so JSON Schema enums remain case-insensitive.

    Notes:
      - DNSSEC config can appear at the root 'dnssec' block or nested under
        'foghorn.dnssec' (preferred).
      - Unlike previous versions, 'local' and 'local_extended' are preserved as
        distinct values.
    """

    def _normalize_dnssec_block(block: Any) -> None:
        if not isinstance(block, dict):
            return

        validation = block.get("validation")
        if isinstance(validation, str):
            block["validation"] = validation.strip().lower()

    _normalize_dnssec_block(cfg.get("dnssec"))

    foghorn_cfg = cfg.get("foghorn")
    if isinstance(foghorn_cfg, dict):
        _normalize_dnssec_block(foghorn_cfg.get("dnssec"))


def _normalize_plugin_entries_for_validation(cfg: Dict[str, Any]) -> None:
    """Brief: Normalize plugin entry aliases/meta fields for JSON Schema validation.

    Inputs:
      - cfg: Parsed YAML configuration mapping (mutated in-place).

    Outputs:
      - None.

    Behavior:
      - Strips plugin entry meta fields not present in schema.
      - Removes disabled plugin entries (enabled: false) so they are not loaded.

    Supported meta fields:
      - enabled: When false (either at entry level or in entry.config), the
        plugin entry is removed.
      - comment: Optional human-only string; preserved.
    """

    plugins = cfg.get("plugins")
    if not isinstance(plugins, list):
        return

    normalized: list[Any] = []
    for idx, entry in enumerate(plugins):
        if not isinstance(entry, dict):
            normalized.append(entry)
            continue

        # Determine enabled state (entry-level or inside config).
        enabled_obj: Any = entry.get("enabled")
        config_obj = entry.get("config")

        # Enforce lowercase-only comment.
        if "Comment" in entry:
            raise ValueError(
                "plugins[]: use 'comment' (lowercase) rather than 'Comment'"
            )
        if isinstance(config_obj, dict) and "Comment" in config_obj:
            raise ValueError(
                "plugins[].config: use 'comment' (lowercase) rather than 'Comment'"
            )

        if isinstance(config_obj, dict) and "enabled" in config_obj:
            enabled_obj = config_obj.get("enabled")
            # Strip enabled from nested config so it is never passed through to
            # plugin constructors.
            config_obj.pop("enabled", None)

        enabled = True
        if enabled_obj is not None:
            enabled = bool(enabled_obj)

        if not enabled:
            continue

        _validate_plugin_hooks_for_validation(
            entry.get("hooks"),
            entry_path=f"plugins[{idx}]",
        )

        # Strip non-schema fields.
        entry.pop("enabled", None)

        normalized.append(entry)

    cfg["plugins"] = normalized


def _validate_comment_id_fields(cfg: Dict[str, Any]) -> None:
    """Brief: Enforce that comment/id keys are short strings on all mappings.

    Inputs:
      - cfg: Parsed configuration mapping (mutated by earlier normalization).

    Outputs:
      - None. Raises ValueError when invalid comment/id fields are found.

    Notes:
      - This check runs even when JSON Schema validation is unavailable so
        comment/id constraints remain consistent across environments.
      - Only keys named exactly "comment" or "id" are validated. They are
        optional; when present, they must be strings up to 254 characters.
    """

    max_len = 254

    def _format_path(path: list[str]) -> str:
        if not path:
            return "<root>"
        return ".".join(path)

    def _validate_value(key: str, value: Any, *, path: list[str]) -> None:
        if not isinstance(value, str):
            raise ValueError(
                f"{_format_path(path)}.{key} must be a string (max {max_len} chars)"
            )
        if len(value) > max_len:
            raise ValueError(f"{_format_path(path)}.{key} exceeds {max_len} characters")

    def _walk(obj: Any, path: list[str]) -> None:
        if isinstance(obj, dict):
            if "comment" in obj:
                _validate_value("comment", obj.get("comment"), path=path)
            if "id" in obj:
                _validate_value("id", obj.get("id"), path=path)
            for key, value in obj.items():
                path.append(str(key))
                _walk(value, path)
                path.pop()
            return
        if isinstance(obj, list):
            for idx, value in enumerate(obj):
                path.append(f"[{idx}]")
                _walk(value, path)
                path.pop()
            return

    _walk(cfg, [])


def get_default_schema_path() -> Path:
    """Brief: Resolve the default JSON Schema path for configuration.

    Inputs:
      - None.

    Outputs:
      - Path to a readable ``assets/config-schema.json`` file.
    """

    here = Path(__file__).resolve()

    # 1) Look for assets/config-schema.json in a small number of ancestors
    # (source checkout). Keep this bounded to avoid surprising matches like
    # /assets/config-schema.json.
    max_ancestor_depth = 5
    for depth, ancestor in enumerate(here.parents):
        if depth >= max_ancestor_depth:
            break
        candidate = ancestor / "assets" / "config-schema.json"
        logger.debug("Checking schema path candidate: %s", candidate)
        if candidate.is_file():
            return candidate

    # 2) Docker image fallback: COPY . /foghorn puts assets here.
    docker_candidate = Path("/foghorn/assets/config-schema.json")
    if docker_candidate.is_file():
        return docker_candidate

    # 3) Last resort: previous behavior (keeps error message shape consistent).
    project_root = here.parents[2]
    return project_root / "assets" / "config-schema.json"


def _load_schema(schema_path: Optional[Path] = None) -> Dict[str, Any]:
    """Brief: Load JSON Schema from disk.

    Inputs:
      - schema_path: Optional explicit path to the schema file.

    Outputs:
      - Dict representing the JSON Schema.
    """

    path = schema_path or get_default_schema_path()
    with path.open("r", encoding="utf-8") as f:
        return json.load(f)


def _format_errors(errors: List[ValidationError], *, config_path: Optional[str]) -> str:
    """Brief: Format jsonschema validation errors into a human-readable string.

    Inputs:
      - errors: List of jsonschema.ValidationError instances.
      - config_path: Optional path to the YAML config being validated.

    Outputs:
      - String suitable for display in logs or CLI output.
    """

    header = (
        f"Invalid configuration in {config_path or '<config dict>'}:"
        if errors
        else "Invalid configuration:"
    )
    lines: List[str] = [header]
    for err in errors:
        instance_path = "/".join(str(p) for p in err.path) or "<root>"
        schema_path = "/".join(str(p) for p in err.schema_path)
        lines.append(f"- {instance_path}: {err.message} (schema: {schema_path})")
    return "\n".join(lines)


def _split_extra_property_errors(
    errors: List[ValidationError],
) -> tuple[List[ValidationError], List[ValidationError]]:
    """Brief: Partition validation errors into extra-property vs other errors.

    Inputs:
      - errors: List of jsonschema.ValidationError instances.

    Outputs:
      - (extra_errors, other_errors):
        - extra_errors: Errors whose validator indicates an unexpected property
          (e.g. ``additionalProperties`` or ``unevaluatedProperties``).
        - other_errors: All remaining errors.
    """

    extra: List[ValidationError] = []
    other: List[ValidationError] = []
    for err in errors:
        if getattr(err, "validator", None) in {
            "additionalProperties",
            "unevaluatedProperties",
        }:
            extra.append(err)
        else:
            other.append(err)
    return extra, other


def validate_config(
    cfg: Dict[str, Any],
    *,
    schema_path: Optional[Path] = None,
    config_path: Optional[str] = None,
    unknown_keys: str = "error",
    skip_schema_validation: bool = False,
) -> None:
    """Brief: Validate a parsed YAML configuration mapping against JSON Schema.

    Inputs:
      - cfg: Dict loaded from YAML (top-level configuration mapping).
      - schema_path: Optional explicit path to JSON Schema file. When omitted,
        the default ``assets/config-schema.json`` is used.
      - config_path: Optional string path to the YAML file, used only for
        error messages.
      - unknown_keys: Policy for keys not described by the JSON Schema at any
        depth. Supported values:

      - skip_schema_validation: When true, skip JSON Schema validation entirely.
        This is unsafe; use only for debugging or in environments where the
        schema cannot be shipped.

        - "ignore": ignore extra-property validation errors entirely.
        - "warn": log a warning listing the offending paths but do not treat
          them as fatal.
        - "error": (default) treat extra-property errors as fatal, alongside
          all other validation errors.

    Outputs:
      - None on success.

    Raises:
      - ValueError: when non-extra validation fails, or when ``unknown_keys`` is
        "error" and there are any extra-property errors. The message includes
        all relevant validation errors and offending instance paths.

    Example:
      >>> from pathlib import Path
      >>> import yaml
      >>> data = yaml.safe_load("listen: {host: 127.0.0.1, port: 5353}\\nupstreams: [{host: 1.1.1.1, port: 53}]")
      >>> validate_config(data)  # does not raise for valid config
    """
    # Resolve the effective schema path so that error messages clearly state
    # which file failed to load when something goes wrong.
    effective_schema_path = schema_path or get_default_schema_path()

    if unknown_keys not in {"ignore", "warn", "error"}:
        raise ValueError(
            f"unknown_keys policy must be 'ignore', 'warn', or 'error', got {unknown_keys!r}"
        )

    # Extract internal metadata (injected by config_parser) before schema checks.
    allowlist_obj = cfg.pop("__schema_validation_config_var_keys", None)
    config_var_keys: set[str] = set()
    if isinstance(allowlist_obj, list):
        config_var_keys = {str(x) for x in allowlist_obj if isinstance(x, str) and x}

    if skip_schema_validation:
        logger.warning(
            "Skipping JSON Schema validation because skip_schema_validation/--skip-schema-validation is set"
        )
        # Still run normalizations that keep runtime behavior consistent.
        _reject_obsolete_server_listen_keys(cfg)
        _normalize_variables_for_validation(
            cfg,
            whole_node_injection_allowlist=config_var_keys,
        )
        # After ${VAR} expansion: normalize human sizes/durations for plugins too.
        coerce_config_human_units(cfg)
        _normalize_upstream_urls_for_validation(cfg)
        _normalize_cache_config_for_validation(cfg)
        _normalize_dnssec_config_for_validation(cfg)
        _normalize_plugin_entries_for_validation(cfg)
        _validate_comment_id_fields(cfg)
        return None

    # Normalize config regardless of whether JSON Schema validation is
    # available. This keeps runtime behavior consistent even when assets are
    # missing or jsonschema is not installed.
    _reject_obsolete_server_listen_keys(cfg)
    _normalize_variables_for_validation(
        cfg,
        whole_node_injection_allowlist=config_var_keys,
    )
    # After ${VAR} expansion: normalize human sizes/durations tree-wide so
    # plugin config blobs and JSON Schema both see canonical numbers.
    coerce_config_human_units(cfg)
    _normalize_upstream_urls_for_validation(cfg)
    _normalize_cache_config_for_validation(cfg)
    _normalize_dnssec_config_for_validation(cfg)
    _normalize_plugin_entries_for_validation(cfg)
    _validate_comment_id_fields(cfg)

    # If the base schema file cannot be found, treat it as a deployment error
    # and refuse to start (unless skip_schema_validation is explicitly set).
    if not effective_schema_path.is_file():
        logger.error(
            "Configuration schema file %s not found; refusing to start without schema validation",
            effective_schema_path,
        )
        raise ValueError(f"Configuration schema file {effective_schema_path} not found")

    try:
        schema = _load_schema(effective_schema_path)
    except (OSError, json.JSONDecodeError, SchemaError) as exc:
        logger.error(
            "Failed to load or parse configuration schema at %s: %s; refusing to start without schema validation",
            effective_schema_path,
            exc,
        )
        raise ValueError(
            f"Failed to load or parse configuration schema at {effective_schema_path}: {exc}"
        ) from exc

    if Draft202012Validator is None:
        logger.error(
            "jsonschema is not installed; refusing to start without schema validation"
        )
        raise ValueError(
            "jsonschema is not installed; cannot validate configuration schema"
        )

    validator = Draft202012Validator(schema)
    all_errors = sorted(validator.iter_errors(cfg), key=lambda e: list(e.path))
    if not all_errors:
        # No validation errors; configuration is considered valid.
        return None

    extra_errors, other_errors = _split_extra_property_errors(all_errors)

    # Any non-extra validation failure is always fatal. Include both non-extra
    # and extra-property errors in the message so operators see the full
    # picture when fixing the config.
    if other_errors:
        message = _format_errors(other_errors + extra_errors, config_path=config_path)
        raise ValueError(message)

    # Only extra-property errors remain.
    if not extra_errors:
        return None

    message = _format_errors(extra_errors, config_path=config_path)

    if unknown_keys == "ignore":
        return None
    if unknown_keys == "warn":
        logger.warning(message)
        return None

    # unknown_keys == "error": treat these as fatal.
    raise ValueError(message)
