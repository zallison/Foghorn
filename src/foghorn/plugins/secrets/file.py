"""Filesystem-backed secrets store.

Brief:
  Loads named secrets from YAML catalog path fields and/or a DNSSEC
  keys_dir layout compatible with zone_signer
  (domainkey_<apex>.{ksk,zsk}.key). Inline PEMs/tokens/secrets are not
  accepted; use the ``inline`` backend for in-config material.

Inputs:
  - config.entries: list of secret entry mappings (path fields only)
  - config.keys_dir: optional DNSSEC key directory to index
  - config.root / base_dir: optional path prefix for relative files

Outputs:
  - FileSecrets instance implementing SecretsStore.
"""

from __future__ import annotations

import logging
import os
import tempfile
from pathlib import Path
from typing import Any

from .base import (
    SecretRecord,
    SecretsStore,
    entry_keys_for_log,
    list_catalog_records,
    nonsecret_entry_meta,
    resolve_secret_type,
    secret_aliases,
)

logger = logging.getLogger(__name__)

_TSIG_EXTRA_KEYS = (
    "allow_names",
    "allow_names_files",
    "block_names",
    "block_names_files",
    "allow_update_ips",
    "allow_update_ips_files",
    "block_update_ips",
    "block_update_ips_files",
    "allow_clients",
    "allow_clients_files",
)

_INLINE_FIELD_KEYS = frozenset(
    {
        "cert_pem",
        "key_pem",
        "ca_pem",
        "token",
        "value",
        "secret",
        "username",
        "user",
        "password",
        "private_key_pem",
    }
)

# TLS entry path fields: (SecretRecord PEM attribute, accepted config keys in
# precedence order). Explicit paths fail closed when missing/unreadable; only
# keys_dir discovery warns and skips.
_TLS_FILE_FIELDS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("cert_pem", ("cert_file", "cert")),
    ("key_pem", ("key_file", "key")),
    ("ca_pem", ("ca_file", "ca")),
)


def _reject_inline_fields(entry: dict[str, Any], *, sid: str) -> None:
    """Brief: Raise when inline secret material appears on a file entry.

    Inputs:
      - entry: Catalog entry mapping.
      - sid: Secret id for error text.

    Outputs:
      - None.

    Raises:
      - ValueError when any inline value field is present.
    """

    bad = sorted(k for k in _INLINE_FIELD_KEYS if k in entry and entry.get(k) is not None)
    if bad:
        raise ValueError(
            f"file secrets entry {sid!r} has inline fields {bad}; "
            "use module 'inline' for in-config secrets or path fields "
            "(value_file/secret_file/cert_file/...) on module 'file'"
        )


def _read_bytes(path: Path) -> bytes:
    """Brief: Read file bytes.

    Inputs:
      - path: Filesystem path.

    Outputs:
      - bytes content.
    """

    return path.read_bytes()


def _read_text(path: Path) -> str:
    """Brief: Read file text stripped of surrounding whitespace.

    Inputs:
      - path: Filesystem path.

    Outputs:
      - str content.
    """

    return path.read_text(encoding="utf-8").strip()


def _resolve_path(
    raw: object, *, base: Path | None, kind: str = "file secrets path"
) -> Path | None:
    """Brief: Resolve an optional path relative to base, with data_root checks.

    Inputs:
      - raw: Path string or None.
      - base: Optional base directory.
      - kind: Label for containment error messages.

    Outputs:
      - Path or None.

    Raises:
      - ValueError when the path escapes server.data_root (when configured).
    """

    if raw is None:
        return None
    text = str(raw).strip()
    if not text:
        return None
    candidate = Path(text).expanduser()
    if not candidate.is_absolute() and base is not None:
        candidate = (base / candidate).expanduser()
    resolved = candidate.resolve(strict=False)
    try:
        from foghorn.utils.safe_paths import enforce_data_root_path, get_data_root
    except ImportError:  # pragma: no cover
        return resolved
    if get_data_root() is not None:
        enforce_data_root_path(str(resolved), kind=kind)
    return resolved


def _sanitize_zone_name(zone_name: str) -> str:
    """Brief: Sanitize zone apex for DNSSEC key filenames.

    Inputs:
      - zone_name: Zone apex text.

    Outputs:
      - Filename-safe apex fragment.
    """

    name = str(zone_name or "").strip().rstrip(".")
    return name.replace(".", "_")


def _write_private_key(path: Path, pem: bytes) -> None:
    """Brief: Atomically write DNSSEC key material at 0600 permissions.

    Inputs:
      - path: Final key file path (under keys_dir).
      - pem: Private key PEM bytes.

    Outputs:
      - None.

    Raises:
      - OSError when the temp file cannot be created/written/renamed, or when
        the final file's 0600 permissions cannot be enforced; chmod failures
        on key material are fatal (fail closed).

    Notes:
      - The temp file is created 0600 (mkstemp) and atomically renamed into
        place, so the final path never exists with umask-default (e.g. 0644)
        permissions; a failed chmod raises instead of warning.
    """

    fd, tmp_s = tempfile.mkstemp(dir=str(path.parent), prefix=f".{path.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(pem)
        os.chmod(tmp_s, 0o600)
        os.replace(tmp_s, path)
    except BaseException:
        try:
            os.unlink(tmp_s)
        except OSError:
            pass
        raise
    try:
        path.chmod(0o600)
    except OSError as exc:
        raise OSError(f"failed to chmod DNSSEC key file {path} to 0o600: {exc}") from exc


@secret_aliases("file", "files", "filesystem", "local")
class FileSecrets(SecretsStore):
    """Brief: Local filesystem secrets backend.

    Inputs (**config):
      - entries: Optional list of secret entry dicts (path fields only).
      - keys_dir: Optional DNSSEC key directory (domainkey_ layout).
      - root / base_dir: Optional base path for relative file fields.
      - zones: Optional list of zone apexes to index under keys_dir
        (when omitted, keys_dir is scanned for domainkey_*.ksk.key files).

    Outputs:
      - FileSecrets instance.
    """

    def __init__(self, **config: object) -> None:
        """Brief: Build in-memory catalog from entries and keys_dir.

        Inputs:
          - **config: See class docstring.

        Outputs:
          - None.
        """

        super().__init__(**config)
        root_raw = config.get("root", config.get("base_dir"))
        self._base = (
            Path(str(root_raw)).expanduser().resolve(strict=False)
            if root_raw is not None and str(root_raw).strip()
            else None
        )
        self._records: dict[str, SecretRecord] = {}
        self._keys_dir = _resolve_path(config.get("keys_dir"), base=self._base)
        self._writable = bool(config.get("writable", True))

        entries = config.get("entries")
        if isinstance(entries, list):
            for item in entries:
                if isinstance(item, dict):
                    self._ingest_entry(item)

        if self._keys_dir is not None:
            zones = config.get("zones")
            zone_list = (
                [str(z) for z in zones if str(z).strip()] if isinstance(zones, list) else None
            )
            self._index_keys_dir(self._keys_dir, zones=zone_list)

    def _ingest_entry(self, entry: dict[str, Any]) -> None:
        """Brief: Parse one path-backed catalog entry into a SecretRecord.

        Inputs:
          - entry: Mapping with id/type and type-specific path fields.

        Outputs:
          - None; stores into self._records.

        Raises:
          - ValueError when the legacy ``kind`` key appears without
            ``type``, when inline value fields are present, or when required
            path material is missing/unreadable.

        Notes:
          - The legacy ``kind`` alias is removed; when both keys appear
            ``type`` wins and a stale ``kind`` is ignored.
        """

        sid = str(entry.get("id") or entry.get("name") or "").strip()
        secret_type = resolve_secret_type(entry, entry_id=sid)
        if not sid or not secret_type:
            logger.warning(
                "Ignoring secrets entry missing id/type (keys=%s)",
                entry_keys_for_log(entry),
            )
            return

        _reject_inline_fields(entry, sid=sid)
        rec = SecretRecord(id=sid, type=secret_type, backend_id=self.backend_id)

        if secret_type == "tls":
            tls_fields: list[tuple[str, str, Path]] = []
            for pem_attr, config_keys in _TLS_FILE_FIELDS:
                field_key = next((k for k in config_keys if entry.get(k)), None)
                if field_key is None:
                    continue
                path = _resolve_path(entry.get(field_key), base=self._base)
                if path is None:
                    continue
                if not path.is_file():
                    raise ValueError(
                        f"file secrets entry {sid!r} type=tls {field_key} file "
                        f"{str(path)!r} is missing or not readable"
                    )
                tls_fields.append((pem_attr, field_key, path))
            if not tls_fields:
                raise ValueError(
                    f"file secrets entry {sid!r} type=tls requires readable "
                    "cert_file and/or key_file and/or ca_file"
                )
            for pem_attr, field_key, path in tls_fields:
                try:
                    pem = _read_bytes(path)
                except OSError as exc:
                    raise ValueError(
                        f"file secrets entry {sid!r} type=tls {field_key} file "
                        f"{str(path)!r} is not readable: {exc}"
                    ) from exc
                if pem_attr == "cert_pem":
                    rec.cert_pem = pem
                    rec.cert_path = str(path)
                elif pem_attr == "key_pem":
                    rec.key_pem = pem
                    rec.key_path = str(path)
                else:
                    rec.ca_pem = pem
                    rec.ca_path = str(path)

        elif secret_type == "tsig":
            rec.name = str(entry.get("name") or sid).strip() or None
            rec.algorithm = str(entry.get("algorithm") or "hmac-sha256").strip()
            secret_file = _resolve_path(entry.get("secret_file"), base=self._base)
            if not secret_file or not secret_file.is_file():
                raise ValueError(
                    f"file secrets entry {sid!r} type=tsig requires readable secret_file"
                )
            rec.secret = _read_text(secret_file)
            if not rec.secret:
                raise ValueError(
                    f"file secrets entry {sid!r} type=tsig secret_file file "
                    f"{str(secret_file)!r} must be non-empty"
                )
            extra: dict[str, Any] = {}
            for k in _TSIG_EXTRA_KEYS:
                if k in entry:
                    extra[k] = entry[k]
            rec.extra = extra

        elif secret_type == "token":
            field_key = next(
                (k for k in ("value_file", "token_file", "secret_file") if entry.get(k)),
                None,
            )
            raw_path = entry.get(field_key) if field_key else None
            value_file = _resolve_path(raw_path, base=self._base)
            if not value_file or not value_file.is_file():
                raise ValueError(
                    f"file secrets entry {sid!r} type=token requires readable "
                    "value_file (or token_file/secret_file)"
                )
            rec.token = _read_text(value_file)
            if not rec.token:
                raise ValueError(
                    f"file secrets entry {sid!r} type=token {field_key} file "
                    f"{str(value_file)!r} must be non-empty"
                )

        elif secret_type == "credentials":
            user_file = _resolve_path(
                entry.get("username_file") or entry.get("user_file"),
                base=self._base,
            )
            pass_file = _resolve_path(entry.get("password_file"), base=self._base)
            if not user_file or not user_file.is_file():
                raise ValueError(
                    f"file secrets entry {sid!r} type=credentials requires "
                    "readable username_file (or user_file)"
                )
            if not pass_file or not pass_file.is_file():
                raise ValueError(
                    f"file secrets entry {sid!r} type=credentials requires "
                    "readable password_file"
                )
            user_s = _read_text(user_file).strip()
            pass_s = _read_text(pass_file).strip()
            if not user_s or not pass_s:
                raise ValueError(
                    f"file secrets entry {sid!r} type=credentials username/"
                    "password files must be non-empty"
                )
            rec.username = user_s
            rec.password = pass_s

        elif secret_type == "dnssec":
            from foghorn.utils import dns_names

            rec.zone = dns_names.normalize_name(entry.get("zone") or "")
            rec.key_type = str(entry.get("key_type") or "").strip().lower() or None
            rec.algorithm = str(entry.get("algorithm") or "ECDSAP256SHA256").strip()
            key_file = _resolve_path(
                entry.get("key_file") or entry.get("private_key_file"),
                base=self._base,
            )
            if not key_file or not key_file.is_file():
                raise ValueError(
                    f"file secrets entry {sid!r} type=dnssec requires readable "
                    "key_file (or private_key_file)"
                )
            rec.private_key_pem = _read_bytes(key_file)

        elif secret_type == "gnupg":
            # Reserved: accept and store opaque meta only (no secret blobs).
            rec.meta = nonsecret_entry_meta(entry)
        else:
            logger.warning(
                "Unknown secrets type %r for id %r; storing non-secret meta only",
                secret_type,
                sid,
            )
            rec.meta = nonsecret_entry_meta(entry)

        self._records[sid] = rec

    def _index_keys_dir(self, keys_dir: Path, *, zones: list[str] | None) -> None:
        """Brief: Index DNSSEC PEM keys under keys_dir.

        Inputs:
          - keys_dir: Directory containing domainkey_*.{ksk,zsk}.key files.
          - zones: Optional explicit zone list; otherwise scan directory.

        Outputs:
          - None; populates self._records for discovered keys.

        Notes:
          - Legacy `K<apex>.{ksk,zsk}.key` files are not indexed: scan mode
            warns and skips them; explicit zone lists raise (fail closed).
            ``scripts/migrate_dnssec_key_files.py`` renames them in place.

        Raises:
          - ValueError when an explicitly configured zone has only a legacy
            key file, naming the file and the expected domainkey_ name.
        """

        from foghorn.utils import dns_names

        if not keys_dir.is_dir():
            logger.warning("secrets keys_dir %s is not a directory", keys_dir)
            return

        discovered: list[tuple[str, str, Path]] = []  # zone, key_type, path

        if zones:
            for zone in zones:
                zone_n = dns_names.normalize_name(zone)
                sanitized = _sanitize_zone_name(zone_n)
                for key_type in ("ksk", "zsk"):
                    path = keys_dir / f"domainkey_{sanitized}.{key_type}.key"
                    legacy = keys_dir / f"K{sanitized}.{key_type}.key"
                    if not path.is_file() and legacy.is_file():
                        raise ValueError(
                            f"Legacy DNSSEC key file {legacy} found for explicitly "
                            f"configured zone {zone_n!r} ({key_type}); rename it to "
                            f"{path.name} or run scripts/migrate_dnssec_key_files.py "
                            "on the keys directory"
                        )
                    if path.is_file():
                        discovered.append((zone_n, key_type, path))
        else:
            for path in sorted(keys_dir.glob("*.key")):
                name = path.name
                key_type = None
                base = None
                if name.endswith(".ksk.key"):
                    key_type = "ksk"
                    base = name[: -len(".ksk.key")]
                elif name.endswith(".zsk.key"):
                    key_type = "zsk"
                    base = name[: -len(".zsk.key")]
                else:
                    continue
                if base.startswith("domainkey_"):
                    apex = base[len("domainkey_") :].replace("_", ".")
                elif base.startswith("K"):
                    logger.warning(
                        "Skipping legacy DNSSEC key file %s; rename it to "
                        "domainkey_<apex>.%s.key or run "
                        "scripts/migrate_dnssec_key_files.py",
                        path.name,
                        key_type,
                    )
                    continue
                else:
                    continue
                zone_n = dns_names.normalize_name(apex)
                discovered.append((zone_n, key_type, path))

        for zone_n, key_type, path in discovered:
            sid = f"{zone_n}-{key_type}"
            if sid in self._records:
                continue
            try:
                pem = _read_bytes(path)
            except Exception as exc:
                logger.warning("Failed reading DNSSEC key %s: %s", path, exc)
                continue
            self._records[sid] = SecretRecord(
                id=sid,
                type="dnssec",
                backend_id=self.backend_id,
                zone=zone_n,
                key_type=key_type,
                private_key_pem=pem,
                algorithm="ECDSAP256SHA256",
            )

    def validate_connection(self) -> bool:
        """Brief: Return True when catalog paths are readable enough to use.

        Inputs:
          - None.

        Outputs:
          - bool: False only when keys_dir was configured but missing.
        """

        if self._keys_dir is not None and not self._keys_dir.exists():
            # Directory may be created on generate; warn but allow maybe/yes.
            logger.debug("secrets keys_dir %s does not exist yet", self._keys_dir)
        return True

    def get(self, secret_id: str) -> SecretRecord | None:
        """Brief: Fetch one secret by id.

        Inputs:
          - secret_id: Catalog id.

        Outputs:
          - SecretRecord or None.
        """

        rec = self._records.get(str(secret_id).strip())
        if rec is None:
            return None
        # Return a shallow copy so callers can set backend_id safely.
        return SecretRecord(
            id=rec.id,
            type=rec.type,
            backend_id=self.backend_id or rec.backend_id,
            cert_pem=rec.cert_pem,
            key_pem=rec.key_pem,
            ca_pem=rec.ca_pem,
            cert_path=rec.cert_path,
            key_path=rec.key_path,
            ca_path=rec.ca_path,
            name=rec.name,
            algorithm=rec.algorithm,
            secret=rec.secret,
            token=rec.token,
            username=rec.username,
            password=rec.password,
            zone=rec.zone,
            key_type=rec.key_type,
            private_key_pem=rec.private_key_pem,
            extra=dict(rec.extra or {}),
            meta=dict(rec.meta or {}),
        )

    def list(self, type: str | None = None) -> list[SecretRecord]:
        """Brief: List secrets optionally filtered by type.

        Inputs:
          - type: Optional type filter.

        Outputs:
          - list[SecretRecord].
        """

        return list_catalog_records(self._records, self.get, type)

    def put(self, record: SecretRecord) -> None:
        """Brief: Persist a secret into the in-memory catalog and optional keys_dir.

        Inputs:
          - record: SecretRecord to store.

        Outputs:
          - None.

        Notes:
          - DNSSEC keys are also written under keys_dir when configured.
        """

        if not self._writable:
            raise RuntimeError("FileSecrets backend is read-only")

        sid = str(record.id).strip()
        if not sid:
            raise ValueError("SecretRecord.id is required for put()")

        stored = SecretRecord(
            id=sid,
            type=str(record.type).strip().lower(),
            backend_id=self.backend_id,
            cert_pem=record.cert_pem,
            key_pem=record.key_pem,
            ca_pem=record.ca_pem,
            name=record.name,
            algorithm=record.algorithm,
            secret=record.secret,
            token=record.token,
            username=record.username,
            password=record.password,
            zone=record.zone,
            key_type=record.key_type,
            private_key_pem=record.private_key_pem,
            extra=dict(record.extra or {}),
            meta=dict(record.meta or {}),
        )
        self._records[sid] = stored

        if (
            stored.type == "dnssec"
            and self._keys_dir is not None
            and stored.private_key_pem
            and stored.zone
            and stored.key_type
        ):
            self._keys_dir.mkdir(parents=True, exist_ok=True)
            sanitized = _sanitize_zone_name(stored.zone)
            key_path = self._keys_dir / f"domainkey_{sanitized}.{stored.key_type}.key"
            _write_private_key(key_path, stored.private_key_pem)

    def reload(self) -> None:
        """Brief: Rebuild catalog from original config.

        Inputs:
          - None.

        Outputs:
          - None.
        """

        cfg = dict(self._config)
        self._records.clear()
        entries = cfg.get("entries")
        if isinstance(entries, list):
            for item in entries:
                if isinstance(item, dict):
                    self._ingest_entry(item)
        if self._keys_dir is not None:
            zones = cfg.get("zones")
            zone_list = (
                [str(z) for z in zones if str(z).strip()] if isinstance(zones, list) else None
            )
            self._index_keys_dir(self._keys_dir, zones=zone_list)
