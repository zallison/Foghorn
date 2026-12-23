"""Tests for FileSecrets atomic key writes (audit #11) and fail-closed
secret-content checks (audit #48).

Inputs:
  - None (tmp_path filesystem fixtures; no network).

Outputs:
  - None; assertions cover atomic 0600 key writes, temp-file cleanup on
    failure, and non-empty secret/token file enforcement.
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from foghorn.plugins.secrets.base import SecretRecord
from foghorn.plugins.secrets.file import FileSecrets


def _write(path: Path, content: str | bytes) -> Path:
    """Brief: Write text or bytes to a file, creating parents.

    Inputs:
      - path: Destination file path.
      - content: str or bytes payload.

    Outputs:
      - The same path for chaining.
    """

    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(content if isinstance(content, bytes) else content.encode())
    return path


def _dnssec_record(zone: str) -> SecretRecord:
    """Brief: Build a complete dnssec SecretRecord for put() tests.

    Inputs:
      - zone: Zone apex text.

    Outputs:
      - SecretRecord with a KSK private key PEM.
    """

    return SecretRecord(
        id=f"{zone}-ksk",
        type="dnssec",
        zone=zone,
        key_type="ksk",
        private_key_pem=b"KEYPEM",
    )


def test_file_put_dnssec_atomic_write_leaves_no_temp_files(tmp_path):
    """Brief: put() atomically renames into place leaving no temp residue (#11).

    Inputs:
      - Store with a fresh keys_dir; one dnssec put().

    Outputs:
      - Asserts only the final domainkey file exists, at 0600 with PEM bytes.
    """

    keys = tmp_path / "keys"
    store = FileSecrets(keys_dir=str(keys))
    store.put(_dnssec_record("a.org"))
    written = keys / "domainkey_a_org.ksk.key"
    assert sorted(p.name for p in keys.iterdir()) == ["domainkey_a_org.ksk.key"]
    assert written.read_bytes() == b"KEYPEM"
    assert written.stat().st_mode & 0o777 == 0o600


def test_file_put_dnssec_replace_failure_leaves_no_partial_key(tmp_path, monkeypatch):
    """Brief: A failed rename leaves neither a key file nor a temp file (#11).

    Inputs:
      - os.replace patched to raise; put() with a dnssec record.

    Outputs:
      - Asserts put() raises and the keys_dir is left empty.
    """

    keys = tmp_path / "keys"
    keys.mkdir()
    store = FileSecrets(keys_dir=str(keys))

    def _boom(src: str, dst: str) -> None:
        raise OSError("rename denied")

    monkeypatch.setattr(os, "replace", _boom)
    with pytest.raises(OSError, match="rename denied"):
        store.put(_dnssec_record("b.org"))
    assert list(keys.iterdir()) == []


def test_file_put_dnssec_chmod_failure_raises_and_cleans_temp(tmp_path, monkeypatch):
    """Brief: chmod failure is fatal and no temp file is left behind (#11).

    Inputs:
      - os.chmod patched to raise (mkstemp-level failure); put() with dnssec.

    Outputs:
      - Asserts put() raises and the keys_dir holds no files at all.
    """

    keys = tmp_path / "keys"
    keys.mkdir()
    store = FileSecrets(keys_dir=str(keys))

    def _boom(path: str, mode: int) -> None:
        raise OSError("chmod denied")

    monkeypatch.setattr(os, "chmod", _boom)
    with pytest.raises(OSError):
        store.put(_dnssec_record("c.org"))
    assert list(keys.iterdir()) == []


def test_file_tsig_secret_file_empty_or_whitespace_raises(tmp_path):
    """Brief: tsig secret_file with empty/whitespace content fails closed (#48).

    Inputs:
      - tsig entries whose secret_file is empty or whitespace-only.

    Outputs:
      - Asserts ValueError naming the entry id and secret_file field.
    """

    empty = _write(tmp_path / "empty", b"")
    ws = _write(tmp_path / "ws", b"   \n\t  ")
    for secret_path in (empty, ws):
        with pytest.raises(ValueError, match=r"entry 'ts' type=tsig secret_file"):
            FileSecrets(entries=[{"id": "ts", "type": "tsig", "secret_file": str(secret_path)}])


def test_file_token_alias_fields_empty_content_raise(tmp_path):
    """Brief: token_file/secret_file aliases enforce non-empty content (#48).

    Inputs:
      - Token entries using token_file or secret_file with empty content.

    Outputs:
      - Asserts ValueError naming the entry id and the offending field key.
    """

    empty = _write(tmp_path / "empty", b"")
    for field in ("token_file", "secret_file"):
        with pytest.raises(ValueError, match=rf"entry 'tk' type=token {field}"):
            FileSecrets(entries=[{"id": "tk", "type": "token", field: str(empty)}])


def test_file_token_value_file_whitespace_only_raises(tmp_path):
    """Brief: Whitespace-only token content is stripped and fails closed (#48).

    Inputs:
      - Token entry whose value_file contains only whitespace.

    Outputs:
      - Asserts ValueError naming the entry id and value_file field.
    """

    ws = _write(tmp_path / "ws", b" \n\t ")
    with pytest.raises(ValueError, match=r"entry 'tk' type=token value_file"):
        FileSecrets(entries=[{"id": "tk", "type": "token", "value_file": str(ws)}])


def test_file_tsig_and_token_non_empty_content_accepted(tmp_path):
    """Brief: Non-empty tsig secret_file and token files still load (happy path).

    Inputs:
      - tsig and token entries with real file contents.

    Outputs:
      - Asserts records carry the stripped secret/token values.
    """

    sec = _write(tmp_path / "sec", b"tsig-secret\n")
    tok = _write(tmp_path / "tok", b"token-value\n")
    store = FileSecrets(
        entries=[
            {"id": "ts", "type": "tsig", "secret_file": str(sec)},
            {"id": "tk", "type": "token", "value_file": str(tok)},
        ]
    )
    assert store.get("ts").secret == "tsig-secret"
    assert store.get("tk").token == "token-value"


def test_file_legacy_kind_entry_rejected(tmp_path):
    """Brief: kind-only entries raise; type wins over a stale kind key.

    Inputs:
      - A kind-only entry and a kind+type entry sharing a valid token file.

    Outputs:
      - kind-only construction raises ValueError naming the legacy key;
        the kind+type entry loads with the type from the type key.
    """

    tok = _write(tmp_path / "tok", b"token-value\n")
    with pytest.raises(ValueError, match="legacy 'kind'"):
        FileSecrets(entries=[{"id": "a", "kind": "token", "value_file": str(tok)}])

    store = FileSecrets(
        entries=[{"id": "b", "kind": "gnupg", "type": "token", "value_file": str(tok)}]
    )
    assert store.get("b").type == "token"
