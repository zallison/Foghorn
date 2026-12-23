"""Tests for the admin token handoff file helpers.

Inputs:
  - tmp_path, monkeypatch fixtures.

Outputs:
  - Assertions covering path resolution, private write and removal.
"""

from __future__ import annotations

import os
from pathlib import Path

import foghorn.utils.token_handoff as handoff


def test_resolve_token_file_path_env_override(tmp_path, monkeypatch):
    """Brief: FOGHORN_TOKEN_FILE wins and is made absolute."""

    monkeypatch.setenv("FOGHORN_TOKEN_FILE", "relative-token-file")
    resolved = handoff.resolve_token_file_path("some/config.yaml")
    assert resolved == os.path.abspath("relative-token-file")
    # Env override ignores the config suffix entirely.
    assert "some" not in resolved


def test_resolve_token_file_path_env_override_absolutizes_input(tmp_path, monkeypatch):
    """Brief: An absolute env override is returned unchanged."""

    env_path = str(tmp_path / "tok")
    monkeypatch.setenv("FOGHORN_TOKEN_FILE", env_path)
    assert handoff.resolve_token_file_path() == env_path


def test_resolve_token_file_path_default_locations(monkeypatch):
    """Brief: Without the env override the path lands in /run/user or /tmp."""

    monkeypatch.delenv("FOGHORN_TOKEN_FILE", raising=False)
    # Force the /tmp fallback deterministically.
    monkeypatch.setattr(os.path, "isdir", lambda p: False)
    resolved = handoff.resolve_token_file_path()
    assert resolved.startswith("/tmp/")
    assert resolved.endswith(".token")
    assert Path(resolved).name.startswith("foghorn")


def test_resolve_token_file_path_suffixes(monkeypatch):
    """Brief: Config basename produces a per-instance suffix like the PID file."""

    monkeypatch.delenv("FOGHORN_TOKEN_FILE", raising=False)
    monkeypatch.setattr(os.path, "isdir", lambda p: False)

    default = handoff.resolve_token_file_path("config.yaml")
    assert Path(default).name == "foghorn.token"

    prod = handoff.resolve_token_file_path("/etc/foghorn/prod.yaml")
    assert Path(prod).name == "foghorn-prod.yaml.token"

    spaced = handoff.resolve_token_file_path("my config.yaml")
    assert Path(spaced).name == "foghorn-my_config.yaml.token"

    none = handoff.resolve_token_file_path(None)
    assert Path(none).name == "foghorn.token"


def test_write_token_file_contents_and_mode(tmp_path):
    """Brief: write_token_file stores the token with owner-only permissions."""

    target = tmp_path / "nested" / "foghorn.token"
    handoff.write_token_file(str(target), "secret-token-value")
    assert target.is_file()
    assert target.read_text(encoding="utf-8") == "secret-token-value"
    assert os.stat(target).st_mode & 0o777 == 0o600
    # No leftover temp files in the directory.
    assert [p.name for p in target.parent.iterdir()] == ["foghorn.token"]


def test_write_token_file_replaces_existing(tmp_path):
    """Brief: A second write atomically replaces the previous token."""

    target = tmp_path / "foghorn.token"
    handoff.write_token_file(str(target), "first")
    handoff.write_token_file(str(target), "second")
    assert target.read_text(encoding="utf-8") == "second"
    assert os.stat(target).st_mode & 0o777 == 0o600


def test_remove_token_file_idempotent(tmp_path):
    """Brief: remove_token_file deletes when present and is quiet when absent."""

    target = tmp_path / "foghorn.token"
    target.write_text("tok", encoding="utf-8")
    handoff.remove_token_file(str(target))
    assert not target.exists()
    # Second removal is a no-op, not an error.
    handoff.remove_token_file(str(target))
    assert not target.exists()


def test_caller_owns_token_file_true_for_own_file(tmp_path, monkeypatch):
    """Brief: The owner gate passes when the file belongs to the caller.

    Inputs:
      - Token file created by the test process; geteuid pinned to its owner.

    Outputs:
      - None; asserts True.
    """

    target = tmp_path / "foghorn.token"
    target.write_text("tok", encoding="utf-8")
    monkeypatch.setattr(os, "geteuid", lambda: os.stat(target).st_uid)
    assert handoff.caller_owns_token_file(str(target)) is True


def test_caller_owns_token_file_refuses_foreign_owner(tmp_path, monkeypatch):
    """Brief: The owner gate fails closed for a file owned by another uid.

    Inputs:
      - Token file owned by the test user; geteuid reports a different uid.

    Outputs:
      - None; asserts False so a non-owner cannot read the admin token.
    """

    target = tmp_path / "foghorn.token"
    target.write_text("tok", encoding="utf-8")
    owner_uid = os.stat(target).st_uid
    monkeypatch.setattr(os, "geteuid", lambda: owner_uid + 1)
    assert handoff.caller_owns_token_file(str(target)) is False


def test_caller_owns_token_file_missing_file(tmp_path):
    """Brief: A missing token file is refused (fail closed)."""

    assert handoff.caller_owns_token_file(str(tmp_path / "absent.token")) is False


def test_caller_owns_token_file_stat_error(tmp_path, monkeypatch):
    """Brief: Unreadable metadata is refused rather than trusted."""

    target = tmp_path / "foghorn.token"
    target.write_text("tok", encoding="utf-8")

    def _boom(_path):
        raise OSError("stat denied")

    monkeypatch.setattr(os, "stat", _boom)
    assert handoff.caller_owns_token_file(str(target)) is False
