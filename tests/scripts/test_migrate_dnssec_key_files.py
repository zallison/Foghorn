"""Brief: Tests for scripts/migrate_dnssec_key_files.py.

Inputs:
  - None

Outputs:
  - None
"""

from __future__ import annotations

import importlib.util
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[2]
_SCRIPT = _REPO_ROOT / "scripts" / "migrate_dnssec_key_files.py"


def _load_script_module():
    """Brief: Load the migration script as a module.

    Inputs:
      - None

    Outputs:
      - Loaded module object exposing migrate().
    """

    spec = importlib.util.spec_from_file_location("migrate_dnssec_key_files", _SCRIPT)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _write(path: Path, payload: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(payload)


def test_dry_run_reports_without_renaming(tmp_path, capsys) -> None:
    """Brief: --dry-run reports planned renames and leaves files untouched.

    Inputs:
      - keys_dir with a legacy KSK and a non-migratable file.

    Outputs:
      - None; exit 0, both files still present, 'would rename' reported.
    """

    mod = _load_script_module()
    keys = tmp_path / "keys"
    _write(keys / "Kexample_com.ksk.key", b"LEGACY-KSK")
    _write(keys / "Kexample_com.ksk.meta.json", b'{"alg": "ECDSAP256SHA256"}')
    _write(keys / "notes.txt.key", b"NO")

    code = mod.migrate(str(keys), dry_run=True)
    out = capsys.readouterr().out
    assert code == 0
    assert "would rename: Kexample_com.ksk.key -> domainkey_example_com.ksk.key" in out
    assert (keys / "Kexample_com.ksk.key").is_file()
    assert (keys / "Kexample_com.ksk.meta.json").is_file()
    assert not (keys / "domainkey_example_com.ksk.key").exists()
    # Non-migratable names are never reported.
    assert "notes.txt.key" not in out


def test_renames_legacy_keys_and_is_idempotent(tmp_path, capsys) -> None:
    """Brief: A run renames legacy keys in place; a second run is a no-op.

    Inputs:
      - keys_dir with legacy KSK/ZSK files and one companion meta file.

    Outputs:
      - None; first run renames all three, second reports nothing legacy.
    """

    mod = _load_script_module()
    keys = tmp_path / "keys"
    _write(keys / "Kexample_com.ksk.key", b"LEGACY-KSK")
    _write(keys / "Kexample_com.zsk.key", b"LEGACY-ZSK")
    _write(keys / "Kexample_com.ksk.meta.json", b"{}")

    code = mod.migrate(str(keys))
    out = capsys.readouterr().out
    assert code == 0
    assert "renamed: Kexample_com.ksk.key -> domainkey_example_com.ksk.key" in out
    assert "renamed: Kexample_com.zsk.key -> domainkey_example_com.zsk.key" in out
    assert (keys / "domainkey_example_com.ksk.key").read_bytes() == b"LEGACY-KSK"
    assert (keys / "domainkey_example_com.zsk.key").read_bytes() == b"LEGACY-ZSK"
    assert (keys / "domainkey_example_com.ksk.meta.json").is_file()
    assert not (keys / "Kexample_com.ksk.key").exists()

    # Idempotent: a second run finds nothing to do.
    code = mod.migrate(str(keys))
    out = capsys.readouterr().out
    assert code == 0
    assert "no legacy DNSSEC key files" in out


def test_conflict_keeps_existing_target(tmp_path, capsys) -> None:
    """Brief: A legacy file whose target exists is skipped, not overwritten.

    Inputs:
      - keys_dir with both Kexample_com.ksk.key (LEGACY) and the new-style
        domainkey_example_com.ksk.key (PRIMARY).

    Outputs:
      - None; PRIMARY content survives, legacy file remains, conflict reported.
    """

    mod = _load_script_module()
    keys = tmp_path / "keys"
    _write(keys / "Kexample_com.ksk.key", b"LEGACY-KSK")
    _write(keys / "domainkey_example_com.ksk.key", b"PRIMARY-KSK")

    code = mod.migrate(str(keys))
    out = capsys.readouterr().out
    assert code == 0
    assert "skip: Kexample_com.ksk.key" in out
    assert (keys / "domainkey_example_com.ksk.key").read_bytes() == b"PRIMARY-KSK"
    assert (keys / "Kexample_com.ksk.key").is_file()


def test_missing_keys_dir_errors(tmp_path, capsys) -> None:
    """Brief: A missing keys directory exits 1 with an error message.

    Inputs:
      - Path that does not exist.

    Outputs:
      - None; exit 1, stderr names the path.
    """

    mod = _load_script_module()
    missing = tmp_path / "nope"
    code = mod.migrate(str(missing))
    err = capsys.readouterr().err
    assert code == 1
    assert "no such directory" in err
    assert str(missing) in err
