#!/usr/bin/env python3
"""Brief: Rename legacy DNSSEC key files to the domainkey_ layout.

Idempotent one-shot migration for key directories written by older foghorn
releases, which saved keys as `K<apex>.<key_type>.key`. Current releases only
load `domainkey_<apex>.<key_type>.key` and raise a ValueError when a zone has
only the legacy file (explicit zones) or skip it with a warning (keys_dir
scan). This script renames each legacy file — and its companion
`.meta.json` when present — in place. When the new-style file already exists
the legacy file is left untouched (reported as a skipped conflict) so existing
keys are never overwritten. Run with foghorn stopped; restart afterwards so
keys are re-indexed.

Usage:
    scripts/migrate_dnssec_key_files.py --dry-run path/to/keys
    scripts/migrate_dnssec_key_files.py path/to/keys
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

# Legacy file suffixes understood by the migration, including the companion
# metadata files save_key writes next to each key.
MIGRATABLE_SUFFIXES = (
    ".ksk.key",
    ".zsk.key",
    ".ksk.meta.json",
    ".zsk.meta.json",
)


def _legacy_pairs(keys_dir: Path) -> list[tuple[Path, Path]]:
    """Brief: Pair each legacy K<apex> file with its domainkey_ target path.

    Inputs:
      - keys_dir: Directory to scan.

    Outputs:
      - List of (legacy_path, target_path) pairs, sorted by legacy filename.
    """

    pairs: list[tuple[Path, Path]] = []
    for path in sorted(keys_dir.iterdir()):
        if not path.is_file() or not path.name.startswith("K"):
            continue
        suffix = next((s for s in MIGRATABLE_SUFFIXES if path.name.endswith(s)), None)
        if suffix is None:
            continue
        base = path.name[: -len(suffix)]  # K<apex>
        pairs.append((path, path.with_name(f"domainkey_{base[1:]}{suffix}")))
    return pairs


def migrate(keys_dir: str, *, dry_run: bool = False) -> int:
    """Brief: Rename legacy DNSSEC key files under keys_dir.

    Inputs:
      - keys_dir: Directory containing K<apex> key/meta files.
      - dry_run: When True, report what would change without modifying.

    Outputs:
      - Exit code: 0 on success/already-migrated/dry-run report, 1 on error.
    """

    keys_path = Path(keys_dir).expanduser()
    if not keys_path.is_dir():
        print(f"error: no such directory: {keys_path}", file=sys.stderr)
        return 1

    pairs = _legacy_pairs(keys_path)
    if not pairs:
        print(f"OK: no legacy DNSSEC key files in {keys_path}")
        return 0

    renamed = 0
    conflicts = 0
    for legacy, target in pairs:
        if target.exists():
            conflicts += 1
            print(
                f"skip: {legacy.name} (target {target.name} already exists; "
                "legacy file left in place)"
            )
            continue
        if dry_run:
            print(f"would rename: {legacy.name} -> {target.name}")
            continue
        legacy.rename(target)
        renamed += 1
        print(f"renamed: {legacy.name} -> {target.name}")

    print(f"Done: {renamed} renamed, {conflicts} conflict(s), dry_run={dry_run}")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Rename legacy DNSSEC key files (K<apex>.<key_type>.key) to the "
            "domainkey_<apex>.<key_type>.key layout (idempotent; run with "
            "foghorn stopped)."
        )
    )
    parser.add_argument("keys_dir", help="directory containing DNSSEC key files")
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="report what would change without modifying files",
    )
    args = parser.parse_args()
    return migrate(args.keys_dir, dry_run=bool(args.dry_run))


if __name__ == "__main__":
    raise SystemExit(main())
