"""Tests for the legacy ``kind`` key removal on InlineSecrets entries.

Inputs:
  - None (in-memory entries; no filesystem).

Outputs:
  - None; assertions cover kind-only rejection and type precedence.
"""

from __future__ import annotations

import pytest

from foghorn.plugins.secrets.inline import InlineSecrets


def test_inline_legacy_kind_entry_rejected():
    """Brief: kind-only entries raise; type wins over a stale kind key.

    Inputs:
      - A kind-only entry and a kind+type entry, both inline tokens.

    Outputs:
      - kind-only construction raises ValueError naming the legacy key;
        the kind+type entry loads with the type from the type key.
    """

    with pytest.raises(ValueError, match="legacy 'kind'"):
        InlineSecrets(entries=[{"id": "a", "kind": "token", "token": "A"}])

    store = InlineSecrets(entries=[{"id": "b", "kind": "gnupg", "type": "token", "token": "B"}])
    assert store.get("b").type == "token"
