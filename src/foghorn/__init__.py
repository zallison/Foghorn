"""Foghorn package root.

Brief: Marks `foghorn` as a regular package so entry points like
`foghorn.main:main` work when installed from wheels/SDists.

Inputs:
  - None

Outputs:
  - None

Notes:
  - Installs a process-wide warnings filter for dnspython's DSA algorithm
    registration, which emits CryptographyDeprecationWarning on ``import
    dns.dnssec``. Foghorn does not use DNSSEC DSA; the noise is third-party
    only. It is installed at package import because ``dns.dnssec`` is loaded
    lazily from several submodules, so the package root is the only seam that
    reliably precedes every one of them.
"""

from __future__ import annotations

import warnings

from cryptography.utils import CryptographyDeprecationWarning

_DSA_DEPRECATION_FILTER_INSTALLED = False


def _suppress_dnspython_dsa_deprecation() -> None:
    """Brief: Ignore cryptography's DSA deprecation from dnspython imports.

    Inputs:
      - None.

    Outputs:
      - None. Idempotent process-wide warnings filter.

    Notes:
      - dnspython registers DNSSEC DSA (``dns.dnssecalgs.dsa``) at import time,
        which references ``cryptography`` DSA types and triggers
        CryptographyDeprecationWarning. Foghorn never signs or prefers DSA.
    """

    global _DSA_DEPRECATION_FILTER_INSTALLED
    if _DSA_DEPRECATION_FILTER_INSTALLED:
        return
    # Foghorn never uses DSA, so suppress the DSA-specific deprecation
    # message process-wide; other cryptography deprecations still surface.
    warnings.filterwarnings(
        "ignore",
        message=r".*DSA is deprecated.*",
        category=CryptographyDeprecationWarning,
    )
    _DSA_DEPRECATION_FILTER_INSTALLED = True


_suppress_dnspython_dsa_deprecation()
