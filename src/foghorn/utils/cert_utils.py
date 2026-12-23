"""Certificate subject decoding and TLS material description helpers.

Brief:
  Both the DoT transport and the admin webserver emit TLS warning logs that
  include the remote certificate subject and human-readable descriptions of
  the local certificate, key, and CA trust source. These helpers decode
  certificate subjects and describe TLS material for those log lines. They
  live in :mod:`foghorn.utils` so the transport layer can reuse them without
  importing the webserver package.

Inputs:
  - Decoded certificate subject tuples, DER/file certificate bytes, and local
    TLS file paths.

Outputs:
  - ``str | None`` subject strings and ``str`` descriptions for warning logs.
"""

from __future__ import annotations

import os
import ssl
import tempfile


def _format_subject(subject: object) -> str | None:
    """Format decoded certificate subject tuples into `key=value` components.

    Inputs:
      - subject: Subject object from decoded certificate metadata.

    Outputs:
      - str | None: Comma-separated subject string when available.
    """

    if not isinstance(subject, (list, tuple)):
        return None
    components: list[str] = []
    for rdn in subject:
        if not isinstance(rdn, (list, tuple)):
            continue
        for attribute in rdn:
            if (
                isinstance(attribute, (list, tuple))
                and len(attribute) >= 2
                and attribute[0]
            ):
                components.append(f"{attribute[0]}={attribute[1]}")
    return ", ".join(components) if components else None


def _decode_cert_subject_from_file(cert_file: str) -> str | None:
    """Decode a certificate file and return a formatted `Subject:` value.

    Inputs:
      - cert_file: Path to the certificate file.

    Outputs:
      - str | None: Formatted subject string, or None when unavailable.
    """

    try:
        decoder = getattr(getattr(ssl, "_ssl", None), "_test_decode_cert", None)
        if not callable(decoder):
            return None
        decoded = decoder(cert_file)
        if not isinstance(decoded, dict):
            return None
        return _format_subject(decoded.get("subject"))
    except Exception:
        return None


def _decode_cert_subject_from_der(der_cert: bytes) -> str | None:
    """Decode DER certificate bytes and return a formatted subject string.

    Inputs:
      - der_cert: DER-encoded certificate bytes.

    Outputs:
      - str | None: Formatted subject string, or None if decode fails.
    """

    tmp_path: str | None = None
    try:
        pem_text = ssl.DER_cert_to_PEM_cert(der_cert)
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", suffix=".pem", delete=False
        ) as tmp:
            tmp.write(pem_text)
            tmp_path = tmp.name
        return _decode_cert_subject_from_file(tmp_path)
    except Exception:
        return None
    finally:
        if tmp_path:
            try:
                os.remove(tmp_path)
            except OSError:
                pass


def _describe_cert_file(cert_file: str | None) -> str:
    """Describe local certificate file details including parsed subject if possible.

    Inputs:
      - cert_file: Optional certificate path.

    Outputs:
      - str: Human-readable description for warning logs.
    """

    if not cert_file:
        return "not configured"
    if not os.path.exists(cert_file):
        return f"path={cert_file!r} (missing)"
    if not os.path.isfile(cert_file):
        return f"path={cert_file!r} (not a regular file)"
    subject = _decode_cert_subject_from_file(cert_file)
    if subject:
        return f"path={cert_file!r}, Subject: {subject}"
    return f"path={cert_file!r}, Subject: unavailable"


def _describe_key_file(key_file: str | None) -> str:
    """Describe local key file details for warning logs.

    Inputs:
      - key_file: Optional private-key path.

    Outputs:
      - str: Human-readable key-file description.
    """

    if not key_file:
        return "not configured"
    if not os.path.exists(key_file):
        return f"path={key_file!r} (missing)"
    if not os.path.isfile(key_file):
        return f"path={key_file!r} (not a regular file)"
    return f"path={key_file!r}"


def _describe_ca_source(*, verify: bool | None, ca_file: str | None) -> str:
    """Describe which CA trust source was used for TLS verification.

    Inputs:
      - verify: Whether TLS verification is enabled.
      - ca_file: Optional custom CA bundle path.

    Outputs:
      - str: CA source description.
    """

    if verify is False:
        return "verification disabled (verify=False)"
    if ca_file:
        return f"file ({ca_file})"
    return "system trust store"