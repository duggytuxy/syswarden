"""Verify a private review of historical migration records on Linux.

The protected caller selects the current dedicated reviewer key pin, revocations
and clock independently of the records. The seal grants no installation,
publication or release authority.
"""

from __future__ import annotations

from contextlib import ExitStack
import fcntl
import hashlib
import json
import os
import re
import subprocess


SCHEMA = "syswarden.migration-review-seal.v1"
DOMAIN = SCHEMA.encode("ascii") + b"\0"
MAX_DOCUMENT_BYTES = 1024
SIGNATURE_BYTES = 64
KEY_BYTES = 44
# Exact DER SubjectPublicKeyInfo header for Ed25519 with absent parameters.
_ED25519 = bytes.fromhex("302a300506032b6570032100")


def _pin(value: str) -> bool:
    return type(value) is str and value != "0" * 64 and bool(re.fullmatch(r"[0-9a-f]{64}", value))


def _verify_signature(document: bytes, signature: bytes, key: bytes) -> None:
    # OpenSSL requires a seekable input for one-shot Ed25519 verification.
    # Hand off immutable private bytes without reopening any evidence paths.
    with ExitStack() as stack:
        descriptors = []
        for raw in (document, signature, key):
            fd = os.memfd_create("migration-review", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
            stack.callback(os.close, fd)
            if os.write(fd, raw) != len(raw):
                raise ValueError("incomplete verification input")
            fcntl.fcntl(fd, fcntl.F_ADD_SEALS,
                        fcntl.F_SEAL_WRITE | fcntl.F_SEAL_GROW | fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_SEAL)
            descriptors.append(fd)
        message, proof, public = (f"/proc/self/fd/{fd}" for fd in descriptors)
        subprocess.run(
            ["/usr/bin/openssl", "pkeyutl", "-verify", "-rawin", "-pubin", "-keyform", "DER",
             "-inkey", public, "-sigfile", proof, "-in", message],
            env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"}, pass_fds=descriptors,
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            check=True, timeout=5,
        )


def verify_seal(document: bytes, signature: bytes, key: bytes, *,
                evidence_sha256: str, binding_sha256: str, channel_sha256: str, commit: str,
                trusted_key_sha256: str, latest_ms: int, now_ms: int,
                revoked_key_sha256: tuple[str, ...] = ()) -> int:
    """Return the exclusive expiry in Unix milliseconds for a final clock check."""
    if (type(document) is not bytes or not 0 < len(document) <= MAX_DOCUMENT_BYTES
            or type(signature) is not bytes or len(signature) != SIGNATURE_BYTES
            or type(key) is not bytes or len(key) != KEY_BYTES or not key.startswith(_ED25519)):
        raise ValueError("invalid review seal encoding")
    if (not all(map(_pin, (evidence_sha256, binding_sha256, channel_sha256, trusted_key_sha256)))
            or type(commit) is not str or not re.fullmatch(r"[0-9a-f]{40}", commit) or commit == "0" * 40
            or type(revoked_key_sha256) is not tuple or not all(map(_pin, revoked_key_sha256))
            or trusted_key_sha256 in revoked_key_sha256
            or hashlib.sha256(key).hexdigest() != trusted_key_sha256):
        raise ValueError("invalid review seal trust or context")

    try:
        record = json.loads(document.decode("ascii"))
        reviewed = record["reviewed_unix_ms"]
        expires = record["expires_unix_ms"]
    except (ValueError, KeyError, TypeError, RecursionError):
        raise ValueError("invalid review seal document") from None
    if (any(type(value) is not int for value in (latest_ms, reviewed, now_ms, expires))
            or not 0 < latest_ms < reviewed <= now_ms < expires <= 253402300799999
            or expires - reviewed > 86400000):
        raise ValueError("invalid review seal validity interval")

    # Exact reconstruction rejects duplicate fields and alternate encodings.
    expected = {
        "schema": SCHEMA, "scope": "historical-comparison-only",
        "evidence_sha256": evidence_sha256, "binding_sha256": binding_sha256,
        "channel_sha256": channel_sha256, "commit": commit,
        "reviewer_key_sha256": trusted_key_sha256, "latest_observed_unix_ms": latest_ms,
        "reviewed_unix_ms": reviewed, "expires_unix_ms": expires,
    }
    if document != json.dumps(expected, sort_keys=True, separators=(",", ":")).encode("ascii"):
        raise ValueError("unmatched or noncanonical review seal")
    try:
        _verify_signature(DOMAIN + document, signature, key)
    except (OSError, subprocess.SubprocessError):
        raise ValueError("review seal verification failed") from None
    return expires
