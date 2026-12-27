"""Shared private record and reviewer checks for offline migration comparisons.

Keep the private root open until recheck completes. All names are fixed by
the calling profile. A verified seal authorizes no runtime operation.
"""

from __future__ import annotations

import base64
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import stat

if __package__:
    from . import v5_delivery_review as delivery
    from . import v5_migration_seal as seal
    from . import v5_package_payload as files
else:
    import v5_delivery_review as delivery
    import v5_migration_seal as seal
    import v5_package_payload as files


MAX_RECORDS = 192
MAX_IMAGE_BYTES = 64 << 30


def _private_file(directory, device, name):
    info = os.stat(name, dir_fd=directory, follow_symlinks=False)
    if (info.st_dev != device or info.st_uid != os.geteuid()
            or not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
            or stat.S_IMODE(info.st_mode) not in (0o400, 0o600)):
        raise ValueError("unsafe private record")
    return info


@contextmanager
def observe_image(path: Path, pin: str):
    """Hash a separate private backup as opaque bytes. Never mount or unpack it."""
    if not isinstance(path, Path) or not path.is_absolute():
        raise ValueError("absolute recovery image path required")
    expected = delivery._require_pin(pin)
    with files._private_root(path.parent) as (directory, root):
        before = _private_file(directory, root.st_dev, path.name)
        remaining = before.st_size
        if not 0 < remaining <= MAX_IMAGE_BYTES:
            raise ValueError("invalid recovery image size")
        with files._opened(directory, path.name, before) as fd:
            digest = hashlib.sha256()
            while remaining:
                block = os.read(fd, min(remaining, 1 << 20))
                if not block:
                    raise ValueError("truncated recovery image")
                digest.update(block)
                remaining -= len(block)
            if os.read(fd, 1) or digest.hexdigest() != expected:
                raise ValueError("recovery image differs from the baseline")
            yield
            if files._stamp(_private_file(directory, root.st_dev, path.name)) != files._stamp(before):
                raise ValueError("recovery image changed during review")


class Records:
    """Pin each private record on its first read, then recheck the complete set."""

    def __init__(self, directory: int):
        self._directory = directory
        self._device = os.fstat(directory).st_dev
        self._seen = {}

    def _stat(self, name):
        return _private_file(self._directory, self._device, name)

    def read(self, name: str, limit: int, pin: str | None = None) -> bytes:
        if (not name or name in (".", "..") or "/" in name or name in self._seen
                or len(self._seen) >= MAX_RECORDS):
            raise ValueError("invalid private inventory")
        before = self._stat(name)
        if not 0 < before.st_size <= limit:
            raise ValueError("invalid record length")
        with files._opened(self._directory, name, before) as fd:
            with os.fdopen(fd, "rb", closefd=False) as stream:
                raw = stream.read(before.st_size + 1)
            if len(raw) != before.st_size:
                raise ValueError("record changed during capture")
            if pin is not None:
                delivery._match(raw, pin)
        self._seen[name] = files._stamp(before)
        return raw

    def claim_files(self, seen: set[tuple[int, int]]) -> None:
        """A single-file bind mount can alias another observation despite a link count of one."""
        for stamp in self._seen.values():
            if stamp[:2] in seen:
                raise ValueError("each observation needs a separate file")
            seen.add(stamp[:2])

    def require_separate_copy(self, originals: Records) -> None:
        """Reject aliases of any retained original or any other file in the copy."""
        self.claim_files({stamp[:2] for stamp in originals._seen.values()})

    def recheck(self) -> None:
        remaining = self._seen.copy()
        with os.scandir(self._directory) as entries:
            for entry in entries:
                if remaining.pop(entry.name, None) != files._stamp(self._stat(entry.name)):
                    raise ValueError("changed or unexpected record")
        if remaining:
            raise ValueError("missing private records")


def _separate_reviewer(repository, commit, key):
    # Reject reuse even if this updater key did not sign the current manifest.
    raw = delivery._committed(repository, commit, delivery.ROOTS)
    roots = delivery.gate.decode_json(raw, "updater roots")
    keys = roots["keys"]
    if type(keys) is not list or not keys:
        raise ValueError("unavailable updater identity")
    for item in keys:
        public = base64.b64decode(item["public_key"], validate=True)
        if len(public) != 32 or public == key[-32:]:
            raise ValueError("reviewer key separation required")


def verify_review(records, campaign, *, repository, commit, binding_sha256, channel_sha256,
                  evidence_sha256, trusted_key_sha256, revoked_key_sha256, now_ms):
    """Check the detached signature, review context and independent key pin."""
    document = records.read("review-seal.json", seal.MAX_DOCUMENT_BYTES)
    signature = records.read("review-seal.sig", seal.SIGNATURE_BYTES)
    key = records.read("reviewer.der", seal.KEY_BYTES)
    expires = seal.verify_seal(
        document, signature, key, evidence_sha256=evidence_sha256, binding_sha256=binding_sha256,
        channel_sha256=channel_sha256, commit=commit, trusted_key_sha256=trusted_key_sha256,
        latest_ms=campaign["history"]["observations"][-1]["observed_unix_ms"],
        now_ms=now_ms, revoked_key_sha256=revoked_key_sha256,
    )
    _separate_reviewer(repository, commit, key)
    reserved = {evidence_sha256, binding_sha256, channel_sha256, trusted_key_sha256,
                delivery._require_pin(campaign["inventory_sha256"]),
                hashlib.sha256(document).hexdigest(), hashlib.sha256(signature).hexdigest()}
    if len(reserved) != 7:
        raise ValueError("ambiguous approval role")
    return json.loads(document)["reviewed_unix_ms"], expires, reserved
