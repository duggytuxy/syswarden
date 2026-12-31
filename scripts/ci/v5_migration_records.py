"""Shared private record and reviewer checks for offline migration comparisons.

Keep the private root open until recheck completes. All names are fixed by
the calling profile. A verified seal authorizes no runtime operation.
"""

from __future__ import annotations

import base64
from contextlib import ExitStack, contextmanager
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


def snapshot_stages(stack, path: Path, stages):
    """Keep only the requested private stage roots available during review."""
    root, _ = stack.enter_context(files._private_root(path))
    expected = set(stages)
    with os.scandir(root) as entries:
        for entry in entries:
            if entry.name not in expected or not entry.is_dir(follow_symlinks=False):
                raise ValueError("unexpected snapshot stage")
            expected.remove(entry.name)
    if expected:
        raise ValueError("missing snapshot stage")


@contextmanager
def _snapshot_entry(root, device, path):
    """Walk below a private copy without resolving a link in any path component."""
    parts = path.split(b"/")
    if (parts[0] or len(parts) < 2 or len(parts) > files.MAX_DEPTH + 1
            or len(path) > files.MAX_PATH_BYTES or any(p in (b"", b".", b"..") for p in parts[1:])):
        raise ValueError("invalid snapshot path")
    with ExitStack() as stack:
        parent = root
        for component in parts[1:-1]:
            info = os.stat(component, dir_fd=parent, follow_symlinks=False)
            if (info.st_dev != device or info.st_uid != os.geteuid()
                    or not stat.S_ISDIR(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o700):
                raise ValueError("unsafe snapshot ancestor")
            parent = stack.enter_context(files._opened(parent, component, info))
        name = parts[-1]
        before = os.stat(name, dir_fd=parent, follow_symlinks=False)
        if (before.st_dev != device or before.st_nlink != 1 or before.st_uid != os.geteuid()
                or stat.S_ISREG(before.st_mode) and stat.S_IMODE(before.st_mode) not in (0o400, 0o600)):
            raise ValueError("unsafe snapshot member")
        yield parent, name, before
        if files._stamp(os.stat(name, dir_fd=parent, follow_symlinks=False)) != files._stamp(before):
            raise ValueError("snapshot member changed during review")


def _check_file_bytes(fd, size, expected):
    digest = hashlib.sha256()
    while size:
        chunk = os.read(fd, min(size, 1 << 20))
        if not chunk:
            raise ValueError("truncated private copy")
        digest.update(chunk)
        size -= len(chunk)
    if os.read(fd, 1) or digest.hexdigest() != expected:
        raise ValueError("private copy differs from the baseline")


def _package_tree(root, device, members):
    """Enumerate only expected ancestors. Never open an unexpected file or directory."""
    children = {}
    for path in members:
        parent = b""
        for component in path.split(b"/")[1:]:
            children.setdefault(parent, set()).add(component)
            parent += b"/" + component

    directories = {}

    def visit(fd, prefix):
        names = children[prefix].copy()
        with os.scandir(fd) as entries:
            for entry in entries:
                name = os.fsencode(entry.name)
                if name not in names:
                    raise ValueError("unexpected package snapshot entry")
                names.remove(name)
                path = prefix + b"/" + name
                info = os.stat(name, dir_fd=fd, follow_symlinks=False)
                if path in members:
                    if files._stamp(info) != members[path]:
                        raise ValueError("package snapshot member changed")
                    continue
                if (info.st_dev != device or info.st_uid != os.geteuid()
                        or not stat.S_ISDIR(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o700):
                    raise ValueError("unsafe package snapshot directory")
                directories[path] = files._stamp(info)
                with files._opened(fd, name, info) as child:
                    visit(child, path)
        if names:
            raise ValueError("missing package snapshot entry")

    visit(root, b"")
    return directories


def compare_snapshot(stack, directory: Path, seen, checksums: bytes, metadata: bytes = b"") -> int:
    """Reread validated regular-file paths and literal DEB launcher targets from a separate tree."""
    root, info = stack.enter_context(files._private_root(directory))
    stamps = {}
    remaining = files.MAX_TOTAL_BYTES
    for row in checksums.rstrip(b"\n").split(b"\n"):
        pin, path = row.split(b"  ", 1)
        with _snapshot_entry(root, info.st_dev, path) as (parent, name, before):
            if not stat.S_ISREG(before.st_mode) or not 0 <= before.st_size <= min(remaining, files.MAX_BINARY_BYTES):
                raise ValueError("invalid snapshot file")
            remaining -= before.st_size
            with files._opened(parent, name, before) as fd:
                _check_file_bytes(fd, before.st_size, pin.decode("ascii"))
            stamps[path] = files._stamp(before)
    for row in metadata.split(b"\n"):
        if row.startswith(b"link\t"):
            target, path = row.split(b"\t")[4:]
            with _snapshot_entry(root, info.st_dev, path) as (parent, name, before):
                if not stat.S_ISLNK(before.st_mode) or os.readlink(name, dir_fd=parent) != target:
                    raise ValueError("snapshot launcher differs from the archive")
                stamps[path] = files._stamp(before)
    directories = _package_tree(root, info.st_dev, stamps) if metadata else None
    for stamp in stamps.values():
        if stamp[:2] in seen:
            raise ValueError("reused snapshot member")
        seen.add(stamp[:2])

    def recheck():
        if directories is not None:
            if _package_tree(root, info.st_dev, stamps) != directories:
                raise ValueError("package snapshot directories changed after comparison")
            return
        for path, stamp in stamps.items():
            with _snapshot_entry(root, info.st_dev, path) as (_, _, current):
                if files._stamp(current) != stamp:
                    raise ValueError("snapshot changed after comparison")

    stack.callback(recheck)
    return len(stamps)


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
            _check_file_bytes(fd, remaining, expected)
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
