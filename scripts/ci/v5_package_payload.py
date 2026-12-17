"""Review one private, already unpacked package tree on Linux.

The caller supplies a quiescent local tree, including separately materialized
hooks and package metadata under control/. This does not extract archives,
execute members, verify compressed bytes or establish completeness relative
to a package. Compare the result with an independently authorized tree digest.
Two matching reads detect observed changes, without creating an atomic snapshot.
"""

from __future__ import annotations

from contextlib import ExitStack, contextmanager
import hashlib
import os
from pathlib import Path
import re
import stat

try:
    from scripts.ci import retired_reporting_inventory as inventory
except ModuleNotFoundError:
    import retired_reporting_inventory as inventory


MAX_ENTRIES = 512
MAX_DEPTH = 32
MAX_PATH_BYTES = 4096
MAX_BINARY_BYTES = 128 << 20
MAX_FILE_BYTES = 8 << 20
MAX_TOTAL_BYTES = 512 << 20
_READ = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC | os.O_NOCTTY
_DIRECTORY = _READ | os.O_DIRECTORY
_BINARIES = {"opt/syswarden/bin/" + name: name for name in inventory.BINARIES}
_LAUNCHERS = {
    "usr/local/bin/syswarden": "/opt/syswarden/bin/syswarden-cli",
    "usr/local/bin/syswarden-tui": "/opt/syswarden/bin/syswarden-tui",
}


def _stamp(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid,
            info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


@contextmanager
def _private_root(directory: Path):
    # Open one component at a time. Never resolve a supplied link, even in
    # ancestors. Unrelated changes in shared ancestors need not affect a read.
    parts = directory.parts
    if (not parts or ".." in parts or len(parts) > 64
            or len(os.fsencode(directory)) > MAX_PATH_BYTES):
        raise ValueError
    with ExitStack() as stack:
        parent = os.open(directory.anchor or ".", _DIRECTORY)
        stack.callback(os.close, parent)
        bindings = []
        for name in parts[1:] if directory.anchor else parts:
            child = os.open(name, _DIRECTORY, dir_fd=parent)
            stack.callback(os.close, child)
            bindings.append((parent, name, os.fstat(child)))
            parent = child
        root = os.fstat(parent)
        if root.st_uid != os.geteuid() or stat.S_IMODE(root.st_mode) != 0o700:
            raise ValueError
        yield parent, root
        if _stamp(os.fstat(parent)) != _stamp(root):
            raise ValueError
        for parent, name, opened in reversed(bindings):
            linked = os.stat(name, dir_fd=parent, follow_symlinks=False)
            if not os.path.samestat(opened, linked):
                raise ValueError


@contextmanager
def _opened(parent, name, before):
    flags = _DIRECTORY if stat.S_ISDIR(before.st_mode) else _READ
    fd = os.open(name, flags, dir_fd=parent)
    try:
        if _stamp(os.fstat(fd)) != _stamp(before):
            raise ValueError
        yield fd
        if _stamp(os.fstat(fd)) != _stamp(before):
            raise ValueError
    finally:
        os.close(fd)


def _link_digest(parent, name, path):
    # Only the literal launcher and RPM build-ID links produced by packaging
    # are eligible. No target is opened, including an absolute launcher.
    return _target_digest(path, os.readlink(name, dir_fd=parent))


def _target_digest(path: str, target: str) -> str:
    if re.fullmatch(r"usr/lib/\.build-id/[0-9a-f]{2}/[0-9a-f]{38}", path):
        if target not in ("../../../../" + item for item in _BINARIES):
            raise ValueError
    elif target != _LAUNCHERS.get(path):
        raise ValueError
    return hashlib.sha256(target.encode()).hexdigest()


def _file_digest(parent, name, before, path, expected, inspect):
    binary = _BINARIES.get(path)
    maximum = MAX_BINARY_BYTES if binary else MAX_FILE_BYTES
    if not 0 <= before.st_size <= maximum:
        raise ValueError
    with _opened(parent, name, before) as fd:
        with os.fdopen(fd, "rb", closefd=False) as stream:
            data = stream.read(before.st_size + 1)
        if len(data) != before.st_size:
            raise ValueError
        digest = hashlib.sha256(data).hexdigest()
        if binary and (digest != expected[binary] or not data.startswith(b"\x7fELF\x02\x01")
                       or data[18:20] != b"\x3e\x00"):
            raise ValueError
        if inspect:
            inventory.inventory_entry(path, data, payload=True)
        return digest


def _capture(root, metadata, expected, *, inspect):
    records = {}
    seen = set()
    total = 0

    def visit(parent, prefix, depth):
        nonlocal total
        with os.scandir(parent) as entries:
            for entry in entries:
                name = entry.name
                path = prefix + name
                if (depth > MAX_DEPTH or len(path.encode()) > MAX_PATH_BYTES
                        or len(seen) >= MAX_ENTRIES):
                    raise ValueError
                info = os.stat(name, dir_fd=parent, follow_symlinks=False)
                mode = info.st_mode
                if (info.st_dev != metadata.st_dev or info.st_uid != metadata.st_uid
                        or info.st_ino in seen or path in records
                        or (not stat.S_ISDIR(mode) and info.st_nlink != 1)):
                    raise ValueError
                seen.add(info.st_ino)
                if stat.S_ISREG(mode):
                    total += info.st_size
                    if total > MAX_TOTAL_BYTES:
                        raise ValueError
                    digest = _file_digest(parent, name, info, path, expected, inspect)
                elif stat.S_ISDIR(mode):
                    if inspect:
                        inventory.inventory_entry(path, b"", payload=True)
                    with _opened(parent, name, info) as child:
                        visit(child, path + "/", depth + 1)
                    digest = "-"
                elif stat.S_ISLNK(mode):
                    if inspect:
                        inventory.inventory_entry(path, b"", payload=True)
                    digest = _link_digest(parent, name, path)
                else:
                    raise ValueError
                if _stamp(os.stat(name, dir_fd=parent, follow_symlinks=False)) != _stamp(info):
                    raise ValueError
                records[path] = (mode, info.st_size, digest, _stamp(info))

    with _opened(root, ".", metadata) as directory:
        visit(directory, "", 1)
    if not all(path in records and stat.S_ISREG(records[path][0]) for path in _BINARIES):
        raise ValueError
    return records


def review_payload(directory: Path, expected_binaries: dict[str, str], *,
                   catalog_sha256: str | None = None) -> dict:
    """Count regular files and nonempty control files and commit to every descendant.

    The private 0700 root is a container. Hash each relative UTF-8 path in
    sorted order, six octal digits of type and mode, then lowercase content
    SHA-256 (literal target bytes for links, '-' for directories). Terminate
    each field with NUL. Ownership and timestamps are stability checks only.
    """
    try:
        if (not isinstance(directory, Path) or type(expected_binaries) is not dict
                or len(expected_binaries) != len(inventory.BINARIES)):
            raise ValueError
        expected = expected_binaries.copy()
        if expected.keys() != set(inventory.BINARIES) or not all(
                type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value)
                for value in expected.values()):
            raise ValueError
        with _private_root(directory) as (root, metadata):
            records = _capture(root, metadata, expected, inspect=True)
            if catalog_sha256 is not None:
                catalog = records.get("opt/syswarden/signatures.json")
                if (not catalog or not stat.S_ISREG(catalog[0]) or not catalog[1]
                        or catalog[2] != catalog_sha256):
                    raise ValueError
            if records != _capture(root, metadata, expected, inspect=False):
                raise ValueError
    except (OSError, ValueError, TypeError, OverflowError):
        raise ValueError("unpacked package inventory rejected") from None

    return _summary(records)


def _summary(records: dict) -> dict:
    digest = hashlib.sha256(b"syswarden/package-payload/v1\0")
    files = controls = 0
    for path, (mode, size, content, _) in sorted(records.items()):
        digest.update(f"{path}\0{mode:06o}\0{content}\0".encode())
        if stat.S_ISREG(mode):
            files += 1
            if size > 0 and path.startswith("control/"):
                controls += 1
    return {"tree_sha256": digest.hexdigest(), "files": files, "control_files": controls}
