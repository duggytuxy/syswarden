"""Verify a private, quiescent origin rehearsal directory on Linux.

The caller supplies independent pins. Descriptor and metadata checks detect
observed changes during a read but cannot provide an atomic snapshot.
"""

from __future__ import annotations

from contextlib import contextmanager
import hashlib
import os
from pathlib import Path
import re
import stat

if __package__:
    from .v5_package_payload import _opened, _private_root, _stamp
else:
    from v5_package_payload import _opened, _private_root, _stamp


MAX_ENTRIES = 16
MAX_FILE_BYTES = 256 << 20
MAX_DISCOVERY_BYTES = 4096
_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,159}")
_PIN = re.compile(r"[0-9a-f]{64}")


def _inventory(root, metadata, expected, maximum):
    records = {}
    # Use a fresh directory offset for each pass and stop on the first extra entry.
    with _opened(root, ".", metadata) as directory, os.scandir(directory) as entries:
        for entry in entries:
            name = entry.name
            if name not in expected or name in records:
                raise ValueError
            info = os.stat(name, dir_fd=directory, follow_symlinks=False)
            size = expected[name]
            if (not stat.S_ISREG(info.st_mode) or info.st_mode & 0o7022
                    or info.st_uid != metadata.st_uid or info.st_dev != metadata.st_dev
                    or info.st_nlink != 1 or not 0 < info.st_size <= maximum
                    or (size is not None and info.st_size != size)):
                raise ValueError
            records[name] = info
    if records.keys() != expected.keys():
        raise ValueError
    return records


@contextmanager
def _observe(path, sizes, *, discovery, seen=None):
    """Keep directory bindings open until the caller finishes the comparison."""
    if (not isinstance(path, Path) or not path.is_absolute()
            or not 0 < len(sizes) <= MAX_ENTRIES
            or any(type(name) is not str or not _NAME.fullmatch(name) for name in sizes)):
        raise ValueError("invalid origin path or file list")
    maximum = MAX_DISCOVERY_BYTES if discovery else MAX_FILE_BYTES
    result = bytearray()
    measured = {}
    with _private_root(path) as (root, metadata):
        if seen is not None:
            identity = (metadata.st_dev, metadata.st_ino)
            if identity in seen:
                raise ValueError("each observation needs a separate directory")
            seen.add(identity)
        before = _inventory(root, metadata, sizes, maximum)
        for name, info in before.items():
            if seen is not None:
                # Separate directories can still share a single-file bind mount.
                identity = _stamp(info)[:2]
                if identity in seen:
                    raise ValueError("each observation needs a separate file")
                seen.add(identity)
            with _opened(root, name, info) as fd:
                checksum = hashlib.sha256()
                remaining = info.st_size
                while remaining:
                    chunk = os.read(fd, min(remaining, 1 << 20))
                    if not chunk:
                        raise ValueError
                    checksum.update(chunk)
                    if discovery:
                        result.extend(chunk)
                    remaining -= len(chunk)
                if os.read(fd, 1):
                    raise ValueError
                measured[name] = (info.st_size, checksum.hexdigest())
        yield measured, bytes(result)
        after = _inventory(root, metadata, sizes, maximum)
        if any(_stamp(info) != _stamp(after[name]) for name, info in before.items()):
            raise ValueError("origin files changed")


@contextmanager
def observe_directory(path: Path, names: set[str], *, seen=None):
    """Measure fixed names for comparison against an independently pinned inventory."""
    if type(names) is not set or not 0 < len(names) <= MAX_ENTRIES:
        raise ValueError("invalid origin file list")
    with _observe(path, dict.fromkeys(names), discovery=False, seen=seen) as (measured, _):
        yield measured


@contextmanager
def pinned_discovery(path: Path, expected_sha256: str, *, seen=None):
    """Resolve once and check for observed changes through the end of a restore."""
    if (type(expected_sha256) is not str or not _PIN.fullmatch(expected_sha256)
            or expected_sha256 == "0" * 64):
        raise ValueError("invalid discovery digest")
    with _observe(path, {"channel.json": None}, discovery=True, seen=seen) as (measured, result):
        if measured["channel.json"][1] != expected_sha256:
            raise ValueError("unexpected discovery digest")
        yield result


def verify_directory(path: Path, expected: dict[str, tuple[int, str]]) -> None:
    """Check exact basenames, byte counts and SHA-256 digests in a private directory."""
    try:
        if type(expected) is not dict or not 0 < len(expected) <= MAX_ENTRIES:
            raise ValueError
        expected = expected.copy()
        for pin in expected.values():
            if type(pin) is not tuple or len(pin) != 2:
                raise ValueError
            size, digest = pin
            if (type(size) is not int or not 0 < size <= MAX_FILE_BYTES
                    or type(digest) is not str or not _PIN.fullmatch(digest) or digest == "0" * 64):
                raise ValueError
        sizes = {name: pin[0] for name, pin in expected.items()}
        with _observe(path, sizes, discovery=False) as (measured, _):
            if measured != expected:
                raise ValueError
    except (OSError, ValueError, TypeError, OverflowError):
        raise ValueError("origin inventory rejected") from None


def read_discovery(path: Path, expected_sha256: str) -> bytes:
    """Return the pinned bytes of channel.json, the sole file in its directory."""
    try:
        with pinned_discovery(path, expected_sha256) as data:
            return data
    except (OSError, ValueError, TypeError, OverflowError):
        raise ValueError("origin inventory rejected") from None
