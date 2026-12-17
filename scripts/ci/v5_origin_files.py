"""Verify a private, quiescent origin rehearsal directory on Linux.

The caller supplies independent pins. Descriptor and metadata checks detect
observed changes during a read but cannot provide an atomic snapshot.
"""

from __future__ import annotations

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
            size = expected[name][0]
            if (not stat.S_ISREG(info.st_mode) or info.st_mode & 0o7022
                    or info.st_uid != metadata.st_uid or info.st_dev != metadata.st_dev
                    or info.st_nlink != 1 or not 0 < info.st_size <= maximum
                    or (size is not None and info.st_size != size)):
                raise ValueError
            records[name] = info
    if records.keys() != expected.keys():
        raise ValueError
    return records


def _verify(path, expected, *, discovery):
    try:
        if (not isinstance(path, Path) or not path.is_absolute()
                or type(expected) is not dict or not 0 < len(expected) <= MAX_ENTRIES):
            raise ValueError
        expected = expected.copy()
        maximum = MAX_DISCOVERY_BYTES if discovery else MAX_FILE_BYTES
        for name, pin in expected.items():
            if (type(name) is not str or not _NAME.fullmatch(name)
                    or type(pin) is not tuple or len(pin) != 2):
                raise ValueError
            size, digest = pin
            if (not discovery and (type(size) is not int or not 0 < size <= maximum)
                    or type(digest) is not str or not _PIN.fullmatch(digest) or digest == "0" * 64):
                raise ValueError

        result = bytearray()
        with _private_root(path) as (root, metadata):
            before = _inventory(root, metadata, expected, maximum)
            for name, info in before.items():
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
                    if os.read(fd, 1) or checksum.hexdigest() != expected[name][1]:
                        raise ValueError
            after = _inventory(root, metadata, expected, maximum)
            if any(_stamp(info) != _stamp(after[name]) for name, info in before.items()):
                raise ValueError
        return bytes(result)
    except (OSError, ValueError, TypeError, OverflowError):
        raise ValueError("origin inventory rejected") from None


def verify_directory(path: Path, expected: dict[str, tuple[int, str]]) -> None:
    """Check exact basenames, byte counts and SHA-256 digests in a private directory."""
    _verify(path, expected, discovery=False)


def read_discovery(path: Path, expected_sha256: str) -> bytes:
    """Return the pinned bytes of channel.json, the sole file in its directory."""
    return _verify(path, {"channel.json": (None, expected_sha256)}, discovery=True)
