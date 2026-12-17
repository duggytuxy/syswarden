"""Inventory a pinned standard v5 RPM without running tools or extracting files.

The caller supplies the qualified package bytes and checks the common member
policy, including exact launcher and build-ID link targets. Discard the whole
inventory on any failure. This reader does not authenticate native signatures.
"""

from __future__ import annotations

import re
import stat
import struct

if __package__:
    from . import native_rpm_preservation as rpm
    from . import v5_package_payload as limits
    from .v5_archive_gzip import GzipStream
else:
    import native_rpm_preservation as rpm
    import v5_package_payload as limits
    from v5_archive_gzip import GzipStream


MAX_EXPANDED_BYTES = 520 << 20


def _check_profile(header: bytes) -> None:
    # The native update preflight accepts one gzip stream of newc records.
    # Typed header qualification runs upstream. Check both payload tags here
    # so the decoder never guesses a compression format from arbitrary bytes.
    count = struct.unpack_from(">I", header, 8)[0]
    start = 16 + 16 * count
    required = {1124: b"cpio\0", 1125: b"gzip\0"}
    for tag, kind, offset, number in struct.iter_unpack(">IIII", memoryview(header)[16:start]):
        if tag in (1124, 1125):
            expected = required.pop(tag, None)
            if (expected is None or kind != 6 or number != 1
                    or start + offset + len(expected) > len(header) - 16
                    or not header.startswith(expected, start + offset)):
                raise ValueError("unsupported RPM payload declaration")
    if required:
        raise ValueError("missing RPM payload declaration")


def _read_cpio(stream: GzipStream, add) -> None:
    read = stream.read_exact
    seen = set()
    while True:
        header = read(110)
        if not re.fullmatch(rb"070701[0-9a-fA-F]{104}", header):
            raise ValueError("invalid RPM newc header")
        fields = [int(header[i:i + 8], 16) for i in range(6, 110, 8)]
        _, mode, uid, gid, links, _, size, _, _, major, minor, length, check = fields
        if (not 2 <= length <= limits.MAX_PATH_BYTES or mode > 0o177777 or mode & 0o7000
                or uid or gid or major or minor or check):
            raise ValueError("unsupported RPM cpio metadata")
        name = read(length)
        if name[-1] or b"\0" in name[:-1] or any(read(-(110 + length) % 4)):
            raise ValueError("invalid RPM cpio name or padding")
        if name == b"TRAILER!!!\0":
            if mode or size or links > 1 or not seen - {"."}:
                raise ValueError("invalid RPM cpio trailer")
            trailing = stream.read(4097)
            if len(trailing) > 4096 or any(trailing):
                raise ValueError("trailing RPM cpio data")
            return

        # Include the synthetic main header and any root in the entry budget.
        if len(seen) >= limits.MAX_ENTRIES - 1:
            raise ValueError("too many RPM members")
        if name in (b".\0", b"./\0"):
            if "." in seen or mode != stat.S_IFDIR | 0o755 or size or not links:
                raise ValueError("invalid or duplicate RPM root")
            seen.add(".")
            continue
        path = name[:-1].decode("ascii").removeprefix("./")
        if stat.S_ISDIR(mode):
            if size or not links:
                raise ValueError("invalid RPM directory")
            path = path.removesuffix("/")
        elif stat.S_ISREG(mode) or stat.S_ISLNK(mode):
            if links != 1 or size > limits.MAX_BINARY_BYTES:
                raise ValueError("hard-linked or oversized RPM member")
            if stat.S_ISLNK(mode) and not 0 < size <= limits.MAX_PATH_BYTES:
                raise ValueError("invalid RPM link size")
        else:
            raise ValueError("unsupported RPM member type")
        if (path in seen
                or path.split("/", 1)[0] == "control"
                or any(part in ("", ".", "..") for part in path.split("/"))):
            raise ValueError("invalid or duplicate RPM member path")
        seen.add(path)
        if size > limits.MAX_FILE_BYTES and path not in limits._BINARIES:
            raise ValueError("excessive non-binary RPM member")
        content = read(size)
        if any(read(-size % 4)) or (stat.S_ISLNK(mode) and b"\0" in content):
            raise ValueError("invalid RPM member padding or link")
        add(path, mode, content)
        del content


def read_rpm(data: bytes, add) -> rpm.RPMContent:
    """Add the main header and all members, returning the observed RPM regions."""
    regions = rpm.inspect_content(data)
    end = len(data) - regions.compressed_payload_size
    if regions.main_header_size > limits.MAX_FILE_BYTES:
        raise ValueError("oversized RPM main header")
    header = data[end - regions.main_header_size:end]
    _check_profile(header)
    add("control/rpm-header", stat.S_IFREG | 0o600, header)
    stream = GzipStream(memoryview(data)[end:], MAX_EXPANDED_BYTES - len(header))
    _read_cpio(stream, add)
    if stream.offset != regions.compressed_payload_size:
        raise ValueError("trailing RPM compressed data")
    return regions
