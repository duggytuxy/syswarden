"""Verify the final Debian control stream against the generated maintainer scripts."""

import argparse
import gzip
import io
import os
from pathlib import Path
import stat
import sys
import tarfile
import zlib


MAX_MEMBER = 256 << 10
MAX_STREAM = 4 << 20
HOOKS = ("preinst", "postinst", "prerm")


def bounded_read(stream, limit):
    data = stream.read(limit + 1)
    if len(data) > limit:
        raise ValueError("DEB control input exceeds its size limit")
    return data


def expected_script(directory, name, size):
    fd = os.open(directory / (name + ".sh"), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as source:
        original = os.fstat(fd)
        if not stat.S_ISREG(original.st_mode) or original.st_size != size:
            raise ValueError("generated maintainer script size or type differs")
        data = bounded_read(source, size)
        if os.fstat(fd).st_ctime_ns != original.st_ctime_ns:
            raise ValueError("generated maintainer script changed while being compared")
        return data


def verify(stream, directory, version, compressed):
    if not version.startswith(("4.", "5.")):
        raise ValueError("unsupported DEB control profile version")
    v5 = version.startswith("5.")
    hooks = HOOKS if v5 else (*HOOKS, "postrm")
    modes = {"control": 0o644, "md5sums": 0o644, **dict.fromkeys(hooks, 0o755)}
    data = bounded_read(stream, MAX_STREAM)
    if compressed:
        with gzip.GzipFile(fileobj=io.BytesIO(data)) as member:
            data = bounded_read(member, MAX_STREAM)
    seen = set()
    saw_root = False
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as archive:
        for entry in archive:
            name = entry.name.removeprefix("./")
            if entry.isdir() and entry.name in (".", "./"):
                if v5 and (saw_root or entry.size or entry.linkname or entry.pax_headers
                           or entry.offset_data != entry.offset + tarfile.BLOCKSIZE):
                    raise ValueError("unexpected v5 DEB control directory header")
                saw_root = True
                continue
            if not v5 and name not in hooks:
                continue
            if (name in seen or entry.type not in (tarfile.REGTYPE, tarfile.AREGTYPE)
                    or entry.linkname or not 0 < entry.size <= MAX_STREAM):
                raise ValueError("invalid or duplicate DEB control member " + repr(entry.name))
            if v5 and (modes.get(name) != entry.mode or entry.uid != 0 or entry.gid != 0 or entry.size > MAX_MEMBER
                       or entry.pax_headers or entry.offset_data != entry.offset + tarfile.BLOCKSIZE):
                raise ValueError("unexpected v5 DEB control member " + repr(entry.name))
            seen.add(name)
            if name in hooks:
                with archive.extractfile(entry) as source:
                    if bounded_read(source, entry.size) != expected_script(directory, name, entry.size):
                        raise ValueError("DEB maintainer script differs from its source: " + name)
        padding = memoryview(data)[archive.offset:]
        if len(padding) < 2 * tarfile.BLOCKSIZE or len(padding) % tarfile.BLOCKSIZE or any(padding):
            raise ValueError("DEB control stream has incomplete padding or trailing data")
    if not set(hooks).issubset(seen) or v5 and "control" not in seen:
        raise ValueError("incomplete DEB control profile")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--gzip", action="store_true", help="read a compressed control.tar.gz member")
    parser.add_argument("version")
    parser.add_argument("scripts", type=Path)
    args = parser.parse_args()
    try:
        verify(sys.stdin.buffer, args.scripts, args.version, args.gzip)
    except (EOFError, OSError, ValueError, tarfile.TarError, zlib.error) as error:
        parser.exit(1, f"DEB control validation failed: {error}\n")
