"""Read the gzip and tar streams of authenticated v5 DEB and APK packages.

The caller checks the signed package and header records before reading, applies
the shared member policy in add(), and discards all observations on error.
No archive path or link is opened. APK signature verification is separate.
"""

from __future__ import annotations

import hashlib
import re
import stat
import tarfile

if __package__:
    from . import package_deb_shared_directories as deb_policy
    from . import v5_package_payload as limits
    from .v5_archive_gzip import GzipStream
else:
    import package_deb_shared_directories as deb_policy
    import v5_package_payload as limits
    from v5_archive_gzip import GzipStream


MAX_ARCHIVE_BYTES = 256 << 20
MAX_EXPANDED_BYTES = 520 << 20
MAX_HEADERS = 512
MAX_MEMBER_BYTES = limits.MAX_BINARY_BYTES
MAX_CONTROL_BYTES = 8 << 20
BLOCK = tarfile.BLOCKSIZE
TYPES = {tarfile.REGTYPE: stat.S_IFREG, tarfile.AREGTYPE: stat.S_IFREG,
         tarfile.DIRTYPE: stat.S_IFDIR, tarfile.SYMTYPE: stat.S_IFLNK}


def _header(block: bytes) -> tarfile.TarInfo:
    # The builders use short names. Reject prefix rewriting, GNU extensions,
    # non-octal numeric fields and text hidden after a NUL in a fixed field.
    if (len(block) != BLOCK or block[257:265] not in (tarfile.POSIX_MAGIC, tarfile.GNU_MAGIC)
            or any(block[345:]) or any(b"\0" in field.rstrip(b"\0") for field in
                                       (block[:100], block[157:257], block[265:297], block[297:329]))
            or any(not re.fullmatch(rb"[0-7]+[ \x00]*", field) for field in
                   (block[100:108], block[108:116], block[116:124], block[124:136],
                    block[136:148], block[148:156]))):
        raise ValueError("unsupported tar header framing")
    try:
        member = tarfile.TarInfo.frombuf(block, "ascii", "strict")
    except tarfile.TarError as exc:
        raise ValueError("invalid tar header") from exc
    if (member.type != block[156:157] or member.uid or member.gid or member.mode > 0o777
            or member.uname not in ("", "root") or member.gname not in ("", "root")
            or member.devmajor or member.devminor or member.size > MAX_MEMBER_BYTES
            or member.issym() != bool(member.linkname)):
        raise ValueError("unsupported tar member metadata")
    # TarInfo removes all trailing directory slashes. Accept at most one.
    raw = block[:100].rstrip(b"\0").decode("ascii")
    if raw != member.name and not (member.isdir() and raw == member.name + "/"):
        raise ValueError("ambiguous tar name")
    return member


def _path(member: tarfile.TarInfo) -> str:
    if member.isdir() and member.name == "." and member.mode == 0o755:
        return "."
    name = member.name.removeprefix("./")
    if (not re.fullmatch(r"[a-zA-Z0-9_+./-]+", name)
            or any(part in ("", ".", "..") for part in name.split("/"))):
        raise ValueError("unsafe tar member path")
    return name


def _content(stream: GzipStream, size: int) -> bytes:
    padding = (-size) % BLOCK
    if size + padding > stream.remaining:
        raise ValueError("package expansion exceeds its limit")
    data = stream.read(size)
    if len(data) != size or stream.read(padding) != bytes(padding):
        raise ValueError("truncated tar member or invalid padding")
    return data


def _check_pax(profile: str, pax: bytes | None, content: bytes) -> None:
    if profile == "apk-signature":
        if pax not in (b"11 atime=0\n11 ctime=0\n", b"11 ctime=0\n11 atime=0\n"):
            raise ValueError("invalid APK signature timestamps")
    elif pax is not None:
        # Legacy per-file metadata only. The package pin and datahash use SHA-256.
        digest = hashlib.sha1(content, usedforsecurity=False).hexdigest()
        if pax != f"68 APK-TOOLS.checksum.SHA1={digest}\n".encode("ascii"):
            raise ValueError("unsupported or inconsistent APK checksum metadata")


class _Package:
    def __init__(self, data, add):
        if type(data) is not bytes or not 0 < len(data) <= MAX_ARCHIVE_BYTES:
            raise ValueError("invalid package input")
        self.add = add
        self.remaining = MAX_EXPANDED_BYTES
        self.headers = 0
        self.pkginfo = b""

    def _export(self, profile, name, kind, member, content):
        if name == ".":
            return
        if profile.endswith("-control"):
            if kind != stat.S_IFREG or "/" in name or not member.size:
                raise ValueError("invalid package control member")
            if profile == "apk-control":
                if not name.startswith(".") or name.startswith(".SIGN."):
                    raise ValueError("invalid APK control name")
                if name == ".PKGINFO":
                    if len(content) > 65536:
                        raise ValueError("excessive APK metadata")
                    self.pkginfo = content
            name = "control/" + name
        elif (name.split("/", 1)[0] == "control"
              or (profile == "apk-data" and name.rsplit("/", 1)[-1].startswith("."))):
            raise ValueError("package data occupies a reserved path")
        if member.issym():
            # Only the common policy in add() can admit a literal launcher target.
            content = member.linkname.encode("ascii")
        self.add(name, kind | member.mode, content)

    def tar(self, data: memoryview, profile: str) -> int:
        signature = profile == "apk-signature"
        control = profile.endswith("-control")
        cut = signature or profile == "apk-control"
        limit = self.remaining
        if signature or control:
            limit = min(limit, 65536 if signature else MAX_CONTROL_BYTES)
        # Explicit shared directory records and implied parents produce the
        # same exported tree. Enforce the builder's omission policy on the wire.
        shared = {".", *deb_policy.shared_paths()} if profile in ("deb-data", "deb-source") else set()
        stream = GzipStream(data, limit)
        seen = set()
        pax = None
        while True:
            block = stream.read(BLOCK)
            if cut and not block:
                break
            if not cut and block == bytes(BLOCK):
                tail = stream.read(BLOCK + 65536 + 1)
                if len(tail) < BLOCK or len(tail) % BLOCK or any(tail):
                    raise ValueError("incomplete tar ending or trailing data")
                break
            self.headers += 1
            if self.headers > MAX_HEADERS:
                raise ValueError("too many package tar headers")
            member = _header(block)
            if member.type == tarfile.XHDTYPE:
                if not profile.startswith("apk-") or pax is not None or not 0 < member.size <= 4096:
                    raise ValueError("unsupported tar extended header")
                if member.name != "././@PaxHeader":
                    _path(member)
                pax = _content(stream, member.size)
                continue
            name = _path(member)
            if name in shared and (profile != "deb-source" or not member.isdir()):
                raise ValueError("DEB data claims a shared path")
            kind = TYPES.get(member.type)
            if (name in seen or kind is None or (kind != stat.S_IFREG and (member.size or pax is not None))
                    or (member.issym() and profile not in ("deb-data", "deb-source"))):
                raise ValueError("duplicate or unsupported tar member")
            seen.add(name)
            if (signature and member.size > 1024) or (control and member.size > 256 << 10):
                raise ValueError("excessive signature or control member")
            if member.size > limits.MAX_FILE_BYTES and name not in limits._BINARIES:
                raise ValueError("excessive non-binary package member")
            content = _content(stream, member.size)
            _check_pax(profile, pax, content)
            pax = None
            if signature:
                if (len(seen) != 1 or kind != stat.S_IFREG or member.mode != 0o644
                        or member.size < 128
                        or not re.fullmatch(r"\.SIGN\.RSA256\.[A-Za-z0-9_.+-]+\.rsa\.pub", member.name)):
                    raise ValueError("invalid APK signature member")
                continue
            self._export(profile, name, kind, member, content)
            del content
        if (pax is not None or not seen - {"."}
                or (profile == "deb-control" and "control" not in seen)
                or (profile == "apk-control" and ".PKGINFO" not in seen)):
            raise ValueError("incomplete package tar stream")
        self.remaining -= limit - stream.remaining
        return stream.offset


# Only the published full 4.10.4 source may contain historical shared
# directory headers. A caller cannot switch profiles on a v5 candidate.
SOURCE_SIZE = 17_015_594
SOURCE_SHA256 = "228c19d73a9191fc01942c741eb6d6bfb1a90381d096f2fb6d18af8988777cdf"


def read_deb(data: bytes, add) -> None:
    """Require the exact three-member ar profile produced by the v5 DEB build."""
    _read_deb(data, add, source_archive=False)


def read_deb_source(data: bytes, add) -> None:
    """Inspect one immutable predecessor without granting ownership of shared paths."""
    _read_deb(data, add, source_archive=True)


def _read_deb(data: bytes, add, *, source_archive: bool) -> None:
    if source_archive and (type(data) is not bytes or len(data) != SOURCE_SIZE
                           or hashlib.sha256(data).hexdigest() != SOURCE_SHA256):
        raise ValueError("unexpected historical DEB")
    package = _Package(data, add)
    if not data.startswith(b"!<arch>\n"):
        raise ValueError("invalid DEB container")
    source = memoryview(data)[8:]
    for name in (b"debian-binary", b"control.tar.gz", b"data.tar.gz"):
        header = bytes(source[:60])
        if (len(header) != 60 or header[:16].rstrip(b" ") not in (name, name + b"/")
                or header[58:] != b"`\n" or not re.fullmatch(rb"[0-9]+ *", header[16:28])
                or not re.fullmatch(rb"0+ *", header[28:34]) or not re.fullmatch(rb"0+ *", header[34:40])
                or not re.fullmatch(rb"(?:100)?644 *", header[40:48])
                or not re.fullmatch(rb"[1-9][0-9]* *", header[48:58])):
            raise ValueError("invalid DEB ar header")
        size = int(header[48:58])
        member = source[60:60 + size]
        if len(member) != size or (size % 2 and source[60 + size:61 + size] != b"\n"):
            raise ValueError("truncated DEB member or invalid ar padding")
        if name == b"debian-binary":
            if member != b"2.0\n":
                raise ValueError("unsupported DEB version")
        else:
            profile = "deb-control" if name == b"control.tar.gz" else (
                "deb-source" if source_archive else "deb-data")
            if (profile == "deb-control" and size > MAX_CONTROL_BYTES) or package.tar(member, profile) != size:
                raise ValueError("excessive DEB member or trailing compressed data")
        source = source[60 + size + size % 2:]
    if source:
        raise ValueError("unexpected trailing DEB data")


def read_apk(data: bytes, add) -> int:
    """Read three APK v2 streams and return the compressed signature length."""
    package = _Package(data, add)
    source = memoryview(data)
    if len(data) < 18 or data[:9] != b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x02" or data[9] not in (0, 3, 255):
        raise ValueError("unsupported APK signature gzip header")
    prefix = package.tar(source[:1 << 20], "apk-signature")
    offset = prefix + package.tar(source[prefix:], "apk-control")
    payload = source[offset:]
    if b"\0" in package.pkginfo or b"\r" in package.pkginfo:
        raise ValueError("invalid APK metadata encoding")
    claims = [line for line in package.pkginfo.split(b"\n") if line.partition(b"=")[0].strip().lower() == b"datahash"]
    if claims != [b"datahash = " + hashlib.sha256(payload).hexdigest().encode("ascii")]:
        raise ValueError("invalid APK compressed data hash")
    if package.tar(payload, "apk-data") != len(payload):
        raise ValueError("trailing APK data")
    return prefix
