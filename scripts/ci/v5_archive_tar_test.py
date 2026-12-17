"""Synthetic v5 package frames. All signature and script bytes are inert."""

from __future__ import annotations

import gzip
import hashlib
import stat
import tarfile
import unittest
from unittest.mock import patch

if __package__:
    from . import v5_archive_tar as reader
else:
    import v5_archive_tar as reader


FILE = stat.S_IFREG | 0o644
HOOK = stat.S_IFREG | 0o755
DIR = stat.S_IFDIR | 0o755
LINK = stat.S_IFLNK | 0o777
END = bytes(1024)
PAYLOAD = [("opt/product", DIR, b""), ("opt/tool", FILE, b"synthetic component\n")]


def _gzip(data):
    return gzip.compress(data, compresslevel=9, mtime=0)


def _member(header, content):
    header.size = len(content)
    return header.tobuf(format=tarfile.PAX_FORMAT) + content + bytes(-len(content) % 512)


def _tar(entries, *, checksums=False):
    data = bytearray()
    for path, mode, content in entries:
        header = tarfile.TarInfo(path)
        header.mode = stat.S_IMODE(mode)
        if stat.S_ISDIR(mode):
            header.type = tarfile.DIRTYPE
        elif stat.S_ISLNK(mode):
            header.type = tarfile.SYMTYPE
            header.linkname = content.decode("ascii")
            content = b""
        elif checksums:
            digest = hashlib.sha1(content, usedforsecurity=False).hexdigest()
            header.pax_headers = {"APK-TOOLS.checksum.SHA1": digest}
        data.extend(_member(header, content))
    return bytes(data)


def _ar(name, data):
    header = f"{name + '/':<16}{0:<12}{0:<6}{0:<6}{'100644':<8}{len(data):<10}`\n"
    return header.encode("ascii") + data + (b"\n" if len(data) % 2 else b"")


def _deb(control, payload):
    return (b"!<arch>\n" + _ar("debian-binary", b"2.0\n")
            + _ar("control.tar.gz", control) + _ar("data.tar.gz", payload))


def deb_controls(name="syswarden", version="5.00.0"):
    metadata = f"Package: {name}\nVersion: {version}\nArchitecture: amd64\n".encode("ascii")
    return [("control", FILE, metadata)] + [
        (hook, HOOK, hook.encode("ascii")) for hook in ("preinst", "postinst", "prerm")
    ]


def deb(entries, name="syswarden", version="5.00.0"):
    controls = [(".", DIR, b""), *deb_controls(name, version)]
    return _deb(_gzip(_tar(controls) + END), _gzip(_tar(entries) + END))


def apk_prefix(key="apk-public.rsa.pub", epoch=1780000000, signature=b"s" * 512):
    header = tarfile.TarInfo(".SIGN.RSA256." + key)
    header.mtime = epoch
    header.pax_headers = {"atime": "0", "ctime": "0"}
    return _gzip(_member(header, signature))


def _apk_controls(payload, name="syswarden", version="5.00.0"):
    digest = hashlib.sha256(payload).hexdigest()
    metadata = (f"pkgname = {name}\npkgver = {version}-r0\narch = x86_64\n"
                f"datahash = {digest}\n")
    return [(".PKGINFO", stat.S_IFREG | 0o600, metadata.encode("ascii"))] + [
        (f".{when}-{action}", HOOK, f"{when} {action}".encode("ascii"))
        for when in ("pre", "post") for action in ("install", "upgrade", "deinstall")
    ]


def apk_controls(entries, name="syswarden", version="5.00.0"):
    return _apk_controls(_gzip(_tar(entries, checksums=True) + END), name, version)


def apk(entries, name="syswarden", version="5.00.0", *,
        key="apk-public.rsa.pub", epoch=1780000000, signature=b"s" * 512):
    payload = _gzip(_tar(entries, checksums=True) + END)
    control = _gzip(_tar(_apk_controls(payload, name, version)))
    return apk_prefix(key, epoch, signature) + control + payload


def _header_at(data, start, replacement):
    """Recompute the checksum so field-validation tests use intact headers."""
    block = bytearray(data[:512])
    block[start:start + len(replacement)] = replacement
    block[148:156] = b" " * 8
    block[148:156] = f"{sum(block):06o}\0 ".encode("ascii")
    return bytes(block) + data[512:]


class ArchiveTarTests(unittest.TestCase):
    def setUp(self):
        self.payload = _gzip(_tar(PAYLOAD) + END)
        self.control = _gzip(_tar(deb_controls()) + END)
        self.prefix = apk_prefix()
        self.apk_control = _gzip(_tar(_apk_controls(self.payload)))

    def reject(self, read, *packages):
        for index, package in enumerate(packages):
            with self.subTest(reader=read.__name__, index=index), self.assertRaises(ValueError):
                read(package, lambda *_: None)

    def test_exact_member_bytes_modes_and_boundaries(self):
        link = ("usr/local/bin/syswarden", LINK, b"/opt/syswarden/bin/syswarden-cli")
        for read, package, controls, members, prefix in (
            (reader.read_deb, deb([*PAYLOAD, link]),
             deb_controls(), [*PAYLOAD, link], None),
            (reader.read_apk, apk(PAYLOAD), apk_controls(PAYLOAD), PAYLOAD, len(self.prefix)),
        ):
            seen = []
            self.assertEqual(read(package, lambda *args: seen.append(args)), prefix)
            expected = [("control/" + name, mode, data) for name, mode, data in controls]
            self.assertEqual(seen, expected + members)
        seen = []
        reader.read_deb(deb([("./" + path, mode, data) for path, mode, data in PAYLOAD]),
                        lambda *args: seen.append(args))
        self.assertEqual(seen[-2:], PAYLOAD)

    def test_deb_rejects_explicit_shared_parents_before_tree_comparison(self):
        for name in (".", *reader.deb_policy.shared_paths()):
            with self.subTest(path=name):
                self.reject(reader.read_deb, deb([(name, DIR, b""), *PAYLOAD]),
                            deb([("./" + name, FILE, b"file"), *PAYLOAD]))
        # The same parent is needed on disk to inspect the exported child.
        output = []
        reader.read_deb(deb([("opt/tool", FILE, b"ok")]), lambda *args: output.append(args))
        self.assertEqual(output[-1], ("opt/tool", FILE, b"ok"))

    def test_compressed_chunk_boundaries(self):
        blob = hashlib.shake_256(b"synthetic component").digest(65537)
        entries = [("opt/component", FILE, blob), *PAYLOAD]
        for build, read in ((deb, reader.read_deb), (apk, reader.read_apk)):
            seen = []
            read(build(entries), lambda *args: seen.append(args))
            self.assertEqual(seen[-len(entries):], entries)

    def test_deb_container_framing(self):
        valid = deb(PAYLOAD)
        self.reject(reader.read_deb, valid[1:], valid[:-1], valid + b"\n",
                    valid.replace(b"2.0\n", b"2.1\n", 1),
                    valid.replace(b"data.tar.gz", b"data.tar.xz"),
                    valid.replace(b"control.tar.gz", b"data.tar.gz   "),
                    valid.replace(b"100644", b"100645", 1),
                    valid[:56] + b"+4" + valid[58:],
                    valid[:66] + b"~" + valid[67:])
        # An extra gzip filename of two letters plus NUL flips ar parity.
        odd = self.payload
        if not len(odd) % 2:
            odd = odd[:3] + b"\x08" + odd[4:10] + b"ab\0" + odd[10:]
        padded = _deb(self.control, odd)
        reader.read_deb(padded, lambda *_: None)
        self.reject(reader.read_deb, padded[:-1], padded[:-1] + b" ")

    def test_exact_gzip_and_tar_endings(self):
        raw = _tar(PAYLOAD)
        for bad in (raw, raw + END[:512], raw + END + b"\0", raw + END + raw,
                    raw + END + bytes(65536 + 512), raw[:-1] + b"!" + END,
                    raw[:600], raw[:1024] + b"short", END):
            self.reject(reader.read_deb, _deb(self.control, _gzip(bad)))
        for suffix in (b"\0", _gzip(b""), self.payload):
            self.reject(reader.read_deb, _deb(self.control + suffix, self.payload),
                        _deb(self.control, self.payload + suffix))
        self.reject(reader.read_deb, _deb(self.control[:-1], self.payload),
                    _deb(self.control, self.payload[:-1]),
                    _deb(self.control, self.payload[:-8] + bytes(8)),
                    _deb(_gzip(_tar(deb_controls()[1:]) + END), self.payload))

    def test_unsafe_duplicate_reserved_and_malformed_paths(self):
        for name in ("", ".", "././file", "../file", "opt/../file", "opt//file", "./opt/tool",
                     "/file", "file/", "opt/bad\nname", "a\\b", "control", "./control/name"):
            with self.subTest(name=name):
                entries = [*PAYLOAD, (name, FILE, b"f")]
                self.reject(reader.read_deb, deb(entries))
                self.reject(reader.read_apk, apk(entries))
        self.reject(reader.read_apk, apk([("opt/.PKGINFO", FILE, b"metadata")]),
                    apk([("opt/link", LINK, b"/opt/tool")]))
        self.reject(reader.read_deb, deb([(".", stat.S_IFDIR | 0o777, b""), *PAYLOAD]),
                    deb([(".", DIR, b""), (".", DIR, b""), *PAYLOAD]))

    def test_reject_foreign_header_types_hidden_fields_and_owners(self):
        raw = _tar(PAYLOAD[1:]) + END
        for offset, field in ((0, b"a\0hidden"), (100, b"0004755"), (108, b"0000001"),
                              (116, b"0000001"), (124, b"1\0x"), (157, b"hidden"),
                              (257, b"wrong"), (265, b"other"), (345, b"extra")):
            with self.subTest(offset=offset):
                self.reject(reader.read_deb, _deb(self.control, _gzip(_header_at(raw, offset, field))))
        for kind in (b"1", b"2", b"3", b"4", b"5", b"6", b"7", b"S", b"L", b"K", b"x", b"g"):
            with self.subTest(kind=kind):
                self.reject(reader.read_deb, _deb(self.control, _gzip(_header_at(raw, 156, kind))))
        self.reject(reader.read_deb, _deb(self.control, _gzip(b"X" + raw[1:])),
                    _deb(self.control, _gzip(_tar(PAYLOAD, checksums=True) + END)))

    def test_apk_stream_count_order_and_cut_boundaries(self):
        prefix, control, data = self.prefix, self.apk_control, self.payload
        self.reject(reader.read_apk, control + data, prefix + data, prefix + control,
                    prefix + control + data[:-1], prefix * 2 + control + data,
                    prefix + control + data + _gzip(b""),
                    _gzip(gzip.decompress(prefix) + END) + control + data,
                    prefix + _gzip(gzip.decompress(control) + END) + data)
        # Recompute datahash to exercise trailing bytes and truncation in
        # the data reader independently of the metadata consistency check.
        for bad in (data[:-1], data + _gzip(b""), data + b"\0", _gzip(_tar(PAYLOAD))):
            self.reject(reader.read_apk, prefix + _gzip(_tar(_apk_controls(bad))) + bad)

    def test_apk_signature_is_unique_and_exact(self):
        raw = gzip.decompress(self.prefix)
        suffix = self.apk_control + self.payload
        for bad in (self.prefix[:8] + b"\0" + self.prefix[9:], apk_prefix(signature=b"x" * 127),
                    apk_prefix(signature=b"x" * 1025), apk_prefix("key.pub"), _gzip(raw * 2),
                    _gzip(raw[1024:]), _gzip(raw[:1024]), _gzip(raw.replace(b"atime=0", b"atime=1")),
                    _gzip(raw[:1024] + _header_at(raw[1024:], 100, b"0000755"))):
            self.reject(reader.read_apk, bad + suffix)

    def test_apk_pax_and_compressed_datahash(self):
        raw = _tar(PAYLOAD[1:], checksums=True)
        for bad in (raw[:1024], raw[:1024] + raw, raw.replace(b"component", b"Component"),
                    raw.replace(b"68 APK", b"67 APK"), raw.replace(b"SHA1", b"path")):
            data = _gzip(bad + END)
            self.reject(reader.read_apk, self.prefix + _gzip(_tar(_apk_controls(data))) + data)
        controls = _apk_controls(self.payload)
        name, mode, info = controls[0]
        for bad in (info.split(b"datahash")[0], info + info, info.replace(b"datahash", b"Datahash"),
                    info + b" datahash=other\n", info + b"key = a\0b\n", info + b"key = a\rb\n",
                    info.replace(b"datahash = ", b"datahash = 0")):
            control = _gzip(_tar([(name, mode, bad), *controls[1:]]))
            self.reject(reader.read_apk, self.prefix + control + self.payload)
        second = (".SIGN.RSA256.key.rsa.pub", FILE, b"s" * 512)
        self.reject(reader.read_apk,
                    self.prefix + _gzip(_tar(controls + [second])) + self.payload,
                    self.prefix + _gzip(_tar(controls[1:])) + self.payload,
                    self.prefix + _gzip(_tar(controls + controls)) + self.payload)

    def test_limits_apply_across_streams_and_include_framing(self):
        valid = apk(PAYLOAD)
        expanded = len(gzip.decompress(valid))
        with patch.object(reader, "MAX_EXPANDED_BYTES", expanded):
            reader.read_apk(valid, lambda *_: None)
        for field, value in (("MAX_ARCHIVE_BYTES", len(valid) - 1), ("MAX_EXPANDED_BYTES", expanded - 1),
                             ("MAX_HEADERS", 11), ("MAX_MEMBER_BYTES", 511)):
            with self.subTest(field=field), patch.object(reader, field, value):
                self.reject(reader.read_apk, valid)
        for read in (reader.read_deb, reader.read_apk):
            self.reject(read, bytearray(valid), b"", None)


if __name__ == "__main__":
    unittest.main()
