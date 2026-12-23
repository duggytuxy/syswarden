"""Synthetic member inventories and their independently exported payloads."""

import hashlib
from pathlib import Path
import stat
import tempfile
import unittest
from unittest.mock import patch

if __package__:
    from . import v5_archive_members as members
    from . import v5_package_payload as payload
else:
    import v5_archive_members as members
    import v5_package_payload as payload


FILE = stat.S_IFREG | 0o644
EXEC = stat.S_IFREG | 0o755
PRIVATE = stat.S_IFREG | 0o600
LINK = stat.S_IFLNK | 0o777
DIR = stat.S_IFDIR | 0o755
ELF = b"\x7fELF\x02\x01" + bytes(12) + b"\x3e\x00"
BINARIES = {
    "opt/syswarden/bin/" + name: (stat.S_IFREG | 0o750, ELF + name.encode())
    for name in ("syswarden-cli", "syswarden-core", "syswarden-tui")
}
LAUNCHER = "usr/local/bin/syswarden"
TARGET = b"/opt/syswarden/bin/syswarden-cli"
BUILD_ID = "usr/lib/.build-id/ab/" + "c" * 38
RELATIVE = b"../../../.." + TARGET
CONTROLS = {
    "deb": {
        "control/control": (FILE, b"metadata"),
        "control/preinst": (EXEC, b"before"),
        "control/postinst": (EXEC, b"after"),
        "control/prerm": (EXEC, b"remove"),
    },
    "apk": {
        "control/.PKGINFO": (PRIVATE, b"metadata"),
        "control/.pre-install": (EXEC, b"before"),
        "control/.post-install": (EXEC, b"after"),
        "control/.pre-upgrade": (EXEC, b"upgrade before"),
        "control/.post-upgrade": (EXEC, b"upgrade after"),
        "control/.pre-deinstall": (EXEC, b"remove before"),
        "control/.post-deinstall": (EXEC, b"remove after"),
    },
    "rpm": {"control/rpm-header": (PRIVATE, b"synthetic main header")},
}


def collect(family, records):
    result = members.ArchiveInventory(family)
    for name, (mode, content) in records:
        result.add(name, mode, content)
    return result.summary()


class ArchiveMemberTests(unittest.TestCase):
    def reject(self, family, *entries):
        inventory = members.ArchiveInventory(family)
        for entry in entries[:-1]:
            inventory.add(*entry)
        with self.assertRaises(ValueError):
            inventory.add(*entries[-1])

    def test_fixed_rpm_tree(self):
        # Four files, control/ at 0700 and three implied 0755 data parents.
        records = BINARIES | CONTROLS["rpm"]
        self.assertEqual(collect("rpm", records.items()), {
            "files": 4, "control_files": 1,
            "tree_sha256": "bb82247249c93a5b7d8e57315f6d0a2479ca37ca6f593395a0a14ef696c78b90",
        })

    def test_agreement_with_export_in_either_order(self):
        pins = {Path(path).name: hashlib.sha256(data).hexdigest() for path, (_, data) in BINARIES.items()}
        for family, controls in CONTROLS.items():
            with self.subTest(family=family), tempfile.TemporaryDirectory() as temporary:
                records = BINARIES | controls | {
                    "opt/syswarden": (stat.S_IFDIR | 0o750, b""),
                    "opt/syswarden/signatures.json": (stat.S_IFREG | 0o640, b"{}\n"),
                    "usr/lib/syswarden/empty": (PRIVATE, b""),
                    "usr/lib/syswarden/assets": (DIR, b""),
                }
                if family == "deb":
                    records["control/md5sums"] = (FILE, b"checksums")
                if family != "apk":
                    records[LAUNCHER] = (LINK, TARGET)
                    records[LAUNCHER + "-tui"] = (LINK, b"/opt/syswarden/bin/syswarden-tui")
                if family == "rpm":
                    records[BUILD_ID] = (LINK, RELATIVE)

                root = Path(temporary)
                (root / "control").mkdir(mode=0o700)
                for name, (mode, content) in records.items():
                    path = root / name
                    for parent in reversed(path.relative_to(root).parents):
                        if not (root / parent).exists():
                            (root / parent).mkdir()
                            (root / parent).chmod(0o755)
                    if stat.S_ISLNK(mode):
                        path.symlink_to(content.decode())
                        continue
                    if stat.S_ISDIR(mode):
                        path.mkdir(exist_ok=True)
                    else:
                        path.write_bytes(content)
                    path.chmod(stat.S_IMODE(mode))
                expected = payload.review_payload(root, pins)
                self.assertEqual(collect(family, records.items()), expected)
                self.assertEqual(collect(family, reversed(records.items())), expected)

    def test_family_and_member_fields(self):
        for family in ("", "DEB", "tar", None, []):
            with self.assertRaises(ValueError):
                members.ArchiveInventory(family)
        for entry in ((None, FILE, b""), ("a", True, b""), ("a", -1, b""), ("a", FILE | 1 << 20, b""),
                      ("a", FILE, bytearray()), ("a", FILE, ""), ("a", DIR, b"data")):
            self.reject("deb", entry)
        for path in ("", "/", "/usr", "usr/", "//a", "usr//bin", ".", "..", "a/./b", "a/../b", "./a",
                     "a\\b", "a:b", "a b", "a\0b", "a\tb", "a\nb", "a\x7fb", "a\u00e9", "a" * 256):
            with self.subTest(path=path):
                self.reject("deb", (path, FILE, b""))

    def test_decoded_members_reject_retired_paths_and_escaped_data(self):
        for family in CONTROLS:
            with self.subTest(family=family):
                self.reject(family, ("telemetry/abuse/queue", PRIVATE, b""))
                self.reject(family, ("opt/syswarden/telemetry/abuse", DIR, b""))
                self.reject(family, ("etc/syswarden/config/default.toml", FILE, rb"Enable\u0041b" + b"use"))
                self.reject(family, ("usr/lib/syswarden/setup", EXEC, rb"\/api\/v2\/report"))
                records = BINARIES | CONTROLS[family] | {
                    "opt/syswarden/telemetry/abuse-risk": (FILE, rb"\/api\/v2\/reporting"),
                }
                self.assertEqual(collect(family, records.items())["files"], len(records))

    def test_unsafe_types_and_permissions(self):
        for mode in (0o644, stat.S_IFIFO | 0o600, stat.S_IFBLK, stat.S_IFCHR, stat.S_IFSOCK,
                     FILE | stat.S_ISUID, EXEC | stat.S_ISGID, DIR | stat.S_ISVTX, DIR | 0o020,
                     FILE | 0o002, stat.S_IFREG, stat.S_IFDIR | 0o600):
            with self.subTest(mode=mode):
                self.reject("deb", ("usr", mode, b""))

    def test_duplicate_members_and_ancestor_conflicts(self):
        parent = ("opt", DIR, b"")
        child = ("opt/file", FILE, b"data")
        for entries in ((parent, parent), (child, child), (child, parent, parent),
                        (child, ("opt", FILE, b"")), (("opt", FILE, b""), child),
                        ((LAUNCHER, LINK, TARGET), (LAUNCHER + "/child", FILE, b"")),
                        ((next(iter(BINARIES)) + "/child", FILE, b""),)):
            self.reject("deb", *entries)

    def test_only_literal_packaged_links(self):
        for family, entry in (
            ("deb", ("other", LINK, TARGET)), ("deb", (LAUNCHER, LINK, TARGET + b"/")),
            ("deb", (LAUNCHER, LINK, TARGET + b"\xff")), ("deb", (LAUNCHER, LINK, RELATIVE)),
            ("deb", (LAUNCHER, stat.S_IFLNK | 0o755, TARGET)), ("deb", (LAUNCHER, FILE, TARGET)),
            ("deb", (BUILD_ID, LINK, RELATIVE)), ("apk", (LAUNCHER, LINK, TARGET)),
            ("apk", ("usr/local", DIR, b"")), ("apk", ("usr/local/bin", DIR, b"")),
            ("rpm", (BUILD_ID, LINK, TARGET)), ("rpm", (BUILD_ID, LINK, RELATIVE + b"\0")),
            ("rpm", (BUILD_ID[:-1], LINK, RELATIVE)), ("rpm", (BUILD_ID, FILE, RELATIVE)),
            ("rpm", (BUILD_ID + "/child", FILE, b"")),
        ):
            with self.subTest(family=family, path=entry[0]):
                self.reject(family, entry)

    def test_required_programs_and_controls(self):
        for family, controls in CONTROLS.items():
            records = BINARIES | controls
            self.assertEqual(collect(family, records.items())["control_files"], len(controls))
            for path in records:
                partial = records.copy()
                del partial[path]
                with self.subTest(family=family, omitted=path), self.assertRaises(ValueError):
                    collect(family, partial.items())
            for path, (mode, data) in controls.items():
                self.reject(family, (path, mode, b""))
                self.reject(family, (path, DIR, b""))
                self.reject(family, (path, EXEC if mode != EXEC else FILE, data))
            for path in ("control", "control/extra", "control/a/metadata"):
                self.reject(family, (path, FILE, b"metadata"))
        binary = next(iter(BINARIES))
        for mode, data in ((FILE, ELF), (DIR, b""), (EXEC, ELF[:-1]), (EXEC, b"bad" + ELF),
                           (EXEC, ELF[:4] + b"\x01" + ELF[5:]), (EXEC, ELF[:18] + b"\0\0")):
            self.reject("rpm", (binary, mode, data))

    def test_size_limits_cover_implicit_parents_and_all_regular_bytes(self):
        with patch.object(payload, "MAX_ENTRIES", 2):
            self.reject("deb", ("a/b/c", FILE, b""))
            self.reject("deb", ("a/b", FILE, b""), ("a", DIR, b""), ("c", FILE, b""))
        for limit, maximum, entry in (
            ("MAX_DEPTH", 2, ("a/b/c", DIR, b"")),
            ("MAX_PATH_BYTES", 4, ("a/b/c", DIR, b"")),
            ("MAX_FILE_BYTES", 3, ("data", FILE, b"1234")),
            ("MAX_BINARY_BYTES", len(ELF) - 1, (next(iter(BINARIES)), EXEC, ELF)),
        ):
            with self.subTest(limit=limit), patch.object(payload, limit, maximum):
                self.reject("rpm", entry)
        with patch.object(payload, "MAX_TOTAL_BYTES", 4):
            self.reject("deb", ("a", FILE, b"12"), ("control/control", FILE, b"123"))
        self.reject("apk", ("control/.PKGINFO", FILE, bytes((64 << 10) + 1)))
        self.reject("deb", ("control/preinst", EXEC, bytes((256 << 10) + 1)))


if __name__ == "__main__":
    unittest.main()
