"""Check the two full DEB identities in an offline migration comparison.

The source reader pins the original v4.10.4 bytes before decoding. The caller
must authenticate the candidate with the delivery and archive comparisons.
No member is installed, opened by path or executed.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import re
import stat

if __package__:
    from . import v5_archive_tar as archive
    from . import v5_migration_history as history
    from . import v5_package_payload as payload
    from .v5_archive_members import ArchiveInventory
else:
    import v5_archive_tar as archive
    import v5_migration_history as history
    import v5_package_payload as payload
    from v5_archive_members import ArchiveInventory


MAX_DATABASE_BYTES = 16 << 20


def _control_fields(data: bytes, scalar) -> dict[str, str]:
    """Read one bounded paragraph. Description and other nonidentity fields may continue."""
    if len(data) > 1 << 20 or not data.endswith(b"\n"):
        raise ValueError("invalid Debian paragraph length or termination")
    text = data.decode("utf-8")
    if re.search(r"[\x00-\x08\x0b-\x1f\x7f-\x9f\u2028\u2029]", text):
        raise ValueError("invalid DEB control character")
    fields = {}
    previous = None
    for line in text.rstrip("\n").split("\n"):
        if line.startswith((" ", "\t")):
            if previous is None or previous in scalar:
                raise ValueError("ambiguous DEB identity continuation")
            continue
        key, separator, value = line.partition(":")
        if not separator or not re.fullmatch(r"[a-zA-Z0-9_-]+", key) or key.lower() in fields:
            raise ValueError("malformed or duplicate DEB control field")
        previous = key.lower()
        fields[previous] = value.strip(" \t")
    return fields


def _check_control(data: bytes, release: str) -> None:
    if len(data) > 64 << 10:
        raise ValueError("invalid DEB control length")
    expected = {"package": "syswarden", "version": release.removeprefix("v"), "architecture": "amd64"}
    fields = _control_fields(data, expected)
    if any(fields.get(key) != value for key, value in expected.items()):
        raise ValueError("unexpected DEB identity")


def _conffile_paths(paragraph: bytes):
    """Read active dpkg conffile names only. The package defaults are not the installed bytes."""
    inside = False
    for line in paragraph.split(b"\n"):
        if not line.startswith((b" ", b"\t")):
            field, _, value = line.partition(b":")
            inside = field.lower() == b"conffiles"
            if inside and value.strip():
                raise ValueError("unexpected inline conffile")
        elif inside:
            entry = re.fullmatch(rb" (/[^\s\\]{1,4095}) [0-9a-f]{32}( obsolete)?", line)
            if not entry or any(part in (b"", b".", b"..") for part in entry[1][1:].split(b"/")):
                raise ValueError("invalid or unsupported conffile")
            if entry[2] is None:
                yield entry[1]


def _conffile_metadata(raw: bytes, paths: set[bytes]) -> None:
    """Keep local permissions and numeric owners from the independent administrator inventory."""
    if not raw.endswith(b"\n") or len(raw) > MAX_DATABASE_BYTES:
        raise ValueError("invalid conffile metadata inventory")
    for path, row in zip(sorted(paths), raw[:-1].split(b"\n", len(paths)), strict=True):
        kind, mode, owner, group, target, recorded = row.split(b"\t", 5)
        if (kind != b"file" or target != b"-" or recorded != path or not re.fullmatch(rb"[0-7]{4}", mode)
                or any(not re.fullmatch(rb"0|[1-9][0-9]{0,9}", value) or int(value) >= 0xffffffff
                       for value in (owner, group))):
            raise ValueError("unexpected installed conffile metadata")


def status_snapshot(raw: bytes, installed: bytes | None, *, conffiles: bytes | None = None,
                    conffile_metadata: bytes | None = None) -> tuple[bytes, dict[str, bytes]]:
    """Recover the signed columns and the complete unrelated paragraphs from the same copy."""
    if type(raw) is not bytes or not raw.endswith(b"\n") or len(raw) > MAX_DATABASE_BYTES:
        raise ValueError("invalid Debian status database size or termination")
    columns = ("package", "version", "architecture", "status")
    packages = {}
    metadata = {}
    paths = set()
    offset = 0
    while offset < len(raw):
        end = raw.find(b"\n\n", offset)
        if end == -1:
            end = len(raw) - 1
        paragraph = raw[offset:end + 1]
        fields = _control_fields(paragraph, columns)
        offset = end + 2
        name = fields.get("package")
        if (not name or name in packages or name == "syswarden-base" or len(packages) >= 32768
                or any("\t" in fields.get(key, "") for key in columns)):
            raise ValueError("ambiguous Debian status identity")
        # Neither preflight nor interruption has a signed installed version.
        # Exclude only the full package at those observations.
        if name == "syswarden" and installed is None:
            packages[name] = None
            continue
        if not all(fields.get(key) for key in columns):
            raise ValueError("incomplete Debian status fields")
        packages[name] = ("\t".join(fields[key] for key in columns) + "\n").encode("ascii")
        if name != "syswarden":
            metadata[name] = hashlib.sha256(paragraph).digest()
            if conffiles is not None:
                for path in _conffile_paths(paragraph):
                    if path in paths or len(paths) >= 32768:
                        raise ValueError("ambiguous conffile inventory")
                    paths.add(path)
    if packages.pop("syswarden", None) != installed:
        raise ValueError("status database differs from the observed installation")
    if conffiles is not None:
        if not paths or not conffiles.endswith(b"\n"):
            raise ValueError("incomplete installed conffile inventory")
        rows = conffiles[:-1].split(b"\n", len(paths))
        for path, row in zip(sorted(paths), rows, strict=True):
            if (not re.fullmatch(rb"[0-9a-f]{64}", row[:64]) or row[:64] == b"0" * 64
                    or row[64:] != b"  " + path):
                raise ValueError("installed conffile inventory differs from the dpkg database")
    if conffile_metadata is not None:
        if conffiles is None:
            raise ValueError("conffile metadata requires installed checksums")
        _conffile_metadata(conffile_metadata, paths)
    return b"".join(packages[name] for name in sorted(packages)), metadata


def status_inventory(raw: bytes, installed: bytes | None) -> bytes:
    """Project a complete dpkg status copy into the signed inventory's four columns."""
    return status_snapshot(raw, installed)[0]


@dataclass(frozen=True)
class MigrationMembers:
    programs: dict[str, str]
    hooks: dict[str, str]
    catalog: str
    paths: frozenset[bytes]
    checksums: bytes
    metadata: bytes

    def check_installed_paths(self, raw: bytes) -> None:
        """Match dpkg's path list without following any installed or archived path."""
        # The archive reader omits a root marker. Accept it only as a leading row.
        rows = raw.removeprefix(b"/.\n").split(b"\n", len(self.paths) + 1)
        if len(rows) != len(self.paths) + 1 or rows[-1] or set(rows[:-1]) != self.paths:
            raise ValueError("installed path inventory differs from the Debian archive")


def migration_members(data: bytes, *, source: bool) -> MigrationMembers:
    """Return file observations only after validating the complete original or candidate DEB."""
    if type(source) is not bool:
        raise ValueError("invalid DEB role")
    hooks = {}
    catalog = None
    inventory = ArchiveInventory("deb")
    executables = {}
    paths = set()
    files = {}
    metadata = {}
    required = {"opt/syswarden/signatures.json"}
    if source:
        required.add("control/postrm")

    def add(name, mode, content):
        nonlocal catalog
        # The published v4 package had a fourth hook. Keep its exception
        # local to the pinned source and the shared v5 inventory unchanged.
        if source and name == "control/postrm":
            if mode != stat.S_IFREG | 0o755 or not content:
                raise ValueError("invalid historical DEB postrm")
            hooks["postrm"] = hashlib.sha256(content).hexdigest()
            required.remove(name)
            return
        inventory.add(name, mode, content)
        if name.startswith("control/"):
            if name in ("control/preinst", "control/postinst", "control/prerm"):
                hooks[name.split("/")[1]] = hashlib.sha256(content).hexdigest()
            elif name == "control/control":
                _check_control(content, history.SOURCE if source else history.TARGET)
            return
        path = b"/" + name.encode("ascii")
        paths.add(path)
        # Tar validation already checked root ownership. Never use a shared
        # directory entry as evidence of product ownership or follow a link.
        if not stat.S_ISDIR(mode):
            kind, target = (b"link", content) if stat.S_ISLNK(mode) else (b"file", b"-")
            permissions = f"{stat.S_IMODE(mode):04o}".encode("ascii")
            metadata[path] = b"\t".join((kind, permissions, b"0", b"0", target, path)) + b"\n"
        if stat.S_ISREG(mode):
            files[path] = hashlib.sha256(content).hexdigest()
            if name in payload._BINARIES:
                executables[payload._BINARIES[name]] = files[path]
        if name == "opt/syswarden/signatures.json":
            if not stat.S_ISREG(mode) or not content:
                raise ValueError("invalid DEB catalog")
            catalog = files[path]
            required.remove(name)

    read = archive.read_deb_source if source else archive.read_deb
    read(data, add)
    # Only finalize after both gzip trailers and the complete ar boundary.
    # This also requires the three AMD64 programs and the common DEB hooks.
    inventory.summary()
    if required or catalog is None or len(hooks) != (4 if source else 3):
        raise ValueError("incomplete DEB payload")
    checksums = b"".join(files[path].encode("ascii") + b"  " + path + b"\n" for path in sorted(files))
    return MigrationMembers(executables, hooks, catalog, frozenset(paths), checksums,
                            b"".join(metadata[path] for path in sorted(metadata)))


def check_source(data: bytes) -> dict[str, str]:
    """Return program digests only after checking the entire published AMD64 DEB."""
    return migration_members(data, source=True).programs


def check_target(data: bytes) -> None:
    """Check the selected, independently authenticated syswarden 5.00.0 DEB."""
    migration_members(data, source=False)
