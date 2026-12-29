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


def status_snapshot(raw: bytes, installed: bytes | None) -> tuple[bytes, dict[str, bytes]]:
    """Recover the signed columns and the complete unrelated paragraphs from the same copy."""
    if type(raw) is not bytes or not raw.endswith(b"\n") or len(raw) > MAX_DATABASE_BYTES:
        raise ValueError("invalid Debian status database size or termination")
    columns = ("package", "version", "architecture", "status")
    packages = {}
    metadata = {}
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
    if packages.pop("syswarden", None) != installed:
        raise ValueError("status database differs from the observed installation")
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

    def check_installed_paths(self, raw: bytes) -> None:
        """Match dpkg's path list without following any installed or archived path."""
        # The archive reader omits a root marker. Accept it only as a leading row.
        rows = raw.removeprefix(b"/.\n").split(b"\n", len(self.paths) + 1)
        if len(rows) != len(self.paths) + 1 or rows[-1] or set(rows[:-1]) != self.paths:
            raise ValueError("installed path inventory differs from the Debian archive")


def migration_members(data: bytes, *, source: bool) -> MigrationMembers:
    """Return file digests only after validating the complete original or candidate DEB."""
    if type(source) is not bool:
        raise ValueError("invalid DEB role")
    hooks = {}
    catalog = None
    inventory = ArchiveInventory("deb")
    executables = {}
    paths = set()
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
        if not name.startswith("control/"):
            paths.add(b"/" + name.encode("ascii"))
        if name in ("control/preinst", "control/postinst", "control/prerm"):
            hooks[name.split("/")[1]] = hashlib.sha256(content).hexdigest()
        if name in payload._BINARIES:
            executables[payload._BINARIES[name]] = hashlib.sha256(content).hexdigest()
        if name == "control/control":
            _check_control(content, history.SOURCE if source else history.TARGET)
        elif name == "opt/syswarden/signatures.json":
            if not stat.S_ISREG(mode) or not content:
                raise ValueError("invalid DEB catalog")
            catalog = hashlib.sha256(content).hexdigest()
            required.remove(name)

    read = archive.read_deb_source if source else archive.read_deb
    read(data, add)
    # Only finalize after both gzip trailers and the complete ar boundary.
    # This also requires the three AMD64 programs and the common DEB hooks.
    inventory.summary()
    if required or catalog is None or len(hooks) != (4 if source else 3):
        raise ValueError("incomplete DEB payload")
    return MigrationMembers(executables, hooks, catalog, frozenset(paths))


def check_source(data: bytes) -> dict[str, str]:
    """Return program digests only after checking the entire published AMD64 DEB."""
    return migration_members(data, source=True).programs


def check_target(data: bytes) -> None:
    """Check the selected, independently authenticated syswarden 5.00.0 DEB."""
    migration_members(data, source=False)
