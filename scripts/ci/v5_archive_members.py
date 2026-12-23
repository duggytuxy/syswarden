"""Build the private export digest from bounded, decoded v5 package members.

Format readers validate framing, ownership and hard links. They omit archive
roots and reserve control/ for the control stream or the exact RPM main header.
The separately exported tree supplies the executable pins and content review.
"""

from __future__ import annotations

import hashlib
import re
import stat

if __package__:
    from . import v5_package_payload as payload
else:
    import v5_package_payload as payload


_COMPONENT = re.compile(r"[A-Za-z0-9._+-]{1,255}")
_DIRECTORY_MODES = (0o700, 0o750, 0o755)
_FILE_MODES = (0o600, 0o640, 0o644, 0o700, 0o750, 0o755)
_HOOK = ((0o755,), 256 << 10)
# Match package_deb_control_profile and apk_transition_payload_gate. Only the
# generated DEB checksums may be absent from these control inventories.
_CONTROLS = {
    "deb": {
        "control/control": ((0o644,), 256 << 10),
        "control/md5sums": ((0o644,), 256 << 10),
        "control/preinst": _HOOK,
        "control/postinst": _HOOK,
        "control/prerm": _HOOK,
    },
    "apk": {
        "control/.PKGINFO": ((0o600, 0o644), 64 << 10),
        **{f"control/.{when}-{action}": _HOOK for when in ("pre", "post")
           for action in ("install", "upgrade", "deinstall")},
    },
    "rpm": {"control/rpm-header": ((0o600,), payload.MAX_FILE_BYTES)},
}


def _member_digest(family: str, path: str, mode: int, content: bytes) -> str:
    permissions = stat.S_IMODE(mode)
    if path == "control" or family == "apk" and (path == "usr/local" or path.startswith("usr/local/")):
        raise ValueError("reserved package path")
    if path.startswith("control/"):
        profile = _CONTROLS[family].get(path)
        if (not profile or not stat.S_ISREG(mode) or permissions not in profile[0]
                or not 0 < len(content) <= profile[1]):
            raise ValueError("invalid package control")
    if path in payload._LAUNCHERS and not stat.S_ISLNK(mode):
        raise ValueError("invalid launcher type")
    if path == "usr/lib/.build-id" or path.startswith("usr/lib/.build-id/"):
        if family != "rpm" or not (stat.S_ISLNK(mode) or stat.S_ISDIR(mode)
                                   and re.fullmatch(r"usr/lib/\.build-id(?:/[0-9a-f]{2})?", path)):
            raise ValueError("invalid build ID entry")
    binary = path in payload._BINARIES
    if binary and (not stat.S_ISREG(mode) or not permissions & stat.S_IXUSR
                   or not content.startswith(b"\x7fELF\x02\x01") or content[18:20] != b"\x3e\x00"):
        raise ValueError("invalid Linux AMD64 executable")
    if stat.S_ISREG(mode):
        limit = payload.MAX_BINARY_BYTES if binary else payload.MAX_FILE_BYTES
        if permissions not in _FILE_MODES or len(content) > limit:
            raise ValueError("invalid package file")
        return hashlib.sha256(content).hexdigest()
    if stat.S_ISDIR(mode) and permissions in _DIRECTORY_MODES and not content:
        return "-"
    if (stat.S_ISLNK(mode) and permissions == 0o777
            and len(content) <= payload.MAX_PATH_BYTES and content.isascii()):
        return payload._target_digest(path, content.decode("ascii"))
    raise ValueError("invalid package member")


class ArchiveInventory:
    """Collect one archive without opening paths or retaining member bodies."""

    def __init__(self, family: str):
        if type(family) is not str or family not in _CONTROLS:
            raise ValueError("unsupported package family")
        self._family = family
        self._records = {}
        self._explicit = set()
        self._total = 0

    def add(self, path: str, mode: int, content: bytes) -> None:
        """Accept a relative name, full Linux mode and literal member bytes."""
        if (type(path) is not str or len(path) > payload.MAX_PATH_BYTES
                or type(mode) is not int or not 0 <= mode <= 0o177777 or type(content) is not bytes):
            raise ValueError("invalid package member fields")
        parts = path.split("/")
        if len(parts) > payload.MAX_DEPTH or any(
                part in (".", "..") or not _COMPONENT.fullmatch(part) for part in parts):
            raise ValueError("invalid package path")
        if path in self._explicit or path in self._records and not stat.S_ISDIR(mode):
            raise ValueError("duplicate or conflicting package member")

        # A child implies its parents. A later directory entry supplies its
        # actual mode once, regardless of the ordering chosen by the packager.
        parents = {}
        for depth in range(1, len(parts)):
            parent = "/".join(parts[:depth])
            existing = self._records.get(parent)
            if (parent in payload._BINARIES or parent in payload._LAUNCHERS
                    or existing and not stat.S_ISDIR(existing[0])):
                raise ValueError("invalid package ancestor")
            if not existing:
                permissions = 0o700 if parent == "control" else 0o755
                parents[parent] = (stat.S_IFDIR | permissions, 0, "-", None)

        count = len(self._records) + len(parents) + (path not in self._records)
        total = self._total + (len(content) if stat.S_ISREG(mode) else 0)
        if count > payload.MAX_ENTRIES or total > payload.MAX_TOTAL_BYTES:
            raise ValueError("package inventory limit exceeded")
        digest = _member_digest(self._family, path, mode, content)
        # Check decoded controls and data independently of the export.
        # Executable review belongs to the pinned binary comparison.
        if path not in payload._BINARIES:
            payload.inventory.inventory_entry(path, content, payload=True)
        self._records.update(parents)
        self._records[path] = (mode, len(content), digest, None)
        self._explicit.add(path)
        self._total = total

    def summary(self) -> dict:
        """Return the export digest and counts only for a complete inventory."""
        required = payload._BINARIES.keys() | _CONTROLS[self._family].keys()
        if required - {"control/md5sums"} - self._explicit:
            raise ValueError("incomplete package inventory")
        return payload._summary(self._records)
