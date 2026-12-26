"""Bind reviewed Linux AMD64 executables to a v5 source commit for offline rehearsal.

Use a trusted Go reader on Linux AMD64. Embedded build metadata supplements
the approved digests. It cannot prove reproducibility or toolchain adoption.
"""

from __future__ import annotations

from contextlib import ExitStack
from datetime import datetime, timezone
import hashlib
import os
from pathlib import Path
import re
import stat
import struct
import subprocess

if __package__:
    from . import native_verifier_process as verifier
    from . import package_binary_provenance_gate as provenance
    from . import v5_delivery_review as delivery
    from . import v5_package_payload as files
else:
    import native_verifier_process as verifier
    import package_binary_provenance_gate as provenance
    import v5_delivery_review as delivery
    import v5_package_payload as files


BINARIES = tuple(Path(path).name for path in provenance.BINARY_PATHS)
MODULES = {
    **{f"src/core/{name}/go.mod": name for name in BINARIES},
    "scripts/gosecscan/go.mod": "syswarden-gosecscan",
    "scripts/versionctl/go.mod": "syswarden.local/versionctl",
}
BASELINE = "go1.26.12"
EVALUATION = re.compile(r"go1\.27\.(?:0|[1-9][0-9]{0,8})")


def _output(command, environment):
    result = verifier.capture(command, environment, timeout=30)
    if result.returncode or result.stderr or not result.stdout:
        raise ValueError
    return result.stdout


def _source(repository, commit, go_version):
    def git(*args):
        return _output(
            ["git", "--no-replace-objects", "-c", "core.fsmonitor=false", "-C", str(repository), *args],
            {"PATH": "/usr/bin:/bin", "LC_ALL": "C", "GIT_NO_LAZY_FETCH": "1",
             "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null"},
        )

    # Compare the resolved commit too. A tag object can name a different commit.
    row = git("log", "-1", "--no-notes", "--no-show-signature", "--format=%H:%ct", commit, "--")
    match = re.fullmatch(commit.encode() + rb":([0-9]{1,12})\n", row)
    if not match:
        raise ValueError
    stamp = datetime.fromtimestamp(int(match[1]), timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    listing = git("ls-tree", "-r", "--full-tree", "--name-only", "-z", commit)
    paths = [name.decode() for name in listing.split(b"\0") if name.rsplit(b"/", 1)[-1] in (b"go.mod", b"go.work")]
    if not listing.endswith(b"\0") or sorted(paths) != sorted(["go.work", *MODULES]):
        raise ValueError

    directive = "go " + go_version[2:]
    workspace = delivery._committed(repository, commit, "go.work").decode()
    lines = [line.strip() for line in workspace.splitlines() if line.strip()]
    if lines != [directive, "use (", *(f"./src/core/{name}" for name in BINARIES), ")"]:
        raise ValueError
    for path, module in MODULES.items():
        data = delivery._committed(repository, commit, path).decode()
        pins = [line.strip() for line in data.splitlines()
                if re.match(r"^\s*(go|module|toolchain)(?:\s|\(|$)", line)]
        if pins != ["module " + module, directive]:
            raise ValueError
    return stamp, int(match[1]) * 1000


def _check_elf(fd, size, *, static_apk=False):
    # Check ELF64, little endian, the package type, EM_X86_64 and a file-backed executable
    # entry point. Go's build mode and OS must independently match below.
    header = os.pread(fd, 64, 0)
    if (len(header) != 64 or header[:7] != b"\x7fELF\x02\x01\x01" or header[7] not in (0, 3)
            or struct.unpack_from("<HHI", header, 16) != (2 if static_apk else 3, 62, 1)):
        raise ValueError
    entry, offset = struct.unpack_from("<QQ", header, 24)
    header_size, width, count = struct.unpack_from("<HHH", header, 52)
    if (not entry or header_size != 64 or offset < header_size or width != 56
            or not 1 <= count <= 64 or offset + count * width > size):
        raise ValueError
    segments = os.pread(fd, count * width, offset)
    if len(segments) != count * width:
        raise ValueError
    executable = False
    for kind, flags, start, address, _, length, memory, _ in struct.iter_unpack("<IIQQQQQQ", segments):
        if static_apk and kind in (2, 3):  # PT_DYNAMIC or PT_INTERP
            raise ValueError
        if kind == 1:  # PT_LOAD
            if length > memory or start + length > size:
                raise ValueError
            if flags & 1 and address <= entry < address + length:
                executable = True
    if not executable:
        raise ValueError


def _check_metadata(fd, name, go_version, commit, stamp, *, static_apk=False, module=None):
    if module is None:
        module = name
    # The bounded reader runs in another process. Keep our descriptor open
    # throughout the inspection and never give it a path from the archive.
    raw = _output(
        ["go", "version", "-m", "-json", f"/proc/{os.getpid()}/fd/{fd}"],
        {"PATH": os.environ.get("PATH", os.defpath), "GOWORK": "off", "GOENV": "off",
         "GOTOOLCHAIN": "local", "GOPROXY": "off", "GOTELEMETRY": "off", "GOMAXPROCS": "2"},
    )
    info = delivery.gate.decode_json(raw, "build information")
    main = info.get("Main")
    if (info.get("GoVersion") != go_version or info.get("Path") != name
            or not isinstance(main, dict) or main.get("Path") != module or "Replace" in main
            or not isinstance(info.get("Settings"), list)):
        raise ValueError
    required = {
        "-buildmode": "exe" if static_apk else "pie",
        "-compiler": "gc", "-trimpath": "true", "CGO_ENABLED": "0",
        "GOOS": "linux", "GOARCH": "amd64", "GOAMD64": "v1", "vcs": "git",
        "vcs.revision": commit, "vcs.time": stamp, "vcs.modified": "false",
    }
    settings = {}
    for item in info["Settings"]:
        delivery.gate.exact_keys(item, {"Key", "Value"}, "build setting")
        key, value = item["Key"], item["Value"]
        if (type(key) is not str or type(value) is not str or key in settings
                or key.startswith("vcs.") and key not in required):
            raise ValueError
        settings[key] = value
    if any(settings.get(key) != value for key, value in required.items()):
        raise ValueError


def _check_payload(payload, pins, go_version, commit, stamp, *, static_apk=False):
    with files._private_root(payload) as (parent, root), ExitStack() as stack:
        def opened(directory, name, *, binary=False):
            info = os.stat(name, dir_fd=directory, follow_symlinks=False)
            if info.st_dev != root.st_dev or info.st_uid != root.st_uid:
                raise ValueError
            if binary:
                if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                        or stat.S_IMODE(info.st_mode) not in (0o700, 0o750, 0o755)
                        or not 0 < info.st_size <= files.MAX_BINARY_BYTES):
                    raise ValueError
            elif not stat.S_ISDIR(info.st_mode):
                raise ValueError
            return stack.enter_context(files._opened(directory, name, info)), info

        for part in Path(provenance.BINARY_PATHS[0]).parent.parts:
            parent, _ = opened(parent, part)
        for name in BINARIES:
            fd, info = opened(parent, name, binary=True)
            digest = hashlib.sha256()
            remaining = info.st_size
            while remaining:
                chunk = os.read(fd, min(remaining, 1 << 20))
                if not chunk:
                    raise ValueError
                digest.update(chunk)
                remaining -= len(chunk)
            if os.read(fd, 1) or digest.hexdigest() != pins[name]:
                raise ValueError
            _check_elf(fd, info.st_size, static_apk=static_apk)
            _check_metadata(fd, name, go_version, commit, stamp, static_apk=static_apk)


def check_build(repository: Path, commit: str, payload: Path, executables: dict[str, str],
                go_version: str, *, attempted_ms: int, source_date_epoch: int, static_apk: bool = False) -> None:
    """Check all three executables from one approved, quiescent package export."""
    try:
        if (not isinstance(repository, Path) or not isinstance(payload, Path)
                or type(commit) is not str or not provenance.REVISION_PATTERN.fullmatch(commit)
                or commit == "0" * 40 or type(go_version) is not str
                or go_version != BASELINE and not EVALUATION.fullmatch(go_version)
                or type(executables) is not dict or executables.keys() != set(BINARIES)
                or type(static_apk) is not bool):
            raise ValueError
        pins = {name: delivery._require_pin(executables[name]) for name in BINARIES}
        stamp, committed_ms = _source(repository, commit, go_version)
        if type(source_date_epoch) is not int or committed_ms != source_date_epoch * 1000:
            raise ValueError
        # Compare the declared chronology. A Git timestamp does not establish
        # a trusted build clock, but an earlier migration attempt contradicts it.
        if type(attempted_ms) is not int or not 0 < committed_ms <= attempted_ms <= 253402300799999:
            raise ValueError
        _check_payload(payload, pins, go_version, commit, stamp, static_apk=static_apk)
    except (OSError, ValueError, RuntimeError, TypeError, KeyError, OverflowError, subprocess.SubprocessError):
        raise ValueError("migration build binding rejected") from None
