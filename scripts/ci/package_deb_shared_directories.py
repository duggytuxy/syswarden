#!/usr/bin/env python3
"""Remove shared directory ownership from an unsigned FPM Debian package."""

import argparse
import gzip
import hashlib
import os
from pathlib import Path, PurePosixPath
import shutil
import stat
import subprocess
import tarfile
import tempfile


AR_MEMBERS = ["debian-binary", "control.tar.gz", "data.tar.gz"]
POLICY = Path(__file__).with_name("package_deb_shared_parent_custody.sh")


def shared_paths() -> tuple[str, ...]:
    policy = POLICY.read_text(encoding="ascii")
    delim = "SYSWARDEN_DEB_SHARED_PARENTS"
    start = "cat <<'" + delim + "'\n"
    if policy.count(start) != 1:
        raise ValueError("DEB shared parent inventory is unavailable")
    body, end, _ = policy.split(start)[1].partition("\n" + delim + "\n")
    paths = body.splitlines()
    if not end or not paths or len(paths) != len(set(paths)):
        raise ValueError("DEB shared parent inventory is ambiguous")
    for path in paths:
        parent = PurePosixPath(path)
        if not path.startswith("/") or str(parent) != path or path == "/" or ".." in parent.parts:
            raise ValueError("DEB shared parent inventory has an invalid path")
        if str(parent.parent) != "/" and str(parent.parent) not in paths[:paths.index(path)]:
            raise ValueError("DEB shared parent inventory is missing an ancestor")
    return tuple(path[1:] for path in paths)


def inventory(archive: Path) -> dict:
    members = {}
    with tarfile.open(archive, "r:") as source:
        for member in source:
            name = member.name.removeprefix("./")
            if not name or str(PurePosixPath(name)) != name or name.startswith("/") or ".." in PurePosixPath(name).parts or name in members:
                raise ValueError("DEB payload contains an ambiguous path")
            if not (member.isfile() or member.isdir() or member.issym()):
                raise ValueError("DEB payload has an unsupported member")
            digest = None
            if member.isfile():
                with source.extractfile(member) as data:
                    digest = hashlib.file_digest(data, "sha256").hexdigest()
            members[name] = (member.get_info(), member.pax_headers, digest)
    return members


def check_container(package: Path) -> None:
    members = subprocess.check_output(["ar", "t", package], text=True).splitlines()
    if members != AR_MEMBERS or subprocess.check_output(["ar", "p", package, "debian-binary"]) != b"2.0\n":
        raise ValueError("expected an unsigned FPM DEB with gzip control and data members")


def normalize(package: Path) -> None:
    package = package.absolute()
    original = package.lstat()
    if not stat.S_ISREG(original.st_mode) or original.st_nlink != 1:
        raise ValueError("DEB must be a single-link regular file")
    check_container(package)
    shared = set(shared_paths()) | {"."}
    with tempfile.TemporaryDirectory(prefix=".syswarden-deb-", dir=package.parent) as directory:
        work = Path(directory)
        compressed, raw, candidate = work / "data.tar.gz", work / "data.tar", work / "candidate.deb"
        with compressed.open("xb") as output:
            subprocess.run(["ar", "p", package, compressed.name], stdout=output, check=True)
        with gzip.open(compressed, "rb") as source, raw.open("xb") as output:
            shutil.copyfileobj(source, output)
        before = inventory(raw)
        original_names = []
        for path in sorted(shared):
            if path not in before or before[path][0]["type"] != tarfile.DIRTYPE:
                raise ValueError("expected an explicit shared directory in FPM payload: " + path)
            original_names.append(before[path][0]["name"].rstrip("/") + "/")
        subprocess.run(["tar", "--delete", "--no-recursion", "--file", raw, "--", *original_names], check=True)
        retained = {path: member for path, member in before.items() if path not in shared}
        after = inventory(raw)
        if list(after) != list(retained) or after != retained:
            raise ValueError("DEB payload changed outside the shared directory headers")
        with compressed.open("wb") as file, gzip.GzipFile(filename="", fileobj=file, mode="wb", compresslevel=6, mtime=0) as output, raw.open("rb") as source:
            shutil.copyfileobj(source, output)
        shutil.copyfile(package, candidate)
        subprocess.run(["ar", "rD", candidate, compressed.name], cwd=work, check=True)
        check_container(candidate)
        if subprocess.check_output(["ar", "p", package, "control.tar.gz"]) != subprocess.check_output(["ar", "p", candidate, "control.tar.gz"]):
            raise ValueError("DEB control archive changed")
        current = package.lstat()
        if (original.st_dev, original.st_ino, original.st_ctime_ns) != (current.st_dev, current.st_ino, current.st_ctime_ns):
            raise ValueError("original unsigned DEB changed during processing")
        os.chmod(candidate, stat.S_IMODE(original.st_mode))
        os.utime(candidate, ns=(original.st_atime_ns, original.st_mtime_ns))
        with candidate.open("rb") as source:
            os.fsync(source.fileno())
        os.replace(candidate, package)
        parent = os.open(package.parent, os.O_DIRECTORY | os.O_RDONLY)
        try:
            os.fsync(parent)
        finally:
            os.close(parent)


def prepare_hooks(source: Path, destination: Path, package: str) -> None:
    if package not in {"syswarden", "syswarden-base"}:
        raise ValueError("unknown DEB package identity")
    custody = POLICY.read_text(encoding="ascii")
    shared_paths()
    destination.mkdir(mode=0o700)
    for hook in ("preinst", "postinst", "prerm", "postrm"):
        original = source / (hook + ".sh")
        output = destination / original.name
        if hook in {"postinst", "prerm"}:
            shutil.copyfile(original, output)
        else:
            script = original.read_text(encoding="utf-8")
            shebang, newline, body = script.partition("\n")
            if shebang != "#!/bin/sh" or not newline:
                raise ValueError("invalid generated maintainer script")
            command = f'[ "${{DPKG_MAINTSCRIPT_PACKAGE:-}}" = "{package}" ] || exit 1'
            if hook == "preinst":
                anchor = "    printf '%s\\n' 'SYSwarden fresh installation: pre-install host mutation deferred.'"
                if body.count(anchor) != 1:
                    raise ValueError("DEB fresh pre-install boundary is ambiguous")
                fresh = [
                    "    " + command,
                    "    for launcher in /usr/local/bin/syswarden /usr/local/bin/syswarden-tui; do",
                    '        if [ -e "$launcher" ] || [ -L "$launcher" ]; then',
                    """            printf 'Preserving an existing launcher before fresh DEB unpack: %s\\n' "$launcher" >&2""",
                    "            exit 1",
                    "        fi",
                    "    done",
                    "    syswarden_deb_prepare_shared_parents / " + package + " || exit 1",
                ]
                body = body.replace(anchor, "\n".join(fresh))
            else:
                # Active and finalizing barriers stay durable until directory
                # retirement succeeds. An unmarked retry first proves closure.
                boundaries = {
                    "syswarden_assert_external_removal_terminal || return 1\n    syswarden_attest_removal_marker \"${syswarden_active_barrier}\" || return 1": "return 1",
                    "syswarden_assert_external_removal_terminal || return 1\n    syswarden_attest_finalizing_marker || return 1": "return 1",
                    "syswarden_resume_unmarked_terminal_state || exit 1": "exit 1",
                }
                for anchor, refusal in boundaries.items():
                    if body.count(anchor) != 1:
                        raise ValueError("DEB terminal removal boundary is ambiguous")
                    end = body.index(anchor) + len(anchor)
                    start = body.rfind("\n", 0, end) + 1
                    indent = body[start:end]
                    indent = indent[:len(indent) - len(indent.lstrip())]
                    retire = f"syswarden_deb_retire_shared_parents / {package} || {refusal}"
                    guard = command.replace("exit 1", refusal)
                    body = body[:end] + "\n" + indent + guard + "\n" + indent + retire + body[end:]
            output.write_text(shebang + "\n" + custody + "\n" + body, encoding="utf-8")
        output.chmod(0o755)
        timestamp = original.stat().st_mtime_ns
        os.utime(output, ns=(timestamp, timestamp))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--prepare-hooks", nargs=3, metavar=("SOURCE", "DESTINATION", "PACKAGE"))
    parser.add_argument("package", type=Path, nargs="?")
    args = parser.parse_args()
    try:
        if args.prepare_hooks and args.package is None:
            source, destination, identity = args.prepare_hooks
            prepare_hooks(Path(source), Path(destination), identity)
        elif args.package is not None and not args.prepare_hooks:
            normalize(args.package)
        else:
            parser.error("supply exactly one unsigned DEB or --prepare-hooks")
    except (OSError, ValueError, tarfile.TarError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"DEB shared directory preparation failed: {error}\n")
