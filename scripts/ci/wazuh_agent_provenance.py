#!/usr/bin/env python3
"""Check an offline Wazuh release against the independently approved vendor key.

Use --directory with vendor.asc, InRelease, Packages.gz and the two exact
packages below. A detached signature goes in InRelease.gpg beside the signed
Release bytes in InRelease. Both packages must match the reviewed CLI inventory.
No installation, enrollment, repository configuration or network lookup occurs.
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
import zlib

FINGERPRINT = "0DCFCA5547B19D2A6099506096B3EE5F29111145"
VERSION = "5.0.0-1"
DEB = "wazuh-agent_5.0.0_amd64.deb"
RPM = "wazuh-agent-5.0.0.x86_64.rpm"
DEB_PATH = "pool/main/w/wazuh-agent/" + DEB
INDEX = "main/binary-amd64/Packages.gz"
# Public artifact sizes and SHA-512 digests reviewed for the Linux AMD64 CLI.
# Keep these independent of the supplied package directory and signed index.
APPROVED = {
    DEB: (15922628, "9f7b3fd1362716d474c49b469dbf30eede2989bd63449668a719a6a124d4718f"
                    "b9303b0a21df7e5b9b4e96610b7a756fc7dbde71b64a6a695de2e205d74cb2c6"),
    RPM: (13332741, "75b7cdee0136d044cf66081119de4b2088798342c4c366fe252834409424c408"
                    "6258e7b46a7270741017706392f899a6e7e25891487c334f2a1f09ee7d6a18f4"),
}
LIMITS = {"vendor.asc": 128 << 10, "InRelease": 2 << 20, "InRelease.gpg": 64 << 10,
          "Packages.gz": 16 << 20, DEB: 256 << 20, RPM: 256 << 20}
MAX_INDEX = 64 << 20


class Refused(ValueError):
    """Only fixed diagnostics may reach the caller."""


def require(condition, reason):
    if not condition:
        raise Refused(reason)


def snapshot(directory: int, root: Path, name: str) -> dict:
    """Hash and stage one bounded input without following links."""
    before = os.stat(name, dir_fd=directory, follow_symlinks=False)
    require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and
            before.st_uid == os.geteuid() and not before.st_mode & 0o022 and
            0 < before.st_size <= LIMITS[name], "Unsafe or oversized input")
    sha256, sha512 = hashlib.sha256(), hashlib.sha512()
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
    with os.fdopen(fd, "rb") as source, (root / name).open("xb") as target:
        require(os.path.samestat(before, os.fstat(fd)), "Input changed while opening")
        remaining = before.st_size
        while remaining:
            block = source.read(min(remaining, 1 << 20))
            require(block, "Truncated input")
            target.write(block)
            sha256.update(block)
            sha512.update(block)
            remaining -= len(block)
        current = os.stat(name, dir_fd=directory, follow_symlinks=False)
        require(not source.read(1) and os.path.samestat(before, current) and
                before.st_ctime_ns == current.st_ctime_ns, "Input changed during capture")
    return {"filename": name, "bytes": before.st_size, "sha256": sha256.hexdigest(),
            "sha512": sha512.hexdigest()}


def run(root: Path, tool: str, *args: str) -> str:
    env = {"HOME": str(root), "GNUPGHOME": str(root), "TMPDIR": str(root),
           "PATH": "/usr/bin:/bin", "LC_ALL": "C", "DPKG_DEB_THREADS_MAX": "2"}
    with tempfile.TemporaryFile(dir=root) as output:
        try:
            subprocess.run(["/usr/bin/" + tool, *args], env=env, cwd=root, check=True,
                           timeout=45, stdin=subprocess.DEVNULL, stdout=output,
                           stderr=subprocess.DEVNULL)
        except (OSError, subprocess.SubprocessError) as error:
            raise Refused(tool + " verification step failed") from error
        output.seek(0)
        data = output.read((256 << 10) + 1)
        require(len(data) <= 256 << 10, "Excessive verifier output")
        return data.decode("utf-8")


def verify_key(root: Path) -> None:
    key = (root / "vendor.asc").read_bytes().strip()
    require(key.startswith(b"-----BEGIN PGP PUBLIC KEY BLOCK-----") and
            key.endswith(b"-----END PGP PUBLIC KEY BLOCK-----") and
            key.count(b"-----BEGIN ") == key.count(b"-----END ") == 1,
            "Expected one armored vendor public key")
    flags = ("--no-options", "--batch", "--no-autostart", "--no-auto-key-retrieve",
             "--no-auto-key-locate", "--homedir", str(root))
    listing = run(root, "gpg", *flags, "--with-colons", "--with-fingerprint",
                  "--show-keys", "vendor.asc")
    rows = [line.split(":") for line in listing.splitlines()]
    primary = [i for i, row in enumerate(rows) if row[0] in ("pub", "sec", "ssb")]
    require(len(primary) == 1, "Expected exactly one vendor primary")
    i = primary[0]
    require(rows[i][0] == "pub" and len(rows[i]) > 1 and rows[i][1] not in ("e", "r", "i", "d")
            and i + 1 < len(rows) and rows[i + 1][0] == "fpr" and
            rows[i + 1][9:10] == [FINGERPRINT], "Unapproved vendor primary")
    run(root, "gpg", *flags, "--output", "vendor.gpg", "--dearmor", "vendor.asc")


def verify_release(root: Path, clear: bool) -> bytes:
    arguments = ("--output", "Release", "InRelease") if clear else ("InRelease.gpg", "InRelease")
    status = run(root, "gpgv", "--keyring", str(root / "vendor.gpg"),
                 "--status-fd", "1", *arguments)
    records = {}
    for line in status.splitlines():
        fields = line.split()
        require(len(fields) >= 2 and fields[0] == "[GNUPG:]" and fields[1] in {
            "NEWSIG", "KEY_CONSIDERED", "SIG_ID", "GOODSIG", "VALIDSIG",
            "PLAINTEXT", "PLAINTEXT_LENGTH", "TRUST_UNDEFINED", "TRUST_FULLY",
            "TRUST_ULTIMATE"}, "Unexpected signature status")
        records.setdefault(fields[1], []).append(fields[2:])
    require(all(len(records.get(tag, [])) == 1 for tag in ("NEWSIG", "GOODSIG", "VALIDSIG")),
            "Missing or ambiguous release signature")
    valid = records["VALIDSIG"][0]
    require(len(valid) == 10 and valid[0] == valid[9] == FINGERPRINT and
            valid[7] in ("8", "9", "10") and valid[8] == ("01" if clear else "00") and
            records["GOODSIG"][0][:1] == [FINGERPRINT[-16:]], "Unapproved release signer or digest")
    # Use only the text emitted by gpgv for a clear-signed message.
    with (root / ("Release" if clear else "InRelease")).open("rb") as stream:
        raw = stream.read(LIMITS["InRelease"] + 1)
    require(0 < len(raw) <= LIMITS["InRelease"], "Invalid release size")
    return raw


def paragraphs(data: bytes):
    """Read Debian control fields with explicit continuation and duplicate checks."""
    text = data.decode("utf-8").replace("\r\n", "\n")
    require("\r" not in text and "\0" not in text, "Invalid Debian metadata")
    fields = {}
    key = ""
    for line in text.split("\n"):
        if not line:
            if fields:
                yield {name: "\n".join(value) for name, value in fields.items()}
            fields = {}
            key = ""
        elif line.startswith((" ", "\t")):
            require(key, "Unexpected continuation")
            fields[key].append(line.strip())
        else:
            name, sep, value = line.partition(":")
            key = name.lower()
            require(sep and re.fullmatch(r"[a-z0-9][a-z0-9-]*", key) and key not in fields,
                    "Ambiguous Debian field")
            fields[key] = [value.strip()]
    if fields:
        yield {name: "\n".join(value) for name, value in fields.items()}


def verify_deb(root: Path, release: bytes, index: dict, deb: dict) -> None:
    metadata = list(paragraphs(release))
    require(len(metadata) == 1, "Ambiguous signed release")
    entries = [line.split() for line in metadata[0].get("sha256", "").splitlines()]
    require([parts for parts in entries if parts and parts[-1] == INDEX] ==
            [[index["sha256"], str(index["bytes"]), INDEX]], "Packages.gz binding failed")
    with gzip.open(root / "Packages.gz", "rb") as archive:
        raw = archive.read(MAX_INDEX + 1)
    require(len(raw) <= MAX_INDEX, "Uncompressed package index exceeds its bound")
    expected = {"package": "wazuh-agent", "architecture": "amd64", "version": VERSION,
                "filename": DEB_PATH, "sha256": deb["sha256"], "size": str(deb["bytes"])}
    found = False
    for row in paragraphs(raw):
        if row.get("filename") == DEB_PATH or all(row.get(k) == expected[k] for k in
                                                  ("package", "architecture", "version")):
            require(not found and all(row.get(k) == v for k, v in expected.items()),
                    "Ambiguous or mismatched Debian package")
            found = True
    require(found, "Debian package missing from signed index")
    result = run(root, "dpkg-deb", "--show", r"--showformat=${Package}\t${Architecture}\t${Version}\n", DEB)
    require(result == f"wazuh-agent\tamd64\t{VERSION}\n", "Wrong Debian archive identity")


def verify_rpm(root: Path) -> None:
    db = root / "rpmdb"
    db.mkdir(mode=0o700)
    flags = ("--noplugins", "--dbpath", str(db), "--define", "_keyring rpmdb",
             "--define", "_pkgverify_level all")
    run(root, "rpmkeys", *flags, "--import", "vendor.asc")
    # Refuse non-package manifests before passing the fixed filename to rpmkeys.
    identity = run(root, "rpm", *flags, "--query", "--package", "--nomanifest",
                   "--queryformat", r"%{NAME}\t%{ARCH}\t%{EPOCHNUM}\t%{VERSION}-%{RELEASE}\n", RPM)
    require(identity == f"wazuh-agent\tx86_64\t0\t{VERSION}\n", "Wrong RPM archive identity")
    output = run(root, "rpmkeys", *flags, "--checksig", "--verbose", RPM)
    signatures = []
    for line in output.splitlines():
        line = line.strip()
        if line == RPM + ":" or re.fullmatch(r"(Header|Payload|Legacy) \w+( ALT)? digest: OK", line):
            continue
        match = re.fullmatch(r"(Header|Legacy|Payload) OpenPGP V[34] RSA/SHA(256|384|512) "
                             r"signature, key fingerprint: ([0-9a-fA-F]{40}): OK", line)
        require(match and match[3].upper() == FINGERPRINT, "Unapproved RPM verification result")
        signatures.append(match[1])
    # RPM calls a signature covering both the main header and payload Legacy.
    require(sorted(signatures) in (["Header", "Legacy"], ["Header", "Payload"]),
            "Require both header and payload OpenPGP signatures")


def verify(directory: Path) -> dict:
    require(directory.absolute() == directory.resolve(strict=True), "Refuse input directory aliases")
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(fd)
        require(info.st_uid == os.geteuid() and not info.st_mode & 0o077,
                "Require a private input directory")
        with tempfile.TemporaryDirectory(prefix="wazuh-verify-", dir="/tmp") as work:
            root = Path(work)
            snapshot(fd, root, "vendor.asc")
            snapshot(fd, root, "InRelease")
            clear = (root / "InRelease").read_bytes().startswith(b"-----BEGIN PGP SIGNED MESSAGE-----")
            if not clear:
                snapshot(fd, root, "InRelease.gpg")
            index = snapshot(fd, root, "Packages.gz")
            deb = snapshot(fd, root, DEB)
            rpm = snapshot(fd, root, RPM)
            for package in (deb, rpm):
                require((package["bytes"], package["sha512"]) == APPROVED[package["filename"]],
                        "Package differs from the reviewed agent inventory")
            verify_key(root)
            release = verify_release(root, clear)
            verify_deb(root, release, index, deb)
            verify_rpm(root)
            return {"schema": "syswarden-wazuh-agent-provenance-v1", "version": VERSION,
                    "vendor_fingerprint": FINGERPRINT, "packages_gz_sha256": index["sha256"],
                    "deb": deb, "rpm": rpm}
    finally:
        os.close(fd)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--directory", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        result = verify(args.directory)
    except Refused as error:
        print("Verification refused. " + str(error), file=sys.stderr)
        return 1
    except (OSError, EOFError, ValueError, zlib.error):
        print("Verification refused. Missing, unreadable or malformed inputs.", file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
