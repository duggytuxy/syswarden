"""Render the prospective dpkg policy against the staged Linux AMD64 CLI."""

import argparse
import hashlib
import os
from pathlib import Path
import shlex
import stat


SOURCE = Path(__file__).resolve().parents[2]
TEMPLATE = SOURCE / "src/core/syswarden-cli/pkg/system/deb_removal_postinvoke.sh.in"
ADMISSION = Path(__file__).with_name("package_native_removal_admission.cfg")
DIGEST_TOKEN = "@CLI_SHA256@"
ORIGIN = TEMPLATE.with_name("deb_install_origin_hook.sh.in")


def image_digest(image: Path) -> str:
    fd = os.open(image, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        before = os.fstat(fd)
        if not stat.S_ISREG(before.st_mode) or not 0 < before.st_size <= 128 << 20:
            raise ValueError("invalid staged CLI image")
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
        after = os.fstat(fd)
        named = image.lstat()
        for observed in (after, named):
            if (observed.st_dev, observed.st_ino, observed.st_ctime_ns, observed.st_size) != (
                before.st_dev, before.st_ino, before.st_ctime_ns, before.st_size
            ):
                raise ValueError("staged CLI changed while rendering dpkg policy")
    return digest


def policy_for_digest(digest: str) -> bytes:
    lines = (line.strip() for line in TEMPLATE.read_text(encoding="ascii").splitlines())
    command = " ".join(line for line in lines if line and not line.startswith("#"))
    if command.count(DIGEST_TOKEN) != 1:
        raise ValueError("dpkg policy must bind exactly one CLI digest")
    hook = ("post-invoke=" + command.replace(DIGEST_TOKEN, digest) + "\n").encode("ascii")
    # dpkg 1.22 reads each physical configuration line into a 1024-byte buffer.
    if len(hook) >= 1024:
        raise ValueError("dpkg post-invoke exceeds the native config line limit")
    return ADMISSION.read_bytes() + hook


def render(image: Path) -> bytes:
    return policy_for_digest(image_digest(image))


def replace_once(text: str, original: str, replacement: str) -> str:
    if text.count(original) != 1:
        raise ValueError("unknown generated Debian maintainer script boundary")
    return text.replace(original, replacement)


def prepare_maintainer_hooks(directory: Path, package: str, image: Path, policy: Path) -> None:
    """Bind normal DEB hooks before appending the signed terminal program."""
    if package not in {"syswarden", "syswarden-base"}:
        raise ValueError("unsupported Debian package identity")
    digest = image_digest(image)
    wire = policy_for_digest(digest)
    meta = policy.lstat()
    if not stat.S_ISREG(meta.st_mode) or meta.st_nlink != 1 or meta.st_size != len(wire):
        raise ValueError("unsafe staged Debian policy")
    if policy.read_bytes() != wire:
        raise ValueError("staged Debian policy differs from the staged CLI")
    # The standard admission fragment is the first line of both profiles.
    old, post = wire.decode("ascii").splitlines()
    prefix = "printf '%s\\n' "
    suffix = ' | cmp -s - "${syswarden_dpkg_admission}"'
    original = prefix + "'" + old + "'" + suffix
    replacement = prefix + shlex.quote(old) + " " + shlex.quote(post) + suffix
    origin = replace_once(ORIGIN.read_text(encoding="ascii"), DIGEST_TOKEN, digest)
    hooks = {}
    for phase in ("preinst", "postinst", "prerm"):
        path = directory / (phase + ".sh")
        meta = path.lstat()
        if not stat.S_ISREG(meta.st_mode) or meta.st_nlink != 1 or not 0 < meta.st_size < 1 << 20:
            raise ValueError("unsafe generated Debian maintainer script")
        raw = path.read_text(encoding="utf-8")
        if not raw.startswith("#!/bin/sh\n"):
            raise ValueError("unknown Debian maintainer script interpreter")
        if phase in {"preinst", "prerm"}:
            raw = replace_once(raw, original, replacement)
        if phase in {"preinst", "postinst"}:
            raw = raw.replace("#!/bin/sh\n", "#!/bin/sh\n" + origin + "\n", 1)
        if phase == "preinst":
            # Before unpack, the enrolled policy still belongs to the source CLI.
            # The update callback checks the signed source policy and original dpkg.
            # Fresh installation returns from dispatch and checks the incoming policy.
            guard = 'case "${1:-}" in install|upgrade) syswarden_preflight_native_removal_admission before || exit 1 ;; esac'
            dispatch = 'syswarden_dispatch_native_payload_upgrade pre-install "$@" || exit 1'
            raw = replace_once(raw, guard + "\n" + dispatch, dispatch + "\n" + guard)
            anchor = f"    syswarden_deb_prepare_shared_parents / {package} || exit 1"
            raw = replace_once(raw, anchor, "    syswarden_deb_origin_hook preinst || exit 1\n" + anchor)
        if phase == "postinst":
            anchor = "        /opt/syswarden/bin/syswarden-cli install\n    fi\n    exit 0"
            raw = replace_once(raw, anchor, anchor.replace("    exit 0", "    syswarden_deb_origin_hook postinst || exit 1\n    exit 0"))
        if phase == "prerm":
            raw += ('\n[ "$?" -eq 0 ] || exit 1\n'
                    f'[ "${{DPKG_MAINTSCRIPT_PACKAGE:-}}" = "{package}" ] || exit 1\n'
                    '[ "${DPKG_MAINTSCRIPT_NAME:-}" = prerm ] || exit 1\n'
                    'case "${1:-}" in remove|purge) ;; *) exit 1 ;; esac\n'
                    '/opt/syswarden/bin/syswarden-cli internal-native-removal-seal || exit 1\n')
        hooks[path] = raw
    for path, content in hooks.items():
        timestamp = path.stat().st_mtime_ns
        path.write_text(content, encoding="utf-8")
        os.utime(path, ns=(timestamp, timestamp))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--hooks", type=Path)
    parser.add_argument("--package", choices=("syswarden", "syswarden-base"))
    args = parser.parse_args()
    try:
        if args.hooks is None and args.package is None:
            policy = render(args.cli)
            with args.output.open("xb") as destination:
                destination.write(policy)
        elif args.hooks is not None and args.package is not None:
            prepare_maintainer_hooks(args.hooks, args.package, args.cli, args.output)
        else:
            parser.error("--hooks and --package must be supplied together")
    except (OSError, ValueError) as error:
        parser.exit(1, f"Cannot prepare the Debian removal policy: {error}\n")
