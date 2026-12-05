#!/usr/bin/env python3
"""Embed a fixed terminal program in a private, already rendered v2 Debian prerm."""

import argparse
import os
from pathlib import Path
import stat
import tempfile

TAG = "SYSWARDEN_SIGNED_DEB_TERMINAL_V2"
BEGIN = "\nexit $?\n: <<'" + TAG + "'\n"
END = "\n" + TAG + "\n"
TEMPLATE = Path(__file__).with_name("package_deb_terminal_v2.sh")
DISPATCH = 'export SYSWARDEN_PKG_INSTALL=1\nsyswarden_dispatch_native_payload_upgrade post-remove "$@" || exit 1\n'
ENTRY = '\nif [ -f /etc/alpine-release ] || [ "$1" = "0" ] || [ "$1" = "remove" ] || [ "$1" = "purge" ]; then\n'


def once(text, old, new):
    if text.count(old) != 1:
        raise ValueError("ambiguous Debian terminal boundary: " + old.splitlines()[0])
    return text.replace(old, new)


def render(prerm, postrm, package):
    if package not in {"syswarden", "syswarden-base"}:
        raise ValueError("unrecognized Debian package")
    if any(not s.startswith("#!/bin/sh\n") or "\x00" in s or "\r" in s or TAG in s for s in (prerm, postrm)):
        raise ValueError("invalid or already rendered Debian maintainer input")
    if postrm.count(ENTRY) != 1:
        raise ValueError("unknown generated post-removal entry")
    functions, entry = postrm.split(ENTRY)
    functions = once(functions, DISPATCH, "")
    # The original script supports several native formats and retry states.
    # Select only its Debian active path, preserving every ordered obligation.
    start = "        for syswarden_purge_root in"
    end = "        syswarden_finalize_removal_state_root || exit 1\n"
    if entry.count(start) != 1 or entry.count(end) != 1:
        raise ValueError("ambiguous active Debian cleanup")
    before, rest = entry.split(start)
    inside, after = rest.split(end)
    # These are the only v1 branches deliberately replaced below. Refuse a
    # changed wrapper instead of silently dropping a new terminal obligation.
    expected = """    cleanup_generated_runtime_artifacts || exit 1
    syswarden_assert_retired_runtime_paths || exit 1
    if [ "$1" = "remove" ] || [ -f /etc/alpine-release ] || [ "$1" = "0" ] || [ "$1" = "purge" ]; then
        syswarden_select_removal_barrier
        syswarden_barrier_status=$?
        if [ "${syswarden_barrier_status}" -eq 2 ]; then
            syswarden_resume_unmarked_terminal_state || exit 1
            [ "${DPKG_MAINTSCRIPT_PACKAGE:-}" = "@PACKAGE@" ] || exit 1
            syswarden_deb_retire_shared_parents / @PACKAGE@ || exit 1
            exit 0
        fi
        [ "${syswarden_barrier_status}" -eq 0 ] || exit 1
        if [ "${syswarden_barrier_kind}" = finalizing ]; then
            syswarden_resume_external_finalization || exit 1
            exit 0
        fi
"""
    trailer = '    fi\nfi\nsyswarden_refresh_systemd_after_rpm_payload_transition "${1:-}" || exit 1'
    if before != expected.replace("@PACKAGE@", package) or after.rstrip("\n") != trailer:
        raise ValueError("changed native removal branch requires review")
    active = start + inside + end
    guard = f'    [ "${{DPKG_MAINTSCRIPT_PACKAGE:-}}" = "{package}" ] || return 1\n'
    retire = f"    syswarden_deb_retire_shared_parents / {package} || return 1"
    if functions.count(guard + retire) != 2:
        raise ValueError("wrong Debian shared-parent package or incomplete terminal guards")
    functions = functions.replace(guard + retire, retire)
    # Verification must not open the ledger writable, lock it, or retire it.
    functions = once(functions, "(?:prepare|retire)", "(?:prepare|retire|verify)")
    ledger = "if (named_stat($ledger_name)) { open_ledger(0) }"
    functions = once(functions, ledger, """if ($operation eq 'verify') {
    refuse('shared-parent ledger still present') if named_stat($ledger_name);
    verify_terminal($_) for @paths;
    exit 0;
}
""" + ledger)
    functions = once(functions, "syswarden_attest_marker_file() {\n", """syswarden_attest_marker_file() {
    [ "$1" -ef /proc/self/fd/5 ] || return 1
""")
    # Every rmdir now operates on a staged, still-pinned original. Marker moves
    # use the inode pinned by the issuer and cannot overwrite another name.
    for target in ('"${config_path}"', '"/var/lib/syswarden"', '"${syswarden_root_path}"'):
        original = "/var/lib/syswarden" if target == '"/var/lib/syswarden"' else target
        expected = 3 if original == "/var/lib/syswarden" else 1
        token = "rmdir -- " + original
        if functions.count(token) != expected:
            raise ValueError("unknown generated rmdir boundary for " + original)
        functions = functions.replace(token, 'syswarden_deb_terminal_move rmdir ' + target)
    functions = once(functions, 'mv -- "${syswarden_active_barrier}" "${syswarden_finalizing_barrier}"',
                     "syswarden_deb_terminal_move finalize")
    unlink = 'rm -f -- "${syswarden_finalizing_barrier}"'
    if functions.count(unlink) != 2:
        raise ValueError("unknown generated final barrier boundary")
    functions = functions.replace(unlink, "syswarden_deb_terminal_move spend")
    terminal = TEMPLATE.read_text(encoding="ascii")
    if package == "syswarden":
        active, functions, terminal = historical_terminal(active, functions, terminal)
    terminal = once(terminal, "# GENERATED_ACTIVE_DEB_CLEANUP", active.rstrip())
    terminal = terminal.replace("@DEB_PACKAGE@", package)
    return prerm.rstrip("\n") + "\n" + BEGIN + functions + "\n" + terminal.rstrip("\n") + END


def historical_terminal(active, functions, terminal):
    opt_remove = "syswarden_remove_dedicated_root /opt/syswarden || exit 1"
    active = once(active, opt_remove, "syswarden_deb_terminal_opt_cleanup || exit 1")
    previous = 'syswarden_path_absent "${syswarden_terminal_path}" || return 1'
    functions = once(functions, previous, """if [ "${syswarden_terminal_path}" = /opt/syswarden ] && [ "${syswarden_deb_historical:-0}" = 1 ]; then
            syswarden_deb_historical_opt || return 1
        else
            syswarden_path_absent "${syswarden_terminal_path}" || return 1
        fi""")
    helper = TEMPLATE.with_name("package_deb_terminal_historical.sh").read_text(encoding="ascii")
    entry = "syswarden_deb_terminal_verify() {"
    terminal = once(terminal, entry, helper + "\n" + entry)
    terminal = once(terminal, 'case "$1" in\n    verify)', """syswarden_deb_historical=0
case "$1" in
    verify-historical) syswarden_deb_historical=1; syswarden_deb_terminal_verify; exit $? ;;
    apply-historical) syswarden_deb_historical=1 ;;
    verify)""")
    return active, functions, terminal


def prepare(directory, package):
    source = directory / "prerm.sh"
    post = directory / "postrm.sh"
    for name in (source, post):
        meta = name.lstat()
        if not stat.S_ISREG(meta.st_mode) or meta.st_nlink != 1 or not 0 < meta.st_size <= 1 << 20:
            raise ValueError("unsafe Debian construction input")
    meta = source.stat()
    script = render(source.read_text(encoding="utf-8"), post.read_text(encoding="utf-8"), package)
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=directory, delete=False) as tmp:
        try:
            tmp.write(script)
            tmp.flush()
            os.fchmod(tmp.fileno(), stat.S_IMODE(meta.st_mode))
            os.utime(tmp.fileno(), ns=(meta.st_atime_ns, meta.st_mtime_ns))
            os.replace(tmp.name, source)
        finally:
            Path(tmp.name).unlink(missing_ok=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("hooks", type=Path)
    parser.add_argument("package", choices=("syswarden", "syswarden-base"))
    args = parser.parse_args()
    try:
        prepare(args.hooks, args.package)
    except (OSError, ValueError) as error:
        parser.exit(1, f"Debian terminal rendering failed: {error}\n")
