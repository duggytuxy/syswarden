"""Compare a private v5 package mirror with a reviewed source inventory.

No network, publication, cache updates, package installation or release acceptance.
Only a protected reviewer can authorize the input pins, clock and continuity state.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time

if __package__:
    from . import release_gate, release_ivv_common as ivv
    from . import v5_delivery_review as delivery
    from . import v5_origin_channel as channel
    from . import v5_origin_files as files
else:
    import release_gate
    import release_ivv_common as ivv
    import v5_delivery_review as delivery
    import v5_origin_channel as channel
    import v5_origin_files as files


SCHEMA = "syswarden-origin-binding/v1"
CATALOG = "src/core/syswarden-core/signatures.json"
UPDATER = "src/core/syswarden-cli/pkg/system/upgrade.go"
VERSION = re.compile(r"v[45]\.[0-9]{2}\.(?:0|[1-9][0-9]{0,9})")
BASE = "https://syswarden.io/prod/linux/releases/"


def _version(value):
    if type(value) is not str or not VERSION.fullmatch(value):
        raise ValueError("invalid version")
    parts = tuple(map(int, value[1:].split(".")))
    if parts[2] > 2147483647:
        raise ValueError("unsupported patch")
    return parts


def _git(repository, *args):
    return subprocess.check_output(
        ["git", "--no-replace-objects", "-c", "core.fsmonitor=false", *args],
        cwd=repository, stderr=subprocess.DEVNULL, timeout=30,
        env={"PATH": "/usr/bin:/bin", "LC_ALL": "C", "GIT_NO_LAZY_FETCH": "1",
             "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null"},
    )


def _parent(repository, commit, prefix):
    # Read the actual commit header. A first-parent log can hide a merge.
    size = int(_git(repository, "cat-file", "-s", commit))
    if not 0 < size <= 1 << 20 or _git(repository, "cat-file", "-t", commit) != b"commit\n":
        raise ValueError("invalid release commit")
    raw = _git(repository, "cat-file", "commit", commit)
    header, separator, message = raw.partition(b"\n\n")
    parents = [line[7:] for line in header.split(b"\n") if line.startswith(b"parent ")]
    if (len(raw) != size or not separator or len(parents) != 1
            or not re.fullmatch(rb"[0-9a-f]{40}", parents[0])):
        raise ValueError("expected one release parent")
    first = re.split(rb"[\r\n]", message, maxsplit=1)[0].decode("utf-8")
    mark = re.match(r"^(Upgrade|Major|Minor|Patch)(?:[ \t\v\f]*:|$)", first)
    if ((mark.group(1) if mark else None) != prefix
            or mark and not first[mark.end():].strip()):
        raise ValueError("release subject and classification disagree")
    return parents[0].decode("ascii")


def _version_at(repository, commit, version):
    source = delivery._committed(repository, commit, UPDATER)
    if re.findall(rb'^var Version = "(v[0-9.]+)"$', source, re.M) != [version.encode("ascii")]:
        raise ValueError("source version mismatch")


def _modules(repository, commit):
    names = _git(repository, "ls-tree", "-r", "-z", "--name-only", commit)
    modules = [path for path in names.split(b"\0") if path.rsplit(b"/", 1)[-1] == b"go.mod"]
    if sorted(modules) != sorted(name.encode("ascii") for name in release_gate.EXPECTED_SBOM_APPLICATIONS):
        raise ValueError("unexpected source module inventory")
    for name in modules:
        delivery._committed(repository, commit, name.decode("ascii"))


def _lineage(repository, track, scope):
    """Compare the supplied classification with committed first-parent objects.

    The external producer remains responsible for complete versionctl validation.
    Never execute a candidate's own version tool.
    """
    origin = delivery.gate.exact_keys(scope["originating_transition"],
                                      {"commit", "prefix", "previous_version"}, "transition")
    if type(track.get("transition_parent")) is not str:
        raise ValueError("missing transition parent")
    major, minor, patch = _version(origin["previous_version"])
    ivv.verify_track(track, scope["commit"], scope)
    count = track["followup_commits"]
    if count > 1024:
        raise ValueError("release history exceeds the review bound")
    current = scope["commit"]
    for _ in range(count):
        _version_at(repository, current, scope["release"])
        current = _parent(repository, current, None)
    if current != origin["commit"]:
        raise ValueError("wrong release transition")
    parent = _parent(repository, current, origin["prefix"])
    if parent != track["transition_parent"]:
        raise ValueError("wrong transition parent")
    _version_at(repository, parent, origin["previous_version"])
    _version_at(repository, current, scope["release"])
    target = {"Upgrade": (major + 1, 0, 0), "Major": (major, 10 * (minor // 10 + 1), 0),
              "Minor": (major, minor + 1, 0), "Patch": (major, minor, patch + 1)}
    if target[origin["prefix"]] != _version(scope["release"]):
        raise ValueError("wrong release transition")


def _support(repository, support, binding_sha256, release, commit):
    """Keep the original track, delivery plan and source SBOM independently bound."""
    observed = delivery.identity._ObservedFiles()
    observed.directory(support, {"binding.json", "track.json", release_gate.SBOM_NAME}, set())
    raw = observed.read(support / "binding.json", 16384)
    delivery._match(raw, binding_sha256)
    binding = delivery.gate.exact_keys(ivv.strict_json(raw), {
        "schema", "release", "commit", "plan_sha256", "track_sha256",
        "sbom_sha256", "originating_transition",
    }, "source review")
    if binding["schema"] != SCHEMA or binding["release"] != release or binding["commit"] != commit:
        raise ValueError("source review mismatch")
    track = observed.read(support / "track.json", 16384)
    delivery._match(track, binding["track_sha256"])
    _lineage(repository, ivv.strict_json(track), binding)
    sbom = observed.read(support / release_gate.SBOM_NAME, ivv.MAX_JSON)
    delivery._match(sbom, binding["sbom_sha256"])
    ivv.strict_json(sbom)
    # Pass only the bytes we checked to the existing release parser.
    with tempfile.TemporaryDirectory(prefix="v5-sbom-") as work:
        copy = Path(work) / release_gate.SBOM_NAME
        copy.write_bytes(sbom)
        release_gate.validate_sbom(copy)
    _modules(repository, commit)
    observed.recheck()
    return binding, (len(sbom), binding["sbom_sha256"])


def _selection(release, installation, installed_release):
    if installation == "fresh":
        if installed_release is not None:
            raise ValueError("unexpected installed version")
        return
    if installation not in delivery.identity.PACKAGE_IDENTITIES:
        raise ValueError("unknown standard identity")
    current = _version(installed_release)
    if current >= _version(release) or (current[0] == 4 and installation != "syswarden"):
        raise ValueError("not a forward standard upgrade")


def inventory(repository, directory, support, *, binding_sha256, release, commit,
              family, installation, installed_release=None, compare_archives=False):
    """Derive the same immutable object set for all six package selections."""
    delivery.identity.identity_coordinates(release)
    if type(commit) is not str or not delivery.identity.COMMIT.fullmatch(commit) or commit == "0" * 40:
        raise ValueError("invalid commit")
    _selection(release, installation, installed_release)
    with delivery.v5_package_payload._private_root(support):
        binding, sbom = _support(repository, support, binding_sha256, release, commit)
    catalog = hashlib.sha256(delivery._committed(repository, commit, CATALOG)).hexdigest()
    result, objects = delivery._review(
        repository, directory, release=release, commit=commit, plan_sha256=binding["plan_sha256"],
        family=family, installation=installation, catalog_sha256=catalog, compare_archives=compare_archives,
    )
    schema = "syswarden-origin-preview/v1"
    if compare_archives:
        if result["schema"] != "syswarden-package-archive-result/v1":
            raise ValueError("archive comparison missing")
        schema = "syswarden-origin-archive-preview/v1"
    names = {p["filename"] for p in result["packages"]}
    signatures = {name + ".asc" for name in names if name.endswith(".deb")}
    if set(objects) != names | signatures | {delivery.MANIFEST, delivery.SIGNATURE, delivery.CHECKSUMS}:
        raise ValueError("missing reviewed assets")
    objects[release_gate.SBOM_NAME] = sbom
    root = BASE + release + "/"
    entries = [dict(filename=name, size=size, sha256=digest, url=root + name)
               for name, (size, digest) in sorted(objects.items())]
    wire = json.dumps(entries, sort_keys=True, separators=(",", ":")).encode("ascii")
    selected = result["selected"]
    return {
        "schema": schema, "release": release, "commit": commit,
        "binding_sha256": binding_sha256, "inventory_sha256": ivv.digest(wire),
        "objects": entries, "selected_url": root + selected,
        "verification_urls": [root + name for name in
                              (delivery.MANIFEST, delivery.SIGNATURE, delivery.CHECKSUMS, release_gate.SBOM_NAME)]
                             + ([root + selected + ".asc"] if family == "deb" else []),
        "guidance": result["guidance"], "updater_signature_verified": True,
        "track": "intermediate-validation", "catalog_copies_checked": len(names),
        "mirror_compared": False, "preview_only": True, "publishing": False,
        "native_signatures_rechecked": False, "native_installation_acceptance": False,
        "provenance_verified": False, "release_acceptance": False,
    }


def rehearse(*, origin, channel_sha256, first=False, previous=None, previous_sha256=None, **options):
    """Resolve the candidate once. Never follow a locator supplied by a mirror."""
    if type(first) is not bool or not (first and previous is None and previous_sha256 is None
                                      or not first and previous is not None and previous_sha256 is not None):
        raise ValueError("explicit bootstrap or complete previous pin required")
    start = time.time_ns()
    old = None
    if not first:
        try:
            if previous.samefile(origin / "latest"):
                raise ValueError("the previous record must be kept separately")
        except OSError:
            raise ValueError("channel or checkpoint unavailable") from None
        old = channel.decode(files.read_discovery(previous, previous_sha256))
    current = channel.decode(files.read_discovery(origin / "latest", channel_sha256))
    channel.check_transition(old, current, start // 1_000_000_000)
    if (current.release, current.commit) != (options["release"], options["commit"]):
        raise ValueError("unexpected candidate")
    report = inventory(**options)
    if report["inventory_sha256"] != current.inventory_sha256:
        raise ValueError("unexpected channel inventory")
    expected = {item["filename"]: (item["size"], item["sha256"]) for item in report["objects"]}
    files.verify_directory(origin / current.release, expected)
    end = time.time_ns()
    if end < start:
        raise ValueError("clock regressed")
    channel.check_transition(old, current, end // 1_000_000_000)
    return report | {"mirror_compared": True, "channel_sha256": channel_sha256,
                     "sequence": current.sequence, "expires_at": current.expires_at}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    modes = parser.add_subparsers(dest="action", required=True)
    for name in ("inventory", "rehearse"):
        mode = modes.add_parser(name, allow_abbrev=False)
        for directory in ("repository", "directory", "support"):
            mode.add_argument("--" + directory, type=Path, required=True)
        for field in ("binding-sha256", "release", "commit"):
            mode.add_argument("--" + field, required=True)
        mode.add_argument("--family", choices=delivery.identity.FAMILIES, required=True)
        mode.add_argument("--installation", choices=delivery.CHOICES, required=True)
        mode.add_argument("--installed-release")
    rehearsal = modes.choices["rehearse"]
    rehearsal.add_argument("--origin", type=Path, required=True)
    rehearsal.add_argument("--channel-sha256", required=True)
    state = rehearsal.add_mutually_exclusive_group(required=True)
    state.add_argument("--first", action="store_true")
    state.add_argument("--previous", type=Path)
    rehearsal.add_argument("--previous-sha256")
    options = vars(parser.parse_args())
    check = inventory if options.pop("action") == "inventory" else rehearse
    try:
        report = check(**options)
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
        print("Offline package review failed. No release selected.", file=sys.stderr)
        return 1
    print(json.dumps(report, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
