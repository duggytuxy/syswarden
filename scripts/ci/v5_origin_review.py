"""Compare a private v5 package mirror with a reviewed source inventory.

No network, publication, cache updates, package installation or release acceptance.
Only a protected reviewer can authorize the input pins, clock and continuity state.
"""

from __future__ import annotations

import argparse
import base64
from contextlib import ExitStack
from email.utils import format_datetime, parsedate_to_datetime
from fractions import Fraction
from functools import partial
import hashlib
import json
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
import time

if __package__:
    from . import fpm_tools, release_gate, release_ivv_common as ivv
    from . import v5_delivery_review as delivery
    from . import v5_migration_records as private
    from . import v5_origin_channel as channel
    from . import v5_origin_files as files
else:
    import fpm_tools
    import release_gate
    import release_ivv_common as ivv
    import v5_delivery_review as delivery
    import v5_migration_records as private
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
    modules = [path for path in names.split(b"\0")
               if path.rsplit(b"/", 1)[-1] in (b"go.mod", b"Gemfile.lock")]
    if sorted(modules) != sorted(name.encode("ascii") for name in release_gate.EXPECTED_SBOM_APPLICATIONS):
        raise ValueError("unexpected source module inventory")
    lock = release_gate.SBOM_FPM_LOCK
    for name in modules:
        if name != lock.encode("ascii"):
            delivery._committed(repository, commit, name.decode("ascii"))
    # Read both inventories from the same commit, never from a restored worktree.
    fpm_tools.parse_lock(
        delivery._committed(repository, commit, "scripts/ci/fpm/archives.sha256").decode("ascii"),
        delivery._committed(repository, commit, lock).decode("ascii"),
    )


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


def _support(repository, support, binding_sha256, release, commit, rechecks=None):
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
    if rechecks is not None:
        rechecks.append(observed.recheck)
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


def _object_names(release):
    packages = {item.filename for item in delivery.identity.identity_coordinates(release)}
    signatures = {name + ".asc" for name in packages if name.endswith(".deb")}
    return packages | signatures | {delivery.MANIFEST, delivery.SIGNATURE, delivery.CHECKSUMS, release_gate.SBOM_NAME}


def _verification_names(selected, family):
    names = [delivery.MANIFEST, delivery.SIGNATURE, delivery.CHECKSUMS, release_gate.SBOM_NAME]
    if family == "deb":
        names.append(selected + ".asc")
    return names


def _entries(release, objects):
    if objects.keys() != _object_names(release):
        raise ValueError("missing or unexpected assets")
    root = BASE + release + "/"
    entries = [dict(filename=name, size=size, sha256=digest, url=root + name)
               for name, (size, digest) in sorted(objects.items())]
    wire = json.dumps(entries, sort_keys=True, separators=(",", ":")).encode("ascii")
    return entries, ivv.digest(wire)


def inventory(repository, directory, support, *, binding_sha256, release, commit,
              family, installation, installed_release=None, compare_archives=False, rechecks=None,
              build_exports=None, build_before_ms=None, capture_catalogs=None, native_roadmap=None,
              native_archives=False):
    """Derive the same immutable object set for all six package selections."""
    if native_archives and native_roadmap is None:
        raise ValueError("campaign archives require a native roadmap")
    delivery.identity.identity_coordinates(release)
    if type(commit) is not str or not delivery.identity.COMMIT.fullmatch(commit) or commit == "0" * 40:
        raise ValueError("invalid commit")
    _selection(release, installation, installed_release)
    with delivery.v5_package_payload._private_root(support):
        binding, sbom = _support(repository, support, binding_sha256, release, commit, rechecks)
    if installation != "fresh" and installed_release != binding["originating_transition"]["previous_version"]:
        raise ValueError("installation differs from the reviewed predecessor")
    catalog_bytes = delivery._committed(repository, commit, CATALOG)
    catalog = hashlib.sha256(catalog_bytes).hexdigest()
    result, objects, headers_pin = delivery._review(
        repository, directory, release=release, commit=commit, plan_sha256=binding["plan_sha256"],
        family=family, installation=installation, catalog_sha256=catalog, compare_archives=compare_archives,
        rechecks=rechecks, build_exports=build_exports, build_before_ms=build_before_ms,
    )
    schema = "syswarden-origin-preview/v1"
    extra = {}
    if native_roadmap is not None:
        if not compare_archives or rechecks is None:
            raise ValueError("the native roadmap requires an archive review and final sweep")
        extra["native_roadmap"] = _native_roadmap(native_roadmap, result, headers_pin, archives=native_archives)
    if compare_archives:
        if result["schema"] != "syswarden-package-archive-result/v1":
            raise ValueError("archive comparison missing")
        schema = "syswarden-origin-archive-preview/v1"
        if build_exports is not None:
            schema = "syswarden-origin-rebuild-preview/v1"
            extra["rebuilds"] = result["rebuilds"]
            if capture_catalogs is not None:
                # Preserve the exact catalog comparison used by all six archives.
                capture_catalogs[commit] = (len(catalog_bytes), catalog)
    if release_gate.SBOM_NAME in objects:
        raise ValueError("unexpected delivery SBOM")
    objects[release_gate.SBOM_NAME] = sbom
    entries, inventory_sha256 = _entries(release, objects)
    root = BASE + release + "/"
    selected = result["selected"]
    return {
        **extra, "schema": schema, "release": release, "commit": commit,
        "binding_sha256": binding_sha256, "inventory_sha256": inventory_sha256,
        "objects": entries, "selected_url": root + selected,
        "verification_urls": [root + name for name in _verification_names(selected, family)],
        "guidance": result["guidance"], "updater_signature_verified": True,
        "track": "intermediate-validation", "catalog_copies_checked": len(result["packages"]),
        "mirror_compared": False, "preview_only": True, "publishing": False,
        "native_signatures_rechecked": False, "native_installation_acceptance": False,
        "provenance_verified": False, "release_acceptance": False,
    }


def _candidate(current, options):
    if (current.release, current.commit) != (options["release"], options["commit"]):
        raise ValueError("unexpected candidate")
    report = inventory(**options)
    if report["inventory_sha256"] != current.inventory_sha256:
        raise ValueError("unexpected channel inventory")
    return report


def _finish(start, old, current, channel_sha256, report, *, support_end=None):
    end = time.time_ns()
    if end < start:
        raise ValueError("clock regressed")
    if support_end is not None and end // 1_000_000 >= support_end:
        raise ValueError("patch support expired during review")
    channel.check_transition(old, current, end // 1_000_000_000)
    return report | {"mirror_compared": True, "channel_sha256": channel_sha256,
                     "sequence": current.sequence, "expires_at": current.expires_at}


def _checkpoint(stack, path, pin, latest):
    try:
        if path.samefile(latest):
            raise ValueError("the previous record must be kept separately")
    except OSError:
        raise ValueError("channel or checkpoint unavailable") from None
    return channel.decode(stack.enter_context(files.pinned_discovery(path, pin)))


def rehearse(*, origin, channel_sha256, first=False, previous=None, previous_sha256=None,
             build_base=None, pie_builds=None, apk_builds=None, retain=None, **options):
    """Resolve the candidate once. Never follow a locator supplied by a mirror."""
    if "build_exports" in options:
        raise ValueError("use explicit paired build selections")
    if type(first) is not bool or not (first and previous is None and previous_sha256 is None
                                      or not first and previous is not None and previous_sha256 is not None):
        raise ValueError("explicit bootstrap or complete previous pin required")
    start = time.time_ns()
    latest = origin / "latest"
    with ExitStack() as stack:
        # Discovery can advance after resolution. The operator's independent
        # checkpoint must stay unchanged while checking the pinned version.
        old = None if first else _checkpoint(stack, previous, previous_sha256, latest)
        if retain is None:
            current = channel.decode(files.read_discovery(latest, channel_sha256))
        else:
            current = channel.decode(stack.enter_context(files.pinned_discovery(latest, channel_sha256)))
        channel.check_transition(old, current, start // 1_000_000_000)
        rechecks = []
        exports = (build_base, pie_builds, apk_builds)
        if any(value is not None for value in exports):
            if any(value is None for value in exports):
                raise ValueError("complete source and build selections required")
            # A renewal cannot move an earlier observed deadline. A signed
            # migration can impose a still earlier maintenance approval.
            notice = old if old is not None and old.release == current.release else current
            deadline = notice.issued_at * 1000
            approved = options.get("build_before_ms")
            if approved is not None:
                if type(approved) is not int or not 0 < approved <= start // 1_000_000:
                    raise ValueError("invalid review deadline")
                deadline = min(deadline, approved)
            options.update(compare_archives=True, build_exports=exports, build_before_ms=deadline)
        report = _candidate(current, options | {"rechecks": rechecks})
        if old is not None and current.release != old.release:
            _retained_sources(options["repository"], [old, current])
        expected = {item["filename"]: (item["size"], item["sha256"]) for item in report["objects"]}
        if retain is None:
            files.verify_directory(origin / current.release, expected)
        else:
            measured = stack.enter_context(files.observe_directory(origin / current.release, set(expected)))
            if measured != expected:
                raise ValueError("unexpected retained mirror inventory")
        for recheck in rechecks:
            recheck()
        if retain is not None:
            # A signed history review holds the original channel and mirror
            # open through its final sweep of support, archives and builds.
            for recheck in rechecks:
                stack.callback(recheck)
            retain.enter_context(stack.pop_all())
    return _finish(start, old, current, channel_sha256, report)


def _retained_sources(repository, releases):
    for prior, successor in zip(releases, releases[1:]):
        parents = _git(repository, "rev-list", "--first-parent", "--max-count=1025", successor.commit)
        if prior.commit.encode("ascii") not in parents.splitlines()[1:]:
            raise ValueError("retained source outside first-parent history")
        _version_at(repository, prior.commit, prior.release)


def _patch_builds(releases, history, options, builds, retained_builds):
    """Assign each requested build review to the original announcement of its version."""
    if builds is None:
        if retained_builds is not None:
            raise ValueError("retained builds require paired patch builds")
        return {}
    if len(releases) < 2:
        raise ValueError("a retained patch predecessor is required")
    prior, current = releases[-2:]
    major, minor, patch = _version(prior.release)
    if (options["installation"] == "fresh" or options.get("installed_release") != prior.release
            or _version(current.release) != (major, minor, patch + 1)
            or builds[0] != prior.commit or _parent(options["repository"], current.commit, "Patch") != prior.commit):
        raise ValueError("expected a direct patch of the installed release")
    # retained() collapses renewals to the newest checkpoint of each version.
    # A later discovery record cannot move the deadline for the original builds.
    first = {}
    for record in [*history, current]:
        first.setdefault(record.release, record)
    reviews = {current.release: (first[current.release], builds)}
    if retained_builds is not None:
        if type(retained_builds) is not list or len(retained_builds) != len(releases) - 1:
            raise ValueError("one build review per retained release required")
        for record, row in zip(releases[:-1], retained_builds, strict=True):
            if (type(row) not in (tuple, list) or len(row) != 10
                    or any(type(value) is not str for value in row) or row[0] != record.release):
                raise ValueError("invalid or out-of-order retained build review")
            reviews[record.release] = (first[record.release], (row[1], row[2:6], row[6:]))
    return reviews


def _build_summary(rebuilds):
    """Retain impact counts without disclosing private plan pins or export paths."""
    rebuilds = rebuilds.copy()
    profiles = rebuilds.pop("profiles")
    rebuilds["migration_matches"] = {
        profile: {name: binary["migration_matches"] for name, binary in details["binaries"].items()}
        for profile, details in profiles.items()
    }
    return rebuilds


def _private_plan(stack, recovery, filename, directories, seen):
    """Keep the plan and its selected directories under observation through the restore."""
    if type(recovery) not in (tuple, list) or len(recovery) != 2 or type(recovery[0]) is not str:
        raise ValueError("invalid review selection")
    root, pin = Path(recovery[0]), recovery[1]
    if not root.is_absolute():
        raise ValueError("absolute review path required")
    _, info = stack.enter_context(delivery.v5_package_payload._private_root(root))
    observed = delivery.identity._ObservedFiles()
    observed.directory(root, {filename}, directories)
    path = root / filename
    metadata = path.lstat()
    if (stat.S_IMODE(metadata.st_mode) != 0o600 or metadata.st_uid != info.st_uid
            or metadata.st_dev != info.st_dev):
        raise ValueError("private review plan required")
    raw = observed.read(path, 8192)
    _, stamp, _ = observed.files[path]
    if delivery.identity._metadata_identity(metadata) != stamp or stamp[:2] in seen:
        raise ValueError("changed or reused review plan")
    seen.add(stamp[:2])
    delivery._match(raw, delivery._require_pin(pin))
    plan = ivv.strict_json(raw)
    stack.callback(observed.recheck)
    return root, plan


def _recovery_copy(stack, recovery, previous, options, seen):
    """Observe the private recovery plan and transfer through the entire restore."""
    root, plan = _private_plan(stack, recovery, "pair.json", {"assets"}, seen)
    return plan, _staged_copy(stack, root / "assets", previous, options, seen)


def _recovery_entry(report, filename):
    """Use only the comparisons for this exact release, including unselected formats."""
    digest, = (item["sha256"] for item in report["objects"] if item["filename"] == filename)
    builds = report["rebuilds"]
    pairs = {name: [profile["plan_sha256"], profile["rebuild_plan_sha256"]]
             for name, profile in builds["profiles"].items()}
    return dict(release=report["release"], commit=report["commit"], filename=filename, sha256=digest,
                inventory_sha256=report["inventory_sha256"], binding_sha256=report["binding_sha256"],
                changes_sha256=builds["source"]["changes_sha256"], go_version=builds["source"]["go_version"],
                builds=pairs)


def _check_recovery(recovery, baseline, patch, installed, options):
    plan, transfer = recovery
    family = options["family"]
    names = {installed, *_verification_names(installed, family)}
    expected = {item["filename"]: (item["size"], item["sha256"])
                for item in baseline["objects"] if item["filename"] in names}
    if expected != transfer:
        raise ValueError("recovery copy differs from installed release")
    selected = patch["selected_url"].rsplit("/", 1)[-1]
    if plan != dict(schema="syswarden-patch-recovery/v1", family=family, installation=options["installation"],
                    baseline=_recovery_entry(baseline, installed), patch=_recovery_entry(patch, selected)):
        raise ValueError("recovery plan differs from reviewed patch pair")
    return dict(rollback_authorized=False, configuration_recovery_verified=False, data_recovery_verified=False,
                recovery_objects=_transfer_summary(transfer))


def _transfer_summary(transfer):
    return [dict(filename=name, size=size, sha256=digest) for name, (size, digest) in sorted(transfer.items())]


def _observe_captures(stack, paths, seen):
    """Keep the three private exports under observation through the archive checks."""
    if type(paths) not in (tuple, list) or len(paths) != 3:
        raise ValueError("three separate patch captures required")
    names = {Path(CATALOG).name, *delivery.v5_package_payload.inventory.BINARIES}
    return [stack.enter_context(files.observe_directory(path, names, seen=seen)) for path in paths]


def _check_captures(captures, baseline, patch, catalogs, family):
    """Match the supplied bytes with the two release inventories, without trusting capture labels."""
    profile = "static-apk" if family == "apk" else "pie"
    expected = {}
    for report in (baseline, patch):
        binaries = report["rebuilds"]["profiles"][profile]["binaries"]
        expected[report["release"]] = {
            Path(CATALOG).name: catalogs[report["commit"]],
            **{name: (row["size"], row["sha256"]) for name, row in binaries.items()},
        }
    results = []
    stages = (("baseline", baseline), ("patch", patch), ("restored", baseline))
    for (stage, report), measured in zip(stages, captures, strict=True):
        if measured != expected[report["release"]]:
            raise ValueError("patch capture differs from reviewed package contents")
        results.append(dict(stage=stage, release=report["release"], commit=report["commit"],
                            profile=profile, go_version=report["rebuilds"]["source"]["go_version"],
                            files_compared=len(measured), bytes_compared=sum(size for size, _ in measured.values())))
    return dict(patch_captures=results, capture_origin_verified=False)


def _observe_patch_state(stack, selection, pair_pin, seen):
    """Compare private configuration and data exports against the exact recovery pair."""
    if type(selection) not in (tuple, list) or len(selection) != 2 or type(selection[0]) is not str:
        raise ValueError("invalid patch state selection")
    root = Path(selection[0])
    if not root.is_absolute():
        raise ValueError("absolute patch state path required")
    directory, _ = stack.enter_context(delivery.v5_package_payload._private_root(root))
    records = private.Records(directory)
    raw = records.read("state.json", 4096, delivery._require_pin(selection[1]))
    plan = delivery.gate.exact_keys(ivv.strict_json(raw),
                                    {"schema", "pair_sha256", "baseline", "patch"}, "patch state")
    if plan["schema"] != "syswarden-patch-state/v1" or plan["pair_sha256"] != pair_pin:
        raise ValueError("state plan differs from the recovery pair")
    roles = ("config", "data")
    for phase in ("baseline", "patch"):
        expected = delivery.gate.exact_keys(plan[phase], set(roles), "patch state exports")
        for role in roles:
            delivery._require_pin(expected[role])
    if {plan[phase]["config"] for phase in ("baseline", "patch")} & {
            plan[phase]["data"] for phase in ("baseline", "patch")}:
        raise ValueError("configuration and data require separate exports")
    # A returned installation must reproduce both original exports. The
    # reviewer cannot substitute another set of expected digests for it.
    for stage in ("baseline", "patch", "restored"):
        expected = plan["baseline" if stage == "restored" else stage]
        for role in roles:
            records.read(stage + "." + role, 8 << 20, expected[role])
    records.claim_files(seen)
    records.recheck()
    stack.callback(records.recheck)
    return plan


def _observe_interruption(stack, selection, state, state_pin, current, now_ms, seen):
    """Keep the original logs and backup under observation without inventing an interrupted state."""
    if (type(selection) not in (tuple, list) or len(selection) != 2 or type(selection[0]) is not str
            or not Path(selection[0]).is_absolute()):
        raise ValueError("invalid interruption history selection")
    directory, _ = stack.enter_context(delivery.v5_package_payload._private_root(Path(selection[0])))
    records = private.Records(directory)
    raw = records.read("history.json", 4096, delivery._require_pin(selection[1]))
    plan = delivery.gate.exact_keys(ivv.strict_json(raw), {
        "schema", "state_sha256", "channel_sha256", "observations",
    }, "interruption history")
    if (plan["schema"] != "syswarden-patch-interruption/v1" or plan["state_sha256"] != state_pin
            or plan["channel_sha256"] != ivv.digest(channel.canonical(current))
            or type(plan["observations"]) is not list):
        raise ValueError("wrong patch or state history")
    for role, pin in state["baseline"].items():
        records.read("backup." + role, 8 << 20, pin)
    previous = current.issued_at * 1000 - 1
    used = {state_pin, state["pair_sha256"], plan["channel_sha256"],
            *state["baseline"].values(), *state["patch"].values()}
    stages = ("baseline", "backup", "interrupted", "patch", "restored")
    for stage, item in zip(stages, plan["observations"], strict=True):
        delivery.gate.exact_keys(item, {"stage", "observed_unix_ms", "state", "log_sha256"}, "observation")
        observed = item["observed_unix_ms"]
        expected = None if stage == "interrupted" else state["patch" if stage == "patch" else "baseline"]
        pin = delivery._require_pin(item["log_sha256"])
        if (item["stage"] != stage or type(observed) is not int or not previous < observed <= now_ms
                or item["state"] != expected or pin in used):
            raise ValueError("inconsistent patch observation")
        records.read(stage + ".log", 1 << 20, pin)
        used.add(pin)
        previous = observed
    records.claim_files(seen)
    records.recheck()
    stack.callback(records.recheck)
    return plan["observations"]


def _support_calendar(calendar, pair, start, end):
    """Keep the entire signed policy within both independently supplied support periods."""
    if type(calendar) not in (tuple, list) or len(calendar) != 6:
        raise ValueError("two support periods required")
    for expected, offset in zip(pair, (0, 3), strict=True):
        version, lower, upper = calendar[offset:offset + 3]
        if (version != expected
                or any(type(v) is not str or not re.fullmatch(r"[1-9][0-9]{0,14}", v) for v in (lower, upper))
                or not int(lower) <= start < end <= int(upper) <= 253402300799999):
            raise ValueError("patch policy outside the approved release calendar")


def _calendar_message(calendar, releases):
    """Bind the two validated periods to immutable releases across discovery renewals."""
    message = bytearray(b"syswarden-patch-calendar/v1\0")
    for record, offset in zip(releases[-2:], (0, 3), strict=True):
        message.extend(record.release.encode("ascii") + b"\0")
        message.extend(bytes.fromhex(record.commit + record.inventory_sha256))
        for value in calendar[offset + 1:offset + 3]:
            message.extend(int(value).to_bytes(8, "big"))
    return bytes(message)


def _discovery_support(calendar, history, current):
    """Check every original notice and renewal of the authenticated maintenance pair."""
    periods = {calendar[i]: (int(calendar[i + 1]), int(calendar[i + 2])) for i in (0, 3)}
    notices = [record for record in history if record.release in periods]
    if current != history[-1]:
        notices.append(current)
    previous = None
    for record in notices:
        start, end = periods[record.release]
        if not start <= record.issued_at * 1000 < record.expires_at * 1000 <= end:
            raise ValueError("discovery outside the authenticated support calendar")
        if previous is not None and record.issued_at > previous.expires_at:
            raise ValueError("gap between discovery records")
        previous = record
    return len(notices)


def _patch_support(stack, selection, state, state_pin, observations, seen, now_ms, issuer_window, *,
                   pair, calendar):
    """Check declared eligibility for this recovery pair only. Never authorize a downgrade."""
    _, plan = _private_plan(stack, selection, "support.json", set(), seen)
    start = plan.pop("starts_unix_ms", None)
    end = plan.pop("ends_unix_ms", None)
    approved = plan.pop("approved_unix_ms", None)
    if (plan != dict(schema="syswarden-patch-support/v1", pair_sha256=state["pair_sha256"],
                     state_sha256=state_pin, upgrade="direct-patch", rollback="restore-backup")
            or any(type(value) is not int for value in (start, end, approved))
            or not 0 < approved < observations[0]["observed_unix_ms"]
            or not 0 < start <= observations[0]["observed_unix_ms"] <= now_ms < end <= 253402300799999):
        raise ValueError("unsupported patch pair, recovery mode or support period")
    if calendar is not None:
        _support_calendar(calendar, pair, start, end)
    if issuer_window is not None:
        # The independent appointment must cover both the external approval
        # receipt and this comparison. Carry its deadline into the final check.
        if (type(issuer_window) not in (tuple, list) or len(issuer_window) != 3
                or any(type(value) is not int for value in issuer_window)):
            raise ValueError("invalid issuer appointment")
        appointed, receipt, until = issuer_window
        if not (0 < appointed <= receipt == approved <= now_ms < until <= 253402300799999):
            raise ValueError("support approval outside the issuer appointment")
        end = min(end, until)
    return end


def _support_review(stack, selection, revoked, policy, history, latest_ms, options, channel_pin, previous_commit,
                    seen, now_ms):
    """Verify a detached historical review of the policy and the exact interrupted attempt."""
    if (type(selection) not in (tuple, list) or len(selection) != 2 or type(selection[0]) is not str
            or not Path(selection[0]).is_absolute() or type(revoked) not in (tuple, list)):
        raise ValueError("invalid patch reviewer selection")
    root, _ = stack.enter_context(delivery.v5_package_payload._private_root(Path(selection[0])))
    records = private.Records(root)
    document = records.read("review-seal.json", private.seal.MAX_DOCUMENT_BYTES)
    signature = records.read("review-seal.sig", private.seal.SIGNATURE_BYTES)
    key = records.read("reviewer.der", private.seal.KEY_BYTES)
    records.claim_files(seen)
    stack.callback(records.recheck)
    scope = b"syswarden-patch-support-review/v1\0" + bytes.fromhex(policy) + bytes.fromhex(history)
    expires = private.seal.verify_seal(
        document, signature, key, evidence_sha256=ivv.digest(scope), binding_sha256=options["binding_sha256"],
        channel_sha256=channel_pin, commit=options["commit"], trusted_key_sha256=selection[1],
        latest_ms=latest_ms, now_ms=now_ms, revoked_key_sha256=tuple(revoked),
    )
    # Rotation can remove a predecessor's updater key from the patch trust set.
    for commit in (previous_commit, options["commit"]):
        private._separate_reviewer(options["repository"], commit, key)
    return expires


def _independent_signature(stack, selection, revoked, excluded, repository, releases, seen, *,
                            key_file, signature_file, message):
    """Keep role keys independent of each other and every retained updater."""
    if (type(selection) not in (tuple, list) or len(selection) != 2 or type(selection[0]) is not str
            or not Path(selection[0]).is_absolute() or type(revoked) not in (tuple, list)):
        raise ValueError("invalid signer selection")
    signer = delivery._require_pin(selection[1])
    if signer in excluded or signer in {delivery._require_pin(pin) for pin in revoked}:
        raise ValueError("independent current signer required")
    root, _ = stack.enter_context(delivery.v5_package_payload._private_root(Path(selection[0])))
    records = private.Records(root)
    key = records.read(key_file, private.seal.KEY_BYTES, signer)
    signature = records.read(signature_file, private.seal.SIGNATURE_BYTES)
    records.claim_files(seen)
    stack.callback(records.recheck)
    if (len(key) != private.seal.KEY_BYTES or not key.startswith(private.seal._ED25519)
            or len(signature) != private.seal.SIGNATURE_BYTES):
        raise ValueError("invalid signature or signer")
    for record in releases:
        private._separate_reviewer(repository, record.commit, key)
    try:
        private.seal._verify_signature(message, signature, key)
    except (OSError, subprocess.SubprocessError):
        raise ValueError("signature verification failed") from None


def _check_size(bounds, previous, current, maximum):
    """Apply byte and relative limits without rounding a fractional excess away."""
    delivery.gate.exact_keys(bounds, {"max_bytes", "max_growth_bps"}, "size limits")
    ceiling, growth = bounds["max_bytes"], bounds["max_growth_bps"]
    if (type(ceiling) is not int or not current <= ceiling <= maximum
            or type(growth) is not int or not 0 <= growth <= 10000 * maximum
            or current * 10000 > previous * (10000 + growth)):
        raise ValueError("size outside declared limits")
    return current - previous


def _read_pair(stack, selection, seen, filenames, limit, *, restored_pin=None):
    """Keep independently pinned captures under observation until the final review."""
    if (type(selection) not in (tuple, list) or len(selection) != 3 or type(selection[0]) is not str
            or not Path(selection[0]).is_absolute() or selection[1] == selection[2]):
        raise ValueError("invalid capture pair")
    root, _ = stack.enter_context(delivery.v5_package_payload._private_root(Path(selection[0])))
    records = private.Records(root)
    pins = dict(zip(filenames, selection[1:], strict=True))
    if restored_pin is not None:
        if restored_pin in pins.values():
            raise ValueError("a separate control rerun is required")
        pins["restored.bench"] = restored_pin
    raw = tuple(records.read(name, limit, delivery._require_pin(pin)) for name, pin in pins.items())
    records.claim_files(seen)
    stack.callback(records.recheck)
    return raw


def _go_samples(raw, commit, version, package, names, count, metrics, deliveries):
    """Read one complete Linux AMD64 go test -benchmem run with a commit and compiler prefix."""
    if not raw.endswith(b"\n") or raw.count(b"\n") != count * len(names) + 8:
        raise ValueError("incomplete benchmark transcript")
    lines = raw[:-1].decode("ascii").split("\n")
    if (lines[:5] != [commit, "go version go" + version + " linux/amd64",
                      "goos: linux", "goarch: amd64", "pkg: " + package]
            or not re.fullmatch(r"cpu: [!-~][ -~]{0,255}", lines[5])
            or lines[-2] != "PASS"
            or not re.fullmatch(r"ok[ \t]+" + re.escape(package) + r"[ \t]+[0-9]{1,8}\.[0-9]{3}s", lines[-1])):
        raise ValueError("unexpected benchmark scope or outcome")
    samples = {name: [] for name in names}
    units = metrics if not deliveries else ["ns/op", "deliveries/op", *metrics[1:]]
    for line in lines[6:-2]:
        fields = re.split(r"[ \t]+", line)
        if (fields[0] not in samples or len(samples[fields[0]]) >= count
                or len(fields) != 2 * len(units) + 2 or fields[3::2] != units
                or not re.fullmatch(r"[1-9][0-9]{0,17}", fields[1])
                or any(not re.fullmatch(r"[0-9]{1,12}(?:\.[0-9]{1,9})?", value) for value in fields[2:-4:2])
                or any(not re.fullmatch(r"[0-9]{1,18}", value) for value in fields[-4::2])):
            raise ValueError("unexpected benchmark sample")
        timings = tuple(map(Fraction, fields[2:-4:2]))
        if min(timings) <= 0:
            raise ValueError("invalid benchmark duration")
        if deliveries:
            elapsed, quantity, per_delivery = timings
            # Go prints both timings rounded independently. Require their
            # intervals to overlap after scaling to the same fixed burst.
            op_step = Fraction(1, 10 ** len(fields[2].partition(".")[2]))
            delivery_step = Fraction(1, 10 ** len(fields[6].partition(".")[2]))
            if (quantity != deliveries[fields[0]]
                    or 2 * abs(elapsed - quantity * per_delivery) > op_step + quantity * delivery_step):
                raise ValueError("inconsistent notice burst size or delivery timing")
            timings = elapsed, per_delivery
        samples[fields[0]].append((*timings, int(fields[-4]), int(fields[-2])))
    return lines[5], samples


def _compare_benchmarks(plan, raw, commit, control, throughput):
    """Apply the prior growth limit for each metric to every trial against the control median."""
    keys = {"trial", "package", "name", "samples", "max_growth_bps"}
    if len(raw) == 3:
        keys.add("max_return_drift_bps")
    delivery.gate.exact_keys(plan, keys, "benchmark")
    trial, package, name, count = (plan[key] for key in ("trial", "package", "name", "samples"))
    if (any(type(field) is not str for field in (trial, package, name))
            or not re.fullmatch(r"1\.27\.(?:0|[1-9][0-9]{0,3})", trial) or trial == control
            or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._/-]{0,255}", package)
            or not re.fullmatch(r"Benchmark[a-zA-Z0-9_]{1,128}(?:-2)?", name)
            or type(count) is not int or not 3 <= count <= 99 or count % 2 == 0):
        raise ValueError("invalid Go trial plan")
    names = [name]
    deliveries = {}
    metrics = ["ns/op", "B/op", "allocs/op"]
    # The investigation benchmarks report a separate tail latency for
    # every terminal size and grouping. Never pool those measurements.
    base = name.removesuffix("-2")
    if package == "syswarden-tui/pkg/investigation" and base in (
            "BenchmarkIntegrityNavigation", "BenchmarkTriageNavigation",
            "BenchmarkTriageCoverageNavigation", "BenchmarkTriageCoverageFilters"):
        shapes = ("",) if base == "BenchmarkIntegrityNavigation" else ("separate/", "grouped/")
        names = [f"{base}/{shape}{size}{name[len(base):]}"
                 for shape in shapes for size in ("80x24", "120x40", "180x60")]
        metrics.insert(1, "us/p95")
    elif package == "syswarden-core/engine" and base == "BenchmarkNoticeBurst":
        deliveries = {f"{base}/{size}{name[len(base):]}": 2 * size for size in (32, 256, 2048)}
        names = list(deliveries)
        metrics.insert(1, "ns/delivery")
    limits = delivery.gate.exact_keys(plan["max_growth_bps"], set(metrics), "benchmark limits")
    if any(type(limit) is not int or not 0 <= limit <= 10000 for limit in limits.values()):
        raise ValueError("invalid Go growth limit")
    control_cpu, before = _go_samples(raw[0], commit, control, package, names, count, metrics, deliveries)
    trial_cpu, after = _go_samples(raw[1], commit, trial, package, names, count, metrics, deliveries)
    if control_cpu != trial_cpu:
        raise ValueError("different benchmark CPUs")
    result = dict(benchmark_samples_compared=count * len(names) * 2, benchmark_metrics_compared=len(metrics),
                  benchmark_cases_compared=len(names))
    if len(raw) == 3:
        drift = delivery.gate.exact_keys(plan["max_return_drift_bps"], set(metrics), "control rerun limits")
        if any(type(limit) is not int or not 0 <= limit < 10000 for limit in drift.values()):
            raise ValueError("invalid control rerun limit")
        restored_cpu, restored = _go_samples(raw[2], commit, control, package, names, count, metrics, deliveries)
        if restored_cpu != control_cpu:
            raise ValueError("different control rerun CPU")
        result.update(benchmark_return_samples_compared=count * len(names), compiler_rollback_verified=False)
    if throughput is not None:
        if (type(throughput) not in (tuple, list) or len(throughput) != 2
                or any(type(v) is not int for v in throughput)
                or not 1 <= throughput[0] <= 10**18 or not 0 <= throughput[1] < 10000):
            raise ValueError("invalid operation throughput limits")
        minimum, loss_bps = throughput
        result["benchmark_throughput_samples_compared"] = count * len(names)
    for label in names:
        for index, metric in enumerate(metrics):
            baseline = sorted(row[index] for row in before[label])[count // 2]
            if len(raw) == 3 and any(abs(row[index] - baseline) * 10000 > baseline * drift[metric]
                                     for row in restored[label]):
                raise ValueError("control rerun outside the approved drift range")
            if any(row[index] * 10000 > baseline * (10000 + limits[metric]) for row in after[label]):
                raise ValueError("Go trial exceeded the declared growth limit")
            if metric == "ns/op" and throughput is not None:
                # The reciprocal of the median is the median rate for this odd sample count.
                for sample in after[label]:
                    elapsed = sample[index]
                    if minimum * elapsed > 10**9 or baseline * 10000 < elapsed * (10000 - loss_bps):
                        raise ValueError("Go trial below the declared operation throughput")
    return result


def _go_toolchains(stack, seen, directory, plan, control, trial):
    """Compare the two original compiler downloads without unpacking or executing them."""
    names = {f"go{version}.linux-amd64.tar.gz" for version in (control, trial)}
    delivery.gate.exact_keys(plan, names, "Go archives")
    expected = {}
    for name in names:
        row = delivery.gate.exact_keys(plan[name], {"url", "size", "sha256"}, "Go archive")
        if (row["url"] != "https://go.dev/dl/" + name or type(row["size"]) is not int
                or not 0 < row["size"] <= files.MAX_FILE_BYTES):
            raise ValueError("invalid Go archive identity")
        expected[name] = (row["size"], delivery._require_pin(row["sha256"]))
    if len({pin for _, pin in expected.values()}) != 2:
        raise ValueError("distinct compiler archives required")
    measured = stack.enter_context(files.observe_directory(directory, names, seen=seen))
    if measured != expected:
        raise ValueError("Go toolchains differ from the approved archives")
    return len(measured)


def _archive_sizes(plan, baseline, patch, benchmarks=None, throughput=None, *, check_toolchains=None):
    """Compare every archive and the paired builds and benchmarks selected by the approved plan."""
    if type(plan) is not dict:
        raise ValueError("invalid size plan")
    plan = plan.copy()
    limits = plan.pop("limits", None)
    approved = plan.pop("approved_unix_ms", None)
    schema = plan.pop("schema", None)
    binaries = None
    expected = {"syswarden-archive-size-plan/v3": 2, "syswarden-archive-size-plan/v4": 3,
                "syswarden-archive-size-plan/v5": 3}
    if type(schema) is not str or expected.get(schema, 0) != (len(benchmarks) if benchmarks is not None else 0):
        raise ValueError("benchmark transcripts require the matching prior plan")
    if (schema == "syswarden-archive-size-plan/v5") != (check_toolchains is not None):
        raise ValueError("compiler archives require the matching prior plan")
    if check_toolchains is not None:
        toolchains = plan.pop("toolchains", None)
    if benchmarks is not None:
        benchmark_plan = plan.pop("benchmark", None)
    if schema == "syswarden-archive-size-plan/v2" or schema in expected:
        binaries = delivery.gate.exact_keys(plan.pop("binary_limits", None), {"pie", "static-apk"}, "build profiles")
    elif schema != "syswarden-archive-size-plan/v1":
        raise ValueError("unsupported size plan")
    if (plan != dict(baseline=baseline["commit"], patch=patch["release"],
                     go_version=patch["rebuilds"]["source"]["go_version"])
            or type(approved) is not int or not 0 < approved < patch["rebuilds"]["source_date_epoch"] * 1000
            or type(limits) is not dict):
        raise ValueError("invalid or late package size plan")

    def measured(report):
        files = {item["filename"]: item["size"] for item in report["objects"]}
        return {(item.family, item.package_name): (item.filename, files[item.filename])
                for item in delivery.identity.identity_coordinates(report["release"])}

    before, after = measured(baseline), measured(patch)
    if before.keys() != after.keys() or set(limits) != {name for name, _ in after.values()}:
        raise ValueError("incomplete package size matrix")
    for role, (name, size) in after.items():
        _check_size(limits[name], before[role][1], size, delivery.gate.MAX_PACKAGE_BYTES)
    counts = dict(archive_sizes_compared=len(after))
    if binaries is not None:
        changes = {}
        for profile, bounds in binaries.items():
            prior = baseline["rebuilds"]["profiles"][profile]["binaries"]
            current = patch["rebuilds"]["profiles"][profile]["binaries"]
            delivery.gate.exact_keys(bounds, set(current), "executable limits")
            changes[profile] = {
                name: _check_size(bounds[name], prior[name]["size"], item["size"],
                                  delivery.v5_package_payload.MAX_BINARY_BYTES)
                for name, item in current.items()
            }
        counts["binary_growth_bytes"] = changes
    if benchmarks is not None:
        counts.update(_compare_benchmarks(benchmark_plan, benchmarks, patch["commit"], plan["go_version"], throughput))
        if check_toolchains is not None:
            compared = check_toolchains(toolchains, plan["go_version"], benchmark_plan["trial"])
            counts.update(compiler_archives_compared=compared, compiler_selection_verified=False)
    return counts


def _native_roadmap(pins, report, headers_pin, *, archives=False):
    """Replay the WP19 observations for this exact delivery without exposing private records."""
    if __package__:
        from . import v5_isolation_review as isolation
    else:
        import v5_isolation_review as isolation
    stream, index_pin, previous_pin = pins if len(pins) == 3 else (*pins, None)
    try:
        review = isolation.review(stream, report["release"], report["commit"], headers_pin,
                                  delivery._require_pin(index_pin), native=True, previous_sha256=previous_pin,
                                  archives=archives)
    except (TypeError, RecursionError):
        raise ValueError("invalid native inventory") from None
    summary = isolation._roadmap(review)
    fields = ("receipts_compared", "native_by_operation", "checks_by_operation", "execution_verified", "ivv")
    open_rows = sum(len(cell["gaps"]) for cell in review["cells"])
    result = {key: summary[key] for key in fields} | {"open_rows": open_rows}
    if archives:
        result["archives_compared"] = review["archives_compared"]
    if previous_pin is not None:
        progress = review["progress"]
        result.update(retained_receipts=progress["retained"], added_by_operation=progress["added_by_operation"])
    return result


def _audit_history(stack, seen, releases, retained, installed_sha256, options, *, build_reviews,
                   recovery=None, captures=None, size_plan=None, benchmarks=None, throughput=None,
                   native_roadmap=None, native_archives=False, go_toolchains=None):
    """Rebuild each checkpoint inventory from a separate approved archive review."""
    if len(retained) != len(releases) - 1:
        raise ValueError("one review per earlier release required")
    installed = options.get("installed_release")
    installation = options["installation"]
    _selection(options["release"], installation, installed)
    if installation == "fresh":
        if installed_sha256 is not None:
            raise ValueError("unexpected installed package")
    else:
        delivery._require_pin(installed_sha256)
        if installed not in {record.release for record in releases[:-1]}:
            raise ValueError("installed release missing from retained history")

    source = None
    audits = []
    historical = []
    baseline = None
    catalogs = {}
    rechecks = []
    package_hashes = set()
    inputs = [*retained, (options["directory"], options["support"], options["binding_sha256"])]
    for record, (snapshot, support, pin) in zip(releases, inputs, strict=True):
        snapshot, support = Path(snapshot), Path(support)
        for path in (snapshot, support):
            if not path.is_absolute():
                raise ValueError("absolute review paths required")
            _, info = stack.enter_context(delivery.v5_package_payload._private_root(path))
            key = info.st_dev, info.st_ino
            if key in seen:
                raise ValueError("each release requires separate review inputs")
            seen.add(key)
        # A previous release supplies evidence only. Keep the requested
        # selection exclusively on the current record.
        review = options if record == releases[-1] else dict(
            repository=options["repository"], directory=snapshot, support=support,
            binding_sha256=pin, commit=record.commit, release=record.release,
            family=options["family"], installation="fresh",
        )
        expected_schema = "syswarden-origin-archive-preview/v1"
        if record.release in build_reviews:
            notice, builds = build_reviews[record.release]
            review = review | {"build_exports": builds, "build_before_ms": notice.issued_at * 1000}
            if captures is not None:
                review["capture_catalogs"] = catalogs
            expected_schema = "syswarden-origin-rebuild-preview/v1"
        if native_roadmap is not None and record == releases[-1]:
            review = review | {"native_roadmap": native_roadmap, "native_archives": native_archives}
        # Schedule the target last so edits during an earlier version's
        # final inspection also invalidate the selection.
        report = _candidate(record, review | {"compare_archives": True, "rechecks": rechecks})
        if report["schema"] != expected_schema:
            raise ValueError("archive review missing")
        if record.release in build_reviews and record != releases[-1]:
            historical.append(dict(release=record.release, first_sequence=notice.sequence,
                                   first_issued_at=notice.issued_at, rebuilds=_build_summary(report["rebuilds"])))
        assets = {item["filename"]: item["sha256"] for item in report["objects"]}
        coordinates = delivery.identity.identity_coordinates(record.release)
        for coordinate in coordinates:
            digest = assets[coordinate.filename]
            if digest in package_hashes:
                raise ValueError("archive reused across coordinates")
            package_hashes.add(digest)
            if (record.release == installed and coordinate.package_name == installation
                    and coordinate.family == options["family"]):
                if digest != installed_sha256:
                    raise ValueError("installed archive digest mismatch")
                source = dict(release=installed, filename=coordinate.filename, sha256=digest)
                if recovery is not None:
                    baseline = report
        audits.append(dict(release=record.release, binding_sha256=pin,
                           manifest_sha256=assets[delivery.MANIFEST],
                           signature_sha256=assets[delivery.SIGNATURE],
                           updater_signature_verified=True, archives_compared=len(coordinates)))
    if installation != "fresh" and source is None:
        raise ValueError("installed package not verified")
    if recovery is not None:
        report.update(_check_recovery(recovery, baseline, report, source["filename"], options))
        if size_plan is not None:
            check = None if go_toolchains is None else partial(_go_toolchains, stack, seen, go_toolchains)
            report.update(_archive_sizes(size_plan, baseline, report, benchmarks, throughput, check_toolchains=check))
        if captures is not None:
            report.update(_check_captures(captures, baseline, report, catalogs, options["family"]))
    for recheck in rechecks:
        recheck()
    if historical:
        report["retained_builds"] = historical
    return report | dict(archive_reviews=audits, installed_archive=source)


def _staged_copy(stack, staged, current, options, seen):
    """Keep the per-machine transfer under observation throughout the archive reviews."""
    family = options["family"]
    installed = options["installation"]
    identity = "syswarden-base" if installed == "fresh" else installed
    coordinate, = (item for item in delivery.identity.identity_coordinates(current.release)
                   if item.family == family and item.package_name == identity)
    names = {coordinate.filename, *_verification_names(coordinate.filename, family)}
    return stack.enter_context(files.observe_directory(staged, names, seen=seen))


def _observe_releases(stack, seen, root, releases, *, partial=None):
    tree = delivery.identity._ObservedFiles()
    tree.directory(root, set(), {"latest"} | {record.release for record in releases})
    objects = {}
    for record in releases:
        directory = root / record.release
        if partial is not None and record == releases[-1]:
            measured = stack.enter_context(files.observe_directory(directory, set(partial), seen=seen))
            if measured != partial:
                raise ValueError("interrupted upload differs from the completed objects")
            continue
        measured = stack.enter_context(files.observe_directory(directory, _object_names(record.release), seen=seen))
        _, digest = _entries(record.release, measured)
        if digest != record.inventory_sha256:
            raise ValueError("restored inventory differs from checkpoint")
        objects[record.release] = measured
    stack.callback(tree.recheck)
    return objects


def _interrupted_upload(stack, selection, seen, releases, previous_pin, current, objects):
    """Compare a partial upload while discovery and all retained releases still serve the old set."""
    root, plan = _private_plan(stack, selection, "upload.json", {"mirror"}, seen)
    delivery.gate.exact_keys(plan, {"schema", "previous_sha256", "inventory_sha256", "uploaded"}, "partial upload")
    names = plan["uploaded"]
    if (plan["schema"] != "syswarden-interrupted-upload/v1" or plan["previous_sha256"] != previous_pin
            or plan["inventory_sha256"] != current.inventory_sha256
            or type(names) is not list or not 0 < len(names) < len(objects)
            or any(type(name) is not str or name not in objects for name in names)
            or len(set(names)) != len(names)):
        raise ValueError("expected a proper subset of the new release")
    mirror = root / "mirror"
    stack.enter_context(delivery.v5_package_payload._private_root(mirror))
    stack.enter_context(files.pinned_discovery(mirror / "latest", previous_pin, seen=seen))
    _observe_releases(stack, seen, mirror, releases, partial={name: objects[name] for name in names})
    return dict(uploaded_objects_compared=len(names), outstanding_uploads=len(objects) - len(names),
                upload_recovery_verified=False)


def _reader_responses(stack, selection, readers_pin, seen):
    """Keep the original transfer summaries and their independent review pin under observation."""
    if (type(selection) not in (tuple, list) or len(selection) != 2 or type(selection[0]) is not str
            or not Path(selection[0]).is_absolute()):
        raise ValueError("invalid response export")
    root, _ = stack.enter_context(delivery.v5_package_payload._private_root(Path(selection[0])))
    records = private.Records(root)
    plan = ivv.strict_json(records.read("responses.json", 1024, delivery._require_pin(selection[1])))
    delivery.gate.exact_keys(plan, {"schema", "readers_sha256", "before", "after"}, "response pins")
    versions = {f"syswarden-reader-responses/v{i}": i for i in range(1, 7)}
    if type(plan["schema"]) is not str or plan["schema"] not in versions or plan["readers_sha256"] != readers_pin:
        raise ValueError("wrong response scope")
    version = versions[plan["schema"]]
    limit = 128 << 10 if version >= 2 else 4096
    summaries = {role: records.read(role + ".tsv", limit, delivery._require_pin(plan[role]))
                 for role in ("before", "after")}
    records.claim_files(seen)
    stack.callback(records.recheck)
    return summaries, version


def _cache_headers(fields, size, discovery, observed_ms=None, freshness=None):
    """Check a narrow cache profile using curl's lowercase header arrays."""
    if (type(fields) is not dict or len(fields) > 128
            or any(not re.fullmatch(r"[a-z0-9-]+", key) or type(values) is not list or not values
                   or any(type(v) is not str or not v.isprintable() for v in values)
                   for key, values in fields.items())):
        raise ValueError("invalid response headers")
    if (fields.get("content-length") != [size]
            or {"location", "content-range", "content-encoding", "transfer-encoding"} & fields.keys()):
        raise ValueError("ambiguous response representation")
    policy, = fields.get("cache-control", [])
    age, = fields.get("age", ["0"])
    if not re.fullmatch(r"0|[1-9][0-9]{0,9}", age):
        raise ValueError("invalid response age")
    apparent_age = 0
    if observed_ms is not None:
        value, = fields.get("date", [])
        if not re.fullmatch(r"[A-Z][a-z]{2}, [0-9]{2} [A-Z][a-z]{2} [0-9]{4} [0-9]{2}:[0-9]{2}:[0-9]{2} GMT", value):
            raise ValueError("expected an HTTP date in GMT")
        instant = parsedate_to_datetime(value)
        if format_datetime(instant, usegmt=True) != value:
            raise ValueError("noncanonical response date")
        dated = int(instant.timestamp())
        apparent_age = observed_ms // 1000 - dated
        if apparent_age < 0:
            raise ValueError("response dated after observation")
    if discovery:
        if policy.lower() != "no-store" or age != "0" or apparent_age != 0:
            raise ValueError("discovery cannot be served from storage")
        return
    directives = [token.strip().lower() for token in policy.split(",")]
    if len(directives) != 3 or not {"public", "immutable"}.issubset(directives):
        raise ValueError("unexpected immutable cache policy")
    lifetime, = set(directives) - {"public", "immutable"}
    if (not re.fullmatch(r"max-age=[1-9][0-9]{0,9}", lifetime)
            or max(int(age), apparent_age) >= int(lifetime[8:])):
        raise ValueError("invalid or stale response")
    if freshness is not None:
        reserve_ms, remaining_us = freshness
        # A transfer may start immediately after the preceding GET. Include
        # all unassigned time in this upper bound on the recorded Age.
        date_us = apparent_age * 1_000_000 + (observed_ms % 1000) * 1000
        age_us = int(age) * 1_000_000 + remaining_us
        if "age" not in fields or max(date_us, age_us) + reserve_ms * 1000 > int(lifetime[8:]) * 1_000_000:
            raise ValueError("insufficient cache lifetime at completion")
    if observed_ms is not None:
        return dated


def request_sequence_sha256(channel_sha256: str, targets: list[str]) -> str:
    """Bind the ordered GET destinations to one independently verified discovery response."""
    scope = bytes.fromhex(delivery._require_pin(channel_sha256))
    ordered = "".join(url + "\n" for url in targets).encode("ascii")
    return ivv.digest(b"syswarden.promotion-requests.v1\0" + scope + ordered)


def _consent_window(stack, selection, revoked, approved, excluded, repository, releases, seen):
    """Authenticate a local approval of both ordered disclosures for a bounded rehearsal."""
    if (type(selection) not in (list, tuple) or len(selection) != 4
            or any(type(v) is not str or not re.fullmatch(r"[1-9][0-9]{0,14}", v) for v in selection[2:])):
        raise ValueError("invalid reader approval")
    start, end = map(int, selection[2:])
    if not start < end <= 253402300799999:
        raise ValueError("invalid reader approval interval")
    message = (b"syswarden-promotion-consent/v1\0" + bytes.fromhex(approved["before"] + approved["after"])
               + start.to_bytes(8, "big") + end.to_bytes(8, "big"))
    _independent_signature(stack, selection[:2], revoked, excluded, repository, releases, seen,
                           key_file="operator.der", signature_file="consent.sig", message=message)
    return start, end


def _transfer_us(seconds):
    if not re.fullmatch(r"(?:0|[1-9][0-9]{0,8})\.[0-9]{6}", seconds) or seconds == "0.000000":
        raise ValueError("invalid transfer timing")
    return int(seconds.replace(".", ""))


def _compare_responses(raw, urls, captured, *, version, interval, freshness_ms, consent_window=None):
    """Require one direct HTTP 200 response per captured file, beginning with discovery."""
    discovery = BASE + "latest/channel.json"
    pending = {discovery: "channel.json", **{url: name for name, url in urls.items()}}
    data = raw.decode("utf-8")
    decoder = json.JSONDecoder(object_pairs_hook=delivery.v5_acceptance.unique_object)
    count = len(pending)
    elapsed_us = 0
    earliest_end_us = interval[0] * 1000
    targets = []
    for index in range(count):
        freshness = None
        if version >= 2:
            url, status, redirects, size, exit_code, tls, body = data.split("\t", 6)
            if exit_code != "0" or tls != "0":
                raise ValueError("failed transfer or TLS verification")
            if version >= 5:
                method, seconds, body = body.split("\t", 2)
                if method != "GET":
                    raise ValueError("unexpected transfer method")
                duration = _transfer_us(seconds)
                tail_us = 0
                if version >= 6:
                    first, body = body.split("\t", 1)
                    tail_us = duration - _transfer_us(first)
                    if tail_us < 0:
                        raise ValueError("first byte after transfer completion")
                if not index:
                    # The recorded resolution is the end of the discovery GET.
                    if consent_window is not None:
                        started_us = interval[0] * 1000 - duration
                        if started_us < consent_window[0] * 1000 or interval[1] >= consent_window[1]:
                            raise ValueError("download outside the signed approval interval")
                    # The no-store Date must match the second of resolution.
                    if tail_us > (interval[0] % 1000) * 1000:
                        raise ValueError("discovery first byte precedes its date")
                else:
                    # The other transfers must fit sequentially before completion.
                    if freshness_ms is not None:
                        freshness = (freshness_ms, (interval[1] - interval[0]) * 1000 - elapsed_us)
                    elapsed_us += duration
                    if elapsed_us > (interval[1] - interval[0]) * 1000:
                        raise ValueError("transfers exceed the sequential download interval")
            fields, end = decoder.raw_decode(body)
            if not body.startswith("\n", end):
                raise ValueError("incomplete response headers")
            data = body[end + 1:]
            # For this profile discovery must be current at resolution, and
            # every immutable object must remain fresh through completion.
            observed = interval[0 if index == 0 else 1] if version >= 3 else None
            dated = _cache_headers(fields, size, index == 0, observed, freshness)
            if version >= 5 and index:
                # The first byte cannot predate the response. Leave time for
                # the rest of this body as well as all later transfers.
                earliest_end_us = max(earliest_end_us + duration, dated * 1_000_000 + tail_us)
                if earliest_end_us > interval[1] * 1000:
                    raise ValueError("response date leaves insufficient time for subsequent downloads")
        else:
            line, separator, data = data.partition("\n")
            if not separator:
                raise ValueError("incomplete reader response")
            url, status, redirects, size = line.split("\t")
        name = pending.pop(url, None)
        if (name is None or (index == 0 and url != discovery) or status != "200"
                or redirects != "0" or size != str(captured[name][0])):
            raise ValueError("missing, redirected or incomplete reader response")
        if version >= 4:
            # The header profile excludes encoding and partial responses.
            # Bind each response to the bytes from its own reader and URL.
            digest = base64.b64encode(bytes.fromhex(captured[name][1])).decode("ascii")
            if fields.get("content-digest") != [f"sha-256=:{digest}:"]:
                raise ValueError("reader content digest differs from the captured body")
        targets.append(url)
    if data:
        raise ValueError("unexpected reader response")
    return targets


def _minimal_requests(raw, targets):
    """Match original HTTP/1.1 bytes, including the end of each request and the end of the stream."""
    expected = "".join(
        f"GET {url.removeprefix('https://syswarden.io')} HTTP/1.1\r\nHost: syswarden.io\r\nAccept: */*\r\n\r\n"
        for url in targets
    )
    if raw != expected.encode("ascii"):
        raise ValueError("outbound requests differ from the approved minimal profile")


def _promotion_readers(stack, selection, previous, current, objects, options, seen, now_ms,
                       responses=None, freshness_ms=None, requests=None, consent_window=None):
    """Check two overlapping transfers, each pinned to its own discovery result."""
    root, plan = _private_plan(stack, selection, "readers.json", {"before", "after"}, seen)
    delivery.gate.exact_keys(plan, {"schema", "before", "after"}, "reader comparison")
    if plan["schema"] != "syswarden-promotion-readers/v1":
        raise ValueError("wrong reader profile")
    if responses is not None:
        summaries, version = _reader_responses(stack, responses, selection[1], seen)
        if freshness_ms is not None and (version < 5 or type(freshness_ms) is not int or freshness_ms <= 0):
            raise ValueError("a positive freshness reserve requires sequential transfers")
        if requests is not None:
            if version < 5:
                raise ValueError("outbound request review requires sequential transfers")
            pair = _read_pair(stack, requests, seen, ("before.http", "after.http"), 16384)
            outbound = dict(zip(("before", "after"), pair, strict=True))
    compared = 0
    sequences = {}
    family = options["family"]
    package = "syswarden-base" if options["installation"] == "fresh" else options["installation"]
    switch = current.issued_at * 1000
    for role, record in (("before", previous), ("after", current)):
        row = plan[role]
        delivery.gate.exact_keys(row, {"resolved_unix_ms", "completed_unix_ms", "urls"}, "reader observation")
        start, end = row["resolved_unix_ms"], row["completed_unix_ms"]
        if (type(start) is not int or type(end) is not int
                or not record.issued_at * 1000 <= start < record.expires_at * 1000 or not start < end <= now_ms):
            raise ValueError("invalid reader interval")
        if role == "before":
            if not start < switch:
                raise ValueError("stale discovery")
            first_end = end
        elif start >= first_end:
            raise ValueError("reader intervals do not overlap")
        selected, = (item.filename for item in delivery.identity.identity_coordinates(record.release)
                     if item.family == family and item.package_name == package)
        names = {selected, *_verification_names(selected, family)}
        if row["urls"] != {name: BASE + record.release + "/" + name for name in names}:
            raise ValueError("reader used an unexpected object URL")
        expected = {name: objects[record.release][name] for name in names}
        discovery = channel.canonical(record)
        expected["channel.json"] = (len(discovery), ivv.digest(discovery))
        captured = stack.enter_context(files.observe_directory(root / role, set(expected), seen=seen))
        if captured != expected:
            raise ValueError("reader received a mixed or incomplete release")
        if responses is not None:
            targets = _compare_responses(summaries[role], row["urls"], captured, version=version,
                                         interval=(start, end), freshness_ms=freshness_ms,
                                         consent_window=consent_window)
            compared += len(targets)
            if requests is not None:
                _minimal_requests(outbound[role], targets)
            if version >= 5:
                sequences[role] = request_sequence_sha256(captured["channel.json"][1], targets)
    if responses is None:
        return {}
    result = dict(reader_responses_compared=compared, live_routing_verified=False)
    if version >= 2:
        result["reader_headers_compared"] = compared
    if version >= 3:
        result["reader_dates_compared"] = compared
    if version >= 4:
        result["reader_content_digests_compared"] = compared
    if version >= 5:
        result.update(reader_sequential_gets_compared=compared, reader_request_sha256=sequences,
                      reader_object_deadlines_compared=compared - len(sequences))
    if version >= 6:
        result["reader_first_byte_times_compared"] = compared
    if freshness_ms is not None:
        result["reader_freshness_compared"] = compared - len(sequences)
    if requests is not None:
        result.update(minimal_requests_compared=compared, capture_completeness_verified=False)
    return result


def _restore(*, origin, channel_sha256, previous, previous_sha256, earlier, retained,
             installed_sha256, staged=None, builds=None, retained_builds=None, recovery_copy=None,
             patch_captures=None, patch_state=None, patch_interruption=None, cache_copy=None,
             before_promotion=None, promotion_readers=None, reader_responses=None, patch_support=None,
             support_review=None, revoked_reviewer=(), support_issuer=None, revoked_issuer=(),
             issuer_window=None, appointment_authority=None, revoked_authority=(),
             archive_size_plan=None, go_benchmarks=None, go_throughput=None, go_toolchains=None,
             support_calendar=None, calendar_authority=None, revoked_calendar=(), reader_freshness_ms=None,
             reader_requests=None, interrupted_upload=None, go_return_sha256=None, native_roadmap=None,
             native_previous_sha256=None, discovery_support=False, approved_reader_sequences=None,
             native_archives=False, recovery_reserve_ms=None, reader_consent=None, revoked_operator=(), **options):
    """Compare a complete private restore against independent discovery checkpoints."""
    if type(earlier) is not list or len(earlier) >= channel.MAX_CHECKPOINTS:
        raise ValueError("invalid checkpoint count")
    if staged is not None and retained is None:
        raise ValueError("staged copies require complete archive review")
    if builds is not None and staged is None:
        raise ValueError("paired patch review requires the staged transfer")
    if recovery_copy is not None and (retained is None or builds is None or retained_builds is None):
        raise ValueError("recovery requires the complete patch build history")
    if archive_size_plan is not None and recovery_copy is None:
        raise ValueError("archive size limits require the complete recovery pair")
    if go_benchmarks is not None and archive_size_plan is None:
        raise ValueError("benchmark comparison requires a prior package size plan")
    if (go_throughput is not None or go_return_sha256 is not None) and go_benchmarks is None:
        raise ValueError("operation throughput and control reruns require benchmark transcripts")
    if go_toolchains is not None and go_return_sha256 is None:
        raise ValueError("compiler archives require the control rerun")
    if patch_captures is not None and recovery_copy is None:
        raise ValueError("patch captures require a reviewed recovery copy")
    if patch_state is not None and patch_captures is None:
        raise ValueError("patch state requires the three installed captures")
    if patch_interruption is not None and patch_state is None:
        raise ValueError("interruption history requires patch state")
    if patch_support is not None and patch_interruption is None:
        raise ValueError("a support comparison requires the interrupted patch history")
    if ((support_review is not None and patch_support is None)
            or (revoked_reviewer and support_review is None)):
        raise ValueError("incomplete patch reviewer selection")
    if ((support_issuer is not None and support_review is None)
            or ((revoked_issuer or issuer_window is not None) and support_issuer is None)):
        raise ValueError("incomplete policy issuer selection")
    if ((appointment_authority is not None and issuer_window is None)
            or (revoked_authority and appointment_authority is None)):
        raise ValueError("incomplete appointment authority selection")
    if support_calendar is not None and appointment_authority is None:
        raise ValueError("release calendar requires an authenticated issuer appointment")
    if ((calendar_authority is not None and support_calendar is None)
            or (revoked_calendar and calendar_authority is None)):
        raise ValueError("incomplete calendar authority selection")
    if discovery_support and calendar_authority is None:
        raise ValueError("discovery support requires an authenticated calendar")
    if recovery_reserve_ms is not None and (not discovery_support or type(recovery_reserve_ms) is not int
                                            or recovery_reserve_ms <= 0):
        raise ValueError("a positive recovery reserve requires supported discovery")
    if (promotion_readers is not None or interrupted_upload is not None) and before_promotion is None:
        raise ValueError("reader and interrupted upload comparisons require both promotion snapshots")
    if reader_responses is not None and promotion_readers is None:
        raise ValueError("responses require separate reader exports")
    if (reader_freshness_ms is not None or reader_requests is not None) and reader_responses is None:
        raise ValueError("freshness and request reviews require reader responses")
    if approved_reader_sequences is not None and reader_requests is None:
        raise ValueError("prior request approval requires original outbound captures")
    if ((reader_consent is not None and approved_reader_sequences is None)
            or (revoked_operator and reader_consent is None)):
        raise ValueError("incomplete signed reader approval")
    if native_roadmap is not None and retained is None:
        raise ValueError("the native roadmap requires an archive review")
    if native_archives and native_roadmap is None:
        raise ValueError("campaign archives require a native roadmap")
    if native_previous_sha256 is not None:
        if native_roadmap is None:
            raise ValueError("previous inventory requires a current native roadmap")
        native_roadmap = (*native_roadmap, delivery._require_pin(native_previous_sha256))
    if cache_copy is not None and (retained is None or not isinstance(cache_copy, Path)
                                   or not cache_copy.is_absolute()):
        raise ValueError("cache comparison requires archive review and an absolute path")
    if before_promotion is not None and (cache_copy is None or not isinstance(before_promotion, Path)
                                         or not before_promotion.is_absolute()):
        raise ValueError("both cache exports required")
    start = time.time_ns()
    latest = origin / "latest"
    history = []
    seen = set()
    support_end = None
    with ExitStack() as stack:
        stack.enter_context(delivery.v5_package_payload._private_root(origin))
        raw = stack.enter_context(files.pinned_discovery(latest, channel_sha256, seen=seen))
        current = channel.decode(raw)
        for directory, pin in [*earlier, (previous, previous_sha256)]:
            raw = stack.enter_context(files.pinned_discovery(Path(directory), pin, seen=seen))
            history.append(channel.decode(raw))
        releases = channel.retained(history, current, start // 1_000_000_000)
        build_reviews = _patch_builds(releases, history, options, builds, retained_builds)
        _retained_sources(options["repository"], releases)
        if staged is not None:
            transfer = _staged_copy(stack, staged, current, options, seen)
        recovery = None
        if recovery_copy is not None:
            recovery = _recovery_copy(stack, recovery_copy, releases[-2], options, seen)
        size_plan = None
        if archive_size_plan is not None:
            _, size_plan = _private_plan(stack, archive_size_plan, "sizes.json", set(), seen)
        benchmarks = None
        if go_benchmarks is not None:
            benchmarks = _read_pair(stack, go_benchmarks, seen, ("control.bench", "trial.bench"),
                                    128 << 10, restored_pin=go_return_sha256)
        captures = None if patch_captures is None else _observe_captures(stack, patch_captures, seen)
        if patch_state is not None:
            state = _observe_patch_state(stack, patch_state, recovery_copy[1], seen)
            if patch_interruption is not None:
                observations = _observe_interruption(stack, patch_interruption, state, patch_state[1],
                                                     current, start // 1_000_000, seen)
                if patch_support is not None:
                    support_end = _patch_support(stack, patch_support, state, patch_state[1], observations,
                                                 seen, start // 1_000_000, issuer_window,
                                                 pair=(options["installed_release"], options["release"]),
                                                 calendar=support_calendar)
                    if support_review is not None:
                        expires = _support_review(
                            stack, support_review, revoked_reviewer, patch_support[1], patch_interruption[1],
                            observations[-1]["observed_unix_ms"], options, channel_sha256, releases[-2].commit,
                            seen, start // 1_000_000,
                        )
                        support_end = min(support_end, expires)
        if support_issuer is not None:
            scope = bytes.fromhex(channel_sha256) + bytes.fromhex(patch_support[1])
            _independent_signature(stack, support_issuer, revoked_issuer, (support_review[1],),
                                   options["repository"], releases, seen, key_file="issuer.der",
                                   signature_file="support.sig", message=b"syswarden-patch-support/v1\0" + scope)
            if appointment_authority is not None:
                # Bind the external receipt and the complete appointment to
                # this issuer and policy, even when two approvals coincide.
                times = b"".join(value.to_bytes(8, "big") for value in issuer_window)
                _independent_signature(
                    stack, appointment_authority, revoked_authority, (support_review[1], support_issuer[1]),
                    options["repository"], releases, seen, key_file="authority.der",
                    signature_file="appointment.sig", message=b"syswarden-patch-appointment/v1\0"
                    + scope + bytes.fromhex(support_issuer[1]) + times,
                )
        if calendar_authority is not None:
            excluded = (support_review[1], support_issuer[1], appointment_authority[1])
            _independent_signature(stack, calendar_authority, revoked_calendar, excluded, options["repository"],
                                   releases, seen, key_file="calendar.der", signature_file="calendar.sig",
                                   message=_calendar_message(support_calendar, releases))
            if discovery_support:
                supported_notices = _discovery_support(support_calendar, history, current)
                if recovery_reserve_ms is not None:
                    elapsed = observations[-1]["observed_unix_ms"] - observations[0]["observed_unix_ms"]
                    if recovery_reserve_ms < elapsed:
                        raise ValueError("reserve shorter than the recorded interruption and return")
                    # Check the residual window again after all archive and signature reads.
                    support_end = min(support_end, current.expires_at * 1000) - recovery_reserve_ms
        objects = _observe_releases(stack, seen, origin, releases)
        if before_promotion is not None:
            # While discovery still selects the previous version, the new
            # immutable directory must already be complete, including signatures.
            if history[-1].release == current.release or history[-1].expires_at < current.issued_at:
                raise ValueError("expected a new version without a discovery gap")
            stack.enter_context(delivery.v5_package_payload._private_root(before_promotion))
            stack.enter_context(files.pinned_discovery(before_promotion / "latest", previous_sha256, seen=seen))
            _observe_releases(stack, seen, before_promotion, releases)
            if interrupted_upload is not None:
                upload = _interrupted_upload(stack, interrupted_upload, seen, releases, previous_sha256,
                                             current, objects[current.release])
        if cache_copy is not None:
            stack.enter_context(delivery.v5_package_payload._private_root(cache_copy))
            # A second snapshot must expose exactly the same discovery bytes
            # and all retained versions, including unselected formats.
            stack.enter_context(files.pinned_discovery(cache_copy / "latest", channel_sha256, seen=seen))
            _observe_releases(stack, seen, cache_copy, releases)
        if promotion_readers is not None:
            consent_window = None
            if approved_reader_sequences is not None:
                before, after = approved_reader_sequences
                approved = dict(before=delivery._require_pin(before), after=delivery._require_pin(after))
                if reader_consent is not None:
                    roles = (support_review, support_issuer, appointment_authority, calendar_authority)
                    excluded = {role[1] for role in roles if role is not None}
                    consent_window = _consent_window(stack, reader_consent, revoked_operator, approved, excluded,
                                                     options["repository"], releases, seen)
            responses = _promotion_readers(stack, promotion_readers, history[-1], current, objects, options, seen,
                                           start // 1_000_000, reader_responses, reader_freshness_ms, reader_requests,
                                           consent_window)
            if approved_reader_sequences is not None:
                if approved != responses["reader_request_sha256"]:
                    raise ValueError("reader sequence differs from the approved disclosure")
                responses.update(approved_reader_sequences_compared=2, consent_verified=False)
                if consent_window is not None:
                    responses.update(reader_approval_signature_verified=True, reader_approval_windows_compared=2)
        # A match to the historical bytes cannot replace the current review.
        if retained is None:
            report = _candidate(current, options)
        else:
            report = _audit_history(stack, seen, releases, retained, installed_sha256, options,
                                    build_reviews=build_reviews, recovery=recovery, captures=captures,
                                    size_plan=size_plan, benchmarks=benchmarks, throughput=go_throughput,
                                    native_roadmap=native_roadmap, native_archives=native_archives,
                                    go_toolchains=go_toolchains)
        if staged is not None:
            selected = {report["selected_url"], *report["verification_urls"]}
            expected = {item["filename"]: (item["size"], item["sha256"])
                        for item in report["objects"] if item["url"] in selected}
            if len(expected) != len(selected) or expected != transfer:
                raise ValueError("staged copy differs from target")
        if cache_copy is not None:
            report.update(cache_releases_compared=len(releases), live_cache_verified=False)
        if before_promotion is not None:
            report.update(prepromotion_releases_compared=len(releases),
                          prepromotion_sequence=history[-1].sequence, atomic_promotion_verified=False)
            if interrupted_upload is not None:
                report.update(upload)
        if patch_state is not None:
            report.update(patch_state_exports_compared=6)
        if patch_interruption is not None:
            report.update(patch_observations=[row["stage"] for row in observations], backup_exports_compared=2,
                          interrupted_recovery_verified=False)
        if patch_support is not None:
            report.update(patch_support_compared=True, support_policy_authenticated=support_issuer is not None)
            if issuer_window is not None:
                report.update(issuer_appointment_compared=True)
                if appointment_authority is not None:
                    report.update(issuer_appointment_authenticated=True)
                    if support_calendar is not None:
                        report.update(support_periods_compared=2)
            if support_review is not None:
                report.update(support_review_signature_verified=True)
        if calendar_authority is not None:
            report.update(support_calendar_authenticated=True)
            if discovery_support:
                report.update(supported_discovery_records=supported_notices)
                if recovery_reserve_ms is not None:
                    report.update(recovery_reserve_compared=True)
        if promotion_readers is not None:
            report.update(reader_exports_compared=2, concurrent_downloads_verified=False)
            report.update(responses)
    if retained is None:
        report.update(schema="syswarden-origin-restore-preview/v1", historical_signatures_rechecked=False)
    elif staged is not None:
        report.update(schema="syswarden-origin-staged-restore-preview/v1",
                      staged_objects=_transfer_summary(transfer))
        if build_reviews:
            notice, _ = build_reviews[current.release]
            report.update(schema="syswarden-origin-patch-restore-preview/v1",
                          rebuilds=_build_summary(report["rebuilds"]),
                          first_patch_sequence=notice.sequence, first_patch_issued_at=notice.issued_at,
                          historical_builds_compared=False, rollback_compatibility_verified=False)
            if "retained_builds" in report:
                report.update(schema="syswarden-origin-history-rebuild-preview/v1", historical_builds_compared=True)
            if recovery is not None:
                report["schema"] = "syswarden-origin-recovery-preview/v1"
            if captures is not None:
                report["schema"] = "syswarden-origin-patch-captures-preview/v1"
    else:
        report.update(schema="syswarden-origin-archive-restore-preview/v1")
    report.update(checkpoint_sha256=[ivv.digest(channel.canonical(record)) for record in history],
                  restored_releases=[dict(release=item.release, commit=item.commit,
                                          inventory_sha256=item.inventory_sha256) for item in releases])
    if native_roadmap is not None and report["native_roadmap"]["open_rows"]:
        # A partial campaign is useful to plan work. Withhold the package selection.
        fields = ("release", "commit", "binding_sha256", "inventory_sha256", "native_roadmap",
                  "preview_only", "release_acceptance")
        report = {key: report[key] for key in fields} | {"schema": "syswarden-native-roadmap-gaps/v1"}
    return _finish(start, history[-1], current, channel_sha256, report, support_end=support_end)


def restore(*, origin, channel_sha256, previous, previous_sha256, earlier, **options):
    """Check all restored bytes and repeat the target delivery review."""
    return _restore(origin=origin, channel_sha256=channel_sha256, previous=previous,
                    previous_sha256=previous_sha256, earlier=earlier, retained=None,
                    installed_sha256=None, **options)


def audit_restore(*, retained, installed_sha256=None, build_base=None, pie_builds=None, apk_builds=None,
                  retained_builds=None, recovery_copy=None, patch_captures=None, **options):
    """Repeat updater authentication and archive review for every restored version."""
    if (type(retained) is not list or len(retained) >= channel.MAX_RELEASES
            or any(type(row) not in (tuple, list) or len(row) != 3 for row in retained)):
        raise ValueError("invalid prior release review list")
    builds = (build_base, pie_builds, apk_builds)
    if all(value is None for value in builds):
        builds = None
    elif any(value is None for value in builds):
        raise ValueError("complete patch source and build selections required")
    return _restore(retained=retained, installed_sha256=installed_sha256, builds=builds,
                    retained_builds=retained_builds, recovery_copy=recovery_copy, patch_captures=patch_captures,
                    **options)


class _Once(argparse.Action):
    def __call__(self, parser, namespace, values, option_string=None):
        if getattr(namespace, self.dest, None) is not None:
            parser.exit(2, "Rejected duplicate review option.\n")
        setattr(namespace, self.dest, True if self.nargs == 0 else values)


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        self.exit(2, "Invalid offline package review arguments.\n")


def add_build_options(parser, action):
    parser.add_argument("--build-base", action=action, help="exact parent of the candidate for paired builds")
    for profile in ("pie", "apk"):
        parser.add_argument("--" + profile + "-builds", action=action, nargs=4,
                            metavar=("EXPORT", "SHA256", "REBUILD", "SHA256"))


def main() -> int:
    parser = _Parser(description=__doc__, allow_abbrev=False)
    modes = parser.add_subparsers(dest="action", required=True)
    checks = {"inventory": inventory, "rehearse": rehearse, "restore": restore, "audit-restore": audit_restore}
    for name in checks:
        mode = modes.add_parser(name, allow_abbrev=False)
        restoring = name in ("restore", "audit-restore")
        add = partial(mode.add_argument, action=_Once)
        for directory in ("repository", "directory", "support"):
            add("--" + directory, type=Path, required=True)
        for field in ("binding-sha256", "release", "commit"):
            add("--" + field, required=True)
        add("--family", choices=delivery.identity.FAMILIES, required=True)
        add("--installation", choices=delivery.CHOICES, required=True)
        add("--installed-release")
        if name != "inventory":
            add("--origin", type=Path, required=True)
            add("--channel-sha256", required=True)
        if restoring:
            add("--previous", type=Path, required=True)
            add("--previous-sha256", required=True)
            mode.add_argument("--earlier", action="append", nargs=2, metavar=("DIRECTORY", "SHA256"), default=[])
        if name == "audit-restore":
            add("--installed-sha256")
            add("--native-roadmap", metavar="INDEX_SHA256",
                help="replay the candidate's native isolation inventory and receipts from standard input")
            add("--native-previous-sha256", metavar="PREVIOUS_INDEX_SHA256",
                help="require the current native campaign to retain every earlier outcome and add observations")
            add("--native-archives", nargs=0, default=argparse.SUPPRESS,
                help="compare packages and detached signatures retained by the native campaign")
            add("--cache-copy", type=Path, help="compare a separate cache export of discovery and all retained objects")
            add("--before-promotion", type=Path,
                help="also check that every object was present with the preceding discovery record")
            add("--interrupted-upload", nargs=2, metavar=("DIRECTORY", "UPLOAD_SHA256"),
                help="check the retained releases and a partial upload under the old discovery record")
            add("--promotion-readers", nargs=2, metavar=("DIRECTORY", "READERS_SHA256"),
                help="compare two overlapping reader exports across the discovery switch")
            add("--reader-responses", nargs=2, metavar=("DIRECTORY", "RESPONSES_SHA256"),
                help="compare direct HTTP response summaries for both readers including discovery")
            add("--reader-freshness-ms", type=int,
                help="require remaining cache lifetime for each immutable download at reader completion")
            add("--reader-requests", nargs=3, metavar=("DIRECTORY", "BEFORE_SHA256", "AFTER_SHA256"),
                help="check the exact outbound HTTP/1.1 bytes against the minimal download profile")
            add("--approved-reader-sequences", nargs=2, metavar=("BEFORE_SHA256", "AFTER_SHA256"),
                help="compare both observed request sequences with independently approved discovery and URL order")
            add("--reader-consent", nargs=4, metavar=("DIRECTORY", "KEY_SHA256", "FROM_MS", "UNTIL_MS"),
                help="verify a local signature on the two approved sequences and check both download intervals")
            mode.add_argument("--revoked-operator", action="append", default=[], metavar="SHA256",
                              help="exclude this operator key from reader approval verification")
            add("--staged", type=Path, help="check the selected package and verification files in a private copy")
            add("--recovery-copy", nargs=2, metavar=("DIRECTORY", "PAIR_SHA256"),
                help="compare a pinned recovery plan and the prior package with the full patch build history")
            add("--patch-captures", nargs=3, type=Path, metavar=("BASELINE", "PATCH", "RESTORED"),
                help="compare three private copies of the installed executables and catalog with the recovery pair")
            add("--patch-state", nargs=2, metavar=("DIRECTORY", "STATE_SHA256"),
                help="also compare configuration and data during the patch and return")
            add("--patch-interruption", nargs=2, metavar=("DIRECTORY", "HISTORY_SHA256"),
                help="compare the preflight backup and ordered logs of an interrupted patch rehearsal")
            add("--patch-support", nargs=2, metavar=("DIRECTORY", "SUPPORT_SHA256"),
                help="check the declared support period and recovery mode for this exact patch history")
            add("--support-review", nargs=2, metavar=("DIRECTORY", "REVIEWER_SHA256"),
                help="verify a detached historical review of this policy and interrupted patch")
            mode.add_argument("--revoked-reviewer", action="append", default=[], metavar="SHA256",
                              help="exclude this reviewer key from a signed support comparison")
            add("--support-issuer", nargs=2, metavar=("DIRECTORY", "ISSUER_SHA256"),
                help="also authenticate this channel's support policy with an independent issuer key")
            add("--issuer-window", nargs=3, type=int, metavar=("FROM_MS", "APPROVAL_MS", "UNTIL_MS"),
                help="compare independent appointment dates and approval time for the selected issuer")
            add("--appointment-authority", nargs=2, metavar=("DIRECTORY", "AUTHORITY_SHA256"),
                help="verify independent authorization of this issuer window and policy approval receipt")
            add("--support-calendar", nargs=6, metavar=("BASELINE", "FROM_MS", "UNTIL_MS",
                                                       "PATCH", "FROM_MS", "UNTIL_MS"),
                help="check the signed policy against both releases' independent support periods")
            add("--calendar-authority", nargs=2, metavar=("DIRECTORY", "KEY_SHA256"),
                help="verify the independent signature over both support periods and immutable releases")
            add("--discovery-support", nargs=0, default=argparse.SUPPRESS,
                help="check uninterrupted discovery within the signed release calendar for the maintenance pair")
            add("--recovery-reserve-ms", type=int,
                help="require time for a complete interrupted rehearsal before the first approval expires")
            mode.add_argument("--revoked-calendar", action="append", default=[], metavar="SHA256",
                              help="exclude this calendar key from support verification")
            mode.add_argument("--revoked-authority", action="append", default=[], metavar="SHA256",
                              help="exclude this authority from appointment verification")
            mode.add_argument("--revoked-issuer", action="append", default=[], metavar="SHA256",
                              help="exclude this policy issuer key from a signed support comparison")
            add("--archive-size-plan", nargs=2, metavar=("DIRECTORY", "SIZES_SHA256"),
                help="compare measured package sizes with limits set before the patch commit")
            add("--go-benchmarks", nargs=3, metavar=("DIRECTORY", "CONTROL_SHA256", "TRIAL_SHA256"),
                help="compare repeated Go benchmark results on the patch source against prior limits")
            add("--go-return-sha256", metavar="RESTORED_SHA256",
                help="compare a restored control run with the original measurements and prior drift limits")
            add("--go-toolchains", type=Path, metavar="DIRECTORY",
                help="compare both Linux AMD64 compiler archives with the prior benchmark plan")
            add("--go-throughput", nargs=2, type=int, metavar=("MIN_OPS_PER_SECOND", "MAX_LOSS_BPS"),
                help="check each trial operation rate against absolute and relative limits")
            add_build_options(mode, _Once)
            mode.add_argument("--retained", action="append", nargs=3,
                              metavar=("DIRECTORY", "SUPPORT", "BINDING_SHA256"), default=[])
            mode.add_argument("--retained-builds", action="append", nargs=10,
                              metavar=("RELEASE", "BASE", "PIE", "SHA256", "PIE_REBUILD", "SHA256",
                                       "APK", "SHA256", "APK_REBUILD", "SHA256"),
                              help="repeat in order for every earlier release with paired patch builds")
    rehearsal = modes.choices["rehearse"]
    state = rehearsal.add_mutually_exclusive_group(required=True)
    state.add_argument("--first", action=_Once, nargs=0, default=argparse.SUPPRESS)
    state.add_argument("--previous", action=_Once, type=Path)
    rehearsal.add_argument("--previous-sha256", action=_Once)
    add_build_options(rehearsal, _Once)
    options = vars(parser.parse_args())
    check = checks[options.pop("action")]
    if options.get("native_roadmap") is not None:
        options["native_roadmap"] = (sys.stdin.buffer, options["native_roadmap"])
    try:
        report = check(**options)
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
        print("Offline package review failed. No release selected.", file=sys.stderr)
        return 1
    print(json.dumps(report, sort_keys=True))
    return 3 if report.get("schema") == "syswarden-native-roadmap-gaps/v1" else 0


if __name__ == "__main__":
    sys.exit(main())
