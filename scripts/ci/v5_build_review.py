"""Compare the binaries of a reviewed source change or a complete compiler trial.

Only the trusted source reviewer supplies commit IDs and role names. The
private plan supplies independent pins and never selects paths or commands.
"""

from __future__ import annotations

from pathlib import Path
import stat
import time

if __package__:
    from . import native_package_identity_evidence as identity
    from . import native_package_signature_gate as gate
    from . import v5_delivery_review as delivery
    from . import v5_migration_build as build
    from . import v5_package_payload as payloads
else:
    import native_package_identity_evidence as identity
    import native_package_signature_gate as gate
    import v5_delivery_review as delivery
    import v5_migration_build as build
    import v5_package_payload as payloads


def _scope(source):
    if source["schema"] == "syswarden.toolchain-return.v1":
        trial, restored = source["trial"], source["restored"]
        version = "go" + trial["go_version"]
        if ("go" + restored["go_version"] != build.BASELINE
                or not build.EVALUATION.fullmatch(version)):
            raise ValueError("unexpected compiler transition")
        return trial["base"], {
            "baseline": (trial["base"], build.BASELINE),
            "trial": (trial["candidate"], version),
            "restored": (restored["candidate"], build.BASELINE),
        }
    if source["schema"] == "syswarden.squash-review.v1":
        source = source["merged"]
    if source["schema"] != "syswarden.source-review.v1" or "go" + source["go_version"] != build.BASELINE:
        raise ValueError("compiler evaluation needs the complete return")
    return source["base"], {"candidate": (source["candidate"], build.BASELINE)}


def _plan(raw, base, expected, now_ms):
    plan = gate.exact_keys(gate.decode_json(raw, "build plan"), {"schema", "base", "stages"}, "build plan")
    if plan["schema"] != "syswarden.build-plan.v1" or plan["base"] != base:
        raise ValueError("unexpected build scope")
    stages = gate.exact_keys(plan["stages"], set(expected), "build stages")
    previous = 0
    seen = set()
    for role, (commit, compiler) in expected.items():
        row = gate.exact_keys(stages[role], {
            "commit", "go_version", "source_date_epoch", "built_unix_ms", "executables",
        }, "build")
        epoch, built = row["source_date_epoch"], row["built_unix_ms"]
        if (row["commit"] != commit or row["go_version"] != compiler
                or type(epoch) is not int or type(built) is not int
                or not 0 < epoch * 1000 <= built or not previous < built <= now_ms):
            raise ValueError("inconsistent build history")
        previous = built
        pins = gate.exact_keys(row["executables"], set(build.BINARIES), "executables")
        for value in pins.values():
            if delivery._require_pin(value) in seen:
                raise ValueError("repeated executable")
            seen.add(value)
    return stages


def _read_plan(observed, directory, plan_sha256, base, expected, now_ms):
    observed.directory(directory, {"builds.json"}, set(expected))
    plan_path = directory / "builds.json"
    root, info = directory.lstat(), plan_path.lstat()
    if (stat.S_IMODE(root.st_mode) != 0o700
            or info.st_uid != root.st_uid or stat.S_IMODE(info.st_mode) != 0o600):
        raise ValueError("private build plan required")
    raw = observed.read(plan_path, 8192)
    # Bind the permission checks to the file actually read. A chmod on a
    # child does not change the stamp of the directory containing it.
    _, plan_stamp, _ = observed.files[plan_path]
    if (identity._metadata_identity(info) != plan_stamp
            or identity._metadata_identity(root) != identity._stat_identity(directory)):
        raise ValueError("private build inputs changed during capture")
    delivery._match(raw, plan_sha256)
    return _plan(raw, base, expected, now_ms)


def _inspect(repository, observed, directory, stages, expected, seen):
    results = {}
    for role, (commit, compiler) in expected.items():
        stage = stages[role]
        results[role] = {}
        payload = directory / role
        parent = payload
        for part in ("opt", "syswarden", "bin"):
            observed.directory(parent, set(), {part})
            parent = parent / part
        observed.directory(parent, set(build.BINARIES), set())
        for name in build.BINARIES:
            path = parent / name
            data = observed.read(path, payloads.MAX_BINARY_BYTES)
            _, stamp, record = observed.files[path]
            if stamp[:2] in seen:
                raise ValueError("reused executable file")
            seen.add(stamp[:2])
            if record["sha256"] != stage["executables"][name]:
                raise ValueError("executable digest mismatch")
            entry = payloads.inventory.inventory_entry("opt/syswarden/bin/" + name, data, payload=True)
            del data
            results[role][name] = {
                "size": record["size"], "sha256": record["sha256"],
                "migration_matches": entry["matches"] if entry else 0,
            }
        build.check_build(repository, commit, payload, stage["executables"], compiler,
                          source_date_epoch=stage["source_date_epoch"], attempted_ms=stage["built_unix_ms"])
    return results


def compare(repository: Path, source: dict, directory: Path, plan_sha256: str, *,
            rebuilds: Path | None = None, rebuilds_sha256: str | None = None) -> dict:
    """Compare one or two independently pinned exports against the same source."""
    if (rebuilds is None) != (rebuilds_sha256 is None):
        raise ValueError("incomplete second build review")
    start = time.time_ns()
    now_ms = start // 1_000_000
    base, expected = _scope(source)
    directory = directory.absolute()
    observed = identity._ObservedFiles()
    stages = _read_plan(observed, directory, plan_sha256, base, expected, now_ms)
    if rebuilds is not None:
        rebuilds = rebuilds.absolute()
        if directory.samefile(rebuilds) or plan_sha256 == rebuilds_sha256:
            raise ValueError("separate rebuild export required")
        repeated = _read_plan(observed, rebuilds, rebuilds_sha256, base, expected, now_ms)
        for role, stage in stages.items():
            other = repeated[role]
            if (other["built_unix_ms"] <= stage["built_unix_ms"]
                    or other["source_date_epoch"] != stage["source_date_epoch"]
                    or other["executables"] != stage["executables"]):
                raise ValueError("inconsistent rebuild evidence")

    seen = set()
    binaries = _inspect(repository, observed, directory, stages, expected, seen)
    if rebuilds is not None:
        if _inspect(repository, observed, rebuilds, repeated, expected, seen) != binaries:
            raise ValueError("rebuild comparison failed")

    # Include both exports in the final sweep after the last inspection.
    observed.recheck()
    if time.time_ns() < start:
        raise ValueError("review clock rolled back")
    result = {
        "schema": "syswarden.build-review.v1", "source": source, "plan_sha256": plan_sha256,
        "stages": [{"role": role, "commit": commit, "go_version": version}
                   for role, (commit, version) in expected.items()],
        "executables_compared": len(build.BINARIES) * len(expected),
        "toolchain_accepted": False, "publishing": False, "release_acceptance": False,
    }
    if rebuilds is not None:
        pairs = result["executables_compared"]
        result.update(schema="syswarden.rebuild-review.v1", rebuild_plan_sha256=rebuilds_sha256,
                      executables_compared=2 * pairs, matching_pairs=pairs,
                      package_signatures_verified=False, native_lifecycle_verified=False)
        for stage in result["stages"]:
            stage["binaries"] = binaries[stage["role"]]
    return result
