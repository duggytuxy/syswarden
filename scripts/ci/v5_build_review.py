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
    from . import v5_migration_records as private
    from . import v5_package_payload as payloads
    from . import v5_source_review as sources
else:
    import native_package_identity_evidence as identity
    import native_package_signature_gate as gate
    import v5_delivery_review as delivery
    import v5_migration_build as build
    import v5_migration_records as private
    import v5_package_payload as payloads
    import v5_source_review as sources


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


def _inspect(repository, observed, directory, stages, expected, seen, static_apk):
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
                          static_apk=static_apk,
                          source_date_epoch=stage["source_date_epoch"], attempted_ms=stage["built_unix_ms"])
    return results


def compare(repository: Path, source: dict, directory: Path, plan_sha256: str, *,
            rebuilds: Path | None = None, rebuilds_sha256: str | None = None,
            static_apk: bool = False, rechecks=None, archive_epoch: int | None = None,
            build_before_ms: int | None = None, build_after_ms: int | None = None) -> dict:
    """Compare one or two independently pinned exports against the same source."""
    if (rebuilds is None) != (rebuilds_sha256 is None):
        raise ValueError("incomplete second build review")
    if type(static_apk) is not bool or static_apk and rebuilds is None:
        raise ValueError("static APK review requires a second export")
    start = time.time_ns()
    now_ms = start // 1_000_000
    if build_before_ms is not None:
        if type(build_before_ms) is not int or not 0 < build_before_ms <= now_ms:
            raise ValueError("invalid build deadline")
        # Both exports must already exist before the first approval.
        now_ms = build_before_ms - 1
    base, expected = _scope(source)
    directory = directory.absolute()
    observed = identity._ObservedFiles()
    stages = _read_plan(observed, directory, plan_sha256, base, expected, now_ms)
    if build_after_ms is not None:
        latest_commit = max(stage["source_date_epoch"] for stage in stages.values()) * 1000
        earliest_build = min(stage["built_unix_ms"] for stage in stages.values())
        if type(build_after_ms) is not int or not latest_commit <= build_after_ms < earliest_build:
            raise ValueError("the approval must cover every commit and precede every build completion")
    if archive_epoch is not None and (
            type(archive_epoch) is not int or "candidate" not in stages
            or stages["candidate"]["source_date_epoch"] != archive_epoch):
        raise ValueError("archive source epoch differs from the build")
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
    binaries = _inspect(repository, observed, directory, stages, expected, seen, static_apk)
    if rebuilds is not None:
        if _inspect(repository, observed, rebuilds, repeated, expected, seen, static_apk) != binaries:
            raise ValueError("rebuild comparison failed")

    # Include both exports in the final sweep after the last inspection.
    observed.recheck()
    if rechecks is not None:
        rechecks.append(observed.recheck)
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
        if static_apk:
            result.update(schema="syswarden.static-apk-rebuild-review.v1", executable_format="static-apk")
    return result


_COSTS = ("allocations", "peak_rss_bytes", "cpu_ns")
_METRICS = {*_COSTS, "throughput"}
_ORDERS = (("baseline", "trial", "restored"), ("trial", "restored", "baseline"),
           ("restored", "baseline", "trial"))


def _compare_costs(samples, limits):
    """Compare equal workloads in each round without rounding or averaging away a failure."""
    for role, bounds in limits.items():
        baseline, other = samples["baseline"], samples[role]
        for metric in _COSTS:
            if other[metric] * 10000 > baseline[metric] * (10000 + bounds[metric]):
                raise ValueError("runtime cost exceeds the approved limit")
        # Throughput is operations / elapsed. The operation count is fixed.
        if baseline["elapsed_ns"] * 10000 < other["elapsed_ns"] * (10000 - bounds["throughput"]):
            raise ValueError("throughput loss exceeds the approved limit")


def runtime_comparison(stack, selection, size_pin, approval, plans):
    """Read the predeclared limits and the nine original measurements before checking either build."""
    root, budget_pin, results_pin = selection
    if not Path(root).is_absolute():
        raise ValueError("absolute runtime comparison path required")
    directory, _ = stack.enter_context(payloads._private_root(Path(root)))
    records = private.Records(directory)
    budget = gate.decode_json(records.read("runtime-budget.json", 4096, delivery._require_pin(budget_pin)),
                              "runtime budget")
    gate.exact_keys(budget, {"schema", "size_budget_sha256", "approved_unix_ms", "workload_sha256",
                             "environment_sha256", "operations", "max_regression_bps"}, "runtime budget")
    if (budget["schema"] != "syswarden.compiler-runtime-budget.v1" or budget["size_budget_sha256"] != size_pin
            or type(budget["approved_unix_ms"]) is not int or budget["approved_unix_ms"] != approval
            or type(budget["operations"]) is not int or not 0 < budget["operations"] < 2**63
            or budget["workload_sha256"] == budget["environment_sha256"]):
        raise ValueError("unexpected runtime budget scope")
    for name in ("workload", "environment"):
        records.read(name + ".bin", 1 << 20, delivery._require_pin(budget[name + "_sha256"]))
    limits = gate.exact_keys(budget["max_regression_bps"], {"trial", "restored"}, "runtime stages")
    for fields in limits.values():
        gate.exact_keys(fields, _METRICS, "runtime limits")
        if any(type(bound) is not int or not 0 <= bound < 10000 for bound in fields.values()):
            raise ValueError("invalid runtime limit")

    raw = records.read("measurements.json", 32768, delivery._require_pin(results_pin))
    result = gate.decode_json(raw, "runtime results")
    rows = result.pop("samples", None)
    if (result != dict(schema="syswarden.compiler-runtime-samples.v1", runtime_budget_sha256=budget_pin,
                       plan_sha256=plans[0], rebuild_plan_sha256=plans[1])
            or type(rows) is not list or len(rows) != 9):
        raise ValueError("wrong runtime evidence or incomplete rounds")
    now = time.time_ns()
    # The first measurement must follow the joint budget approval. The
    # paired build reader also checks both completions in that interval.
    previous_end = (approval + 1) * 1_000_000
    for index, order in enumerate(_ORDERS):
        samples = {}
        for role, row in zip(order, rows[index * 3:index * 3 + 3], strict=True):
            gate.exact_keys(row, {"role", "started_unix_ms", "operations", "workload_sha256", "environment_sha256",
                                  "elapsed_ns", *_COSTS}, "runtime sample")
            for key in ("operations", "workload_sha256", "environment_sha256"):
                if type(row[key]) is not type(budget[key]) or row[key] != budget[key]:
                    raise ValueError("runtime scope changed")
            if (row["role"] != role or any(type(row[key]) is not int or not 0 <= row[key] < 2**63
                                           for key in ("started_unix_ms", "elapsed_ns", *_COSTS))
                    or not row["elapsed_ns"] or not row["peak_rss_bytes"] or not row["cpu_ns"]):
                raise ValueError("invalid runtime observation")
            start = row["started_unix_ms"] * 1_000_000
            if start < previous_end or start + row["elapsed_ns"] > now:
                raise ValueError("overlapping or future runtime observation")
            previous_end = start + row["elapsed_ns"]
            samples[role] = row
        _compare_costs(samples, limits)
    records.claim_files(set())
    records.recheck()
    stack.callback(records.recheck)
    return rows[0]["started_unix_ms"]


def origin_exports(base, pie_builds, apk_builds):
    """Validate independent selectors before matching them to a seal or archive."""
    roots = {}
    pins = set()
    for profile, values in (("pie", pie_builds), ("static-apk", apk_builds)):
        if (not isinstance(values, (list, tuple)) or len(values) != 4
                or any(type(value) is not str for value in values)):
            raise ValueError("two exports per profile required")
        first, pin, second, repeat_pin = values
        if not Path(first).is_absolute() or not Path(second).is_absolute():
            raise ValueError("absolute build paths required")
        roots[profile] = (Path(first), pin, Path(second), repeat_pin)
        pins.update((delivery._require_pin(pin), delivery._require_pin(repeat_pin)))
    if len(pins) != 4 or type(base) is not str:
        raise ValueError("four separate build pins and source parent required")
    return roots


def compare_origin(repository, headers, payloads, base, pie_builds, apk_builds, *, rechecks, build_before_ms=None):
    """Compare the exact headers and executable pins already checked by the archive reader."""
    roots = origin_exports(base, pie_builds, apk_builds)
    if "go" + headers["go_version"] != build.BASELINE:
        raise ValueError("unexpected archive build")
    source = sources.review(repository, base, headers["release_sha"], build.BASELINE[2:])
    epoch = headers["native_signatures"]["source_date_epoch"]
    profiles = {}
    pairs = 0
    for profile, (first, pin, second, repeat_pin) in roots.items():
        result = compare(repository, source, first, pin, rebuilds=second,
                         rebuilds_sha256=repeat_pin, static_apk=profile == "static-apk",
                         rechecks=rechecks, archive_epoch=epoch, build_before_ms=build_before_ms)
        stage, = result["stages"]
        profiles[profile] = {
            "plan_sha256": pin, "rebuild_plan_sha256": repeat_pin, "binaries": stage["binaries"],
        }
        pairs += result["matching_pairs"]
    by_family = {}
    for item in identity.identity_coordinates(headers["release"]):
        profile = "static-apk" if item.family == "apk" else "pie"
        binaries = profiles[profile]["binaries"]
        expected = {name: data["sha256"] for name, data in binaries.items()}
        if payloads[item.filename]["executables"] != expected:
            raise ValueError("archive differs from paired builds")
        by_family[item.family] = by_family.get(item.family, 0) + len(expected)
    return {
        "source": source, "source_date_epoch": epoch, "profiles": profiles, "matching_pairs": pairs,
        "archive_executables_by_family": by_family, "archive_executables_compared": sum(by_family.values()),
        "toolchain_accepted": False, "native_lifecycle_verified": False,
    }
