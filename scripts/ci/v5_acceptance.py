"""Check WP01 tables, repository paths and budget previews. Never accept release evidence."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
from fractions import Fraction
from pathlib import Path
from statistics import median

HERE = Path(__file__).resolve().parent
DOCS = HERE.parents[1] / "docs" / "v5"
MIB = 1024 * 1024
LATENCY = "event_to_rule_milliseconds"
THROUGHPUT = "waap_events_per_second"
CAMPAIGNS = 3
IDENTITIES = ("syswarden-base", "syswarden")
# Limits in the native probe units. The throughput limit is a floor.
LIMITS = {
    "idle_cpu_percent": 5,
    "loaded_cpu_percent": 150,
    "rss_bytes": 256 * MIB,
    "startup_milliseconds": 5000,
    "install_milliseconds": 120000,
    LATENCY: 20,
    THROUGHPUT: 100,
    "nft_transaction_milliseconds": 250,
    "disk_io_bytes_per_event": 65536,
    "binary_bytes": 128 * MIB,
    "package_bytes": 256 * MIB,
}
SINGLE = {"install_milliseconds", "binary_bytes", "package_bytes"}
ALLOW_ZERO = {"idle_cpu_percent", "loaded_cpu_percent", "disk_io_bytes_per_event"}


def samples_per_pair(name):
    return 1 if name in SINGLE else 10


def check_table(document, heading, header, rows):
    section = document.splitlines()
    if section.count(heading) != 1:
        raise ValueError(f"missing or duplicate {heading}")
    start = section.index(heading) + 1
    end = next((i for i in range(start, len(section))
                if section[i].startswith("## ")), len(section))
    table = [i for i in range(start, end) if section[i].lstrip().startswith("|")]
    delimiter = "| " + "--- | " * (header.count("|") - 1)
    if not table or section[table[0]:table[-1] + 1] != [header, delimiter.rstrip(), *rows]:
        raise ValueError(f"table drift in {heading}")


# Exact Git blob IDs for the v4 staging, verification, assembly and preset
# files. Renaming a file should not make it part of a standard build.
RETIRED_BLOBS = frozenset({
    b"d637f2a1ac6e8acec7dd78abaa763dc9d269a636",  # image staging
    b"dc167bb2ebe8c87e1a312cb11a3039623339882e",  # package staging
    b"d72e3c6b950f707a24fd22c99300011c98d72e43",  # package verifier
    b"e5d4d5acb293df8a9305b4cd3daa741b4f50c642",  # image RPM builder
    b"4d97b1de8899566b4f2fa52ac9f2c2b169df46de",  # systemd preset
})


def check_source_commit(repository, commit):
    """Check committed paths independently of the index and archive exclusions."""
    if not re.fullmatch(r"[0-9a-f]{40}", commit):
        raise ValueError("expected an exact Git commit ID")

    def git(*args):
        return subprocess.run(
            ["git", "--no-replace-objects", "-c", "core.fsmonitor=false", *args],
            cwd=repository, check=True, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, timeout=30,
            env={"PATH": "/usr/bin:/bin", "LC_ALL": "C", "GIT_NO_LAZY_FETCH": "1",
                 "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null"},
        ).stdout

    if git("cat-file", "-t", commit) != b"commit\n":
        raise ValueError("expected a commit object")
    # Include trees, symlinks and submodules. NUL separation preserves arbitrary
    # path bytes. A deleted working copy cannot hide a committed extension.
    listing = git("ls-tree", "--full-tree", "-r", "-t", "-z", commit)
    if not listing.endswith(b"\x00"):
        raise ValueError("missing or incomplete Git tree inventory")
    required = {b"build_packages.sh", b"scripts/ci/package_variant_metadata.sh"}
    for record in listing[:-1].split(b"\x00"):
        attributes, path = record.split(b"\t", 1)
        if attributes.startswith((b"100644 blob ", b"100755 blob ")):
            required.discard(path)
        name = path.lower()
        if (attributes.rsplit(b" ", 1)[-1] in RETIRED_BLOBS
                or name.split(b"/", 1)[0] == b"extensions"
                or name.rsplit(b"/", 1)[-1] in {
                    b"rhel-image", b"rhel-package-owned", b"package_rhel_image_rpm.sh",
                    b"90-syswarden-rhel-image.preset", b"stage-syswarden-rhel-image.sh",
                }):
            raise ValueError("package source contains a retired extension path or blob")
    if required:
        raise ValueError("standard package sources are missing")


def package_paths(release):
    """Preview immutable Linux package URLs offline. No service is contacted."""
    if __package__:
        from . import native_package_identity_evidence as identity
    else:
        import native_package_identity_evidence as identity
    try:
        coordinates = identity.identity_coordinates(release)
    except identity.IdentityEvidenceError as exc:
        raise ValueError("expected a canonical v5 release") from exc
    root = f"https://syswarden.io/prod/linux/releases/{release}/"
    return {
        "preview_only": True, "release_acceptance": False, "release": release,
        "packages": [
            {"package": c.package_name, "format": c.family, "url": root + c.filename}
            for c in coordinates
        ],
    }


def check_contract():
    """Compare the proposals with the historical inventories, without changing them."""
    matrix = json.loads((HERE / "package_qualification_matrix_v4.10.0.json").read_bytes())
    profiles = matrix["cells"]
    if (len(profiles) != 8 or len({cell["id"] for cell in profiles}) != 8
            or matrix["architecture"] != {"oci_platform": "linux/amd64", "kernel": "x86_64",
                                          "deb": "amd64", "rpm": "x86_64", "apk": "x86_64"}):
        raise ValueError("unexpected native inventory")
    rows = []
    for cell in profiles:
        init = {"deb": "systemd", "rpm": "systemd", "apk": "OpenRC"}[cell["family"]]
        rows.append("| {id} | {distribution} | {version} | {family} | ".format(**cell) + init + " |")
    check_table((DOCS / "SCOPE_AND_AUTHORITY.md").read_text(encoding="utf-8"),
                "## Native support matrix",
                "| Profile | Distribution | Version | Family | Service manager |", rows)

    contract = json.loads((HERE / "performance_contract_v4.10.0.json").read_bytes())
    if (set(LIMITS) != set(contract["metrics"]) or contract["minimum_campaigns"] != CAMPAIGNS
            or contract["stable_regression_percent"] != 10 or contract["latency_budget"] != {
                "metric": LATENCY, "median_max_milliseconds": 10,
                "p95_max_milliseconds": LIMITS[LATENCY], "percentile_method": "nearest-rank",
            }):
        raise ValueError("unexpected performance inventory")
    rows = []
    for name, limit in LIMITS.items():
        metric = contract["metrics"][name]
        if (metric["direction"] != ("higher" if name == THROUGHPUT else "lower")
                or metric["minimum_samples"] != CAMPAIGNS * samples_per_pair(name)):
            raise ValueError(f"unexpected definition for {name}")
        rule = f"p95 <= {limit}"
        if name == LATENCY:
            rule = f"median <= 10 and {rule}"
        elif name == THROUGHPUT:
            rule = f"median >= {limit}"
        rows.append(f"| `{name}` | {metric['unit']} | {samples_per_pair(name)} | {rule} |")
    check_table((DOCS / "PERFORMANCE_BUDGETS.md").read_text(encoding="utf-8"),
                "## Standalone limits", "| Metric | Unit | Samples | Candidate limit |", rows)
    return [
        {"profile": cell["id"], "package": identity, "platform": matrix["architecture"]["oci_platform"]}
        for cell in profiles for identity in IDENTITIES
    ]


def unique_object(items):
    obj = dict(items)
    if len(obj) != len(items):
        raise ValueError("duplicate JSON field")
    return obj


def number(token):
    if len(token) > 24 or "e" in token.lower() or len(token.partition(".")[2]) > 6:
        raise ValueError("expected plain numbers with at most six decimal places")
    return Fraction(token)


def samples(side, name):
    if not isinstance(side, dict) or side.keys() != LIMITS.keys():
        raise ValueError("incomplete or unexpected metric set")
    values = side[name]
    if not isinstance(values, list) or len(values) != samples_per_pair(name):
        raise ValueError(f"wrong sample count for {name}")
    for value in values:
        if (not isinstance(value, Fraction) or value < 0 or (value == 0 and name not in ALLOW_ZERO)
                or (name in {"rss_bytes", "binary_bytes", "package_bytes"} and value.denominator != 1)):
            raise ValueError(f"invalid sample for {name}")
    return values


def regressed(name, baseline, candidate):
    # Cross-multiply to keep the exact 10 percent boundary, including zero.
    if name == THROUGHPUT:
        return 10 * median(candidate) < 9 * median(baseline)
    return 10 * median(candidate) > 11 * median(baseline)


def _read(data):
    if len(data) > 65536:
        raise ValueError("sample document exceeds 64 KiB")
    return json.loads(data.decode("utf-8"), object_pairs_hook=unique_object,
                       parse_int=number, parse_float=number, parse_constant=number)


def _pairs(value):
    if not isinstance(value, list) or len(value) != CAMPAIGNS:
        raise ValueError("expected three paired campaigns")
    for pair in value:
        if not isinstance(pair, dict) or pair.keys() != {"baseline", "candidate"}:
            raise ValueError("expected baseline and candidate only")
    return value


def preview(data):
    return _assess(_pairs(_read(data)))


def _assess(pairs, quanta=None, *, adverse=False):
    review = {}
    for name, limit in LIMITS.items():
        before, after = [], []
        votes = 0
        for index, pair in enumerate(pairs):
            baseline = samples(pair["baseline"], name)
            candidate = samples(pair["candidate"], name)
            if quanta is not None:
                # The median, order statistic and majority tests are monotone
                # in each side. Move the two sides in opposite directions.
                sign = 1 if adverse != (name == THROUGHPUT) else -1
                floor = Fraction(0)
                baseline = [max(floor, v - sign * quanta[index]["baseline"][name]) for v in baseline]
                candidate = [max(floor, v + sign * quanta[index]["candidate"][name]) for v in candidate]
            votes += regressed(name, baseline, candidate)
            before.extend(baseline)
            after.extend(candidate)
        # Nearest rank p95, one-based ceiling converted to a zero-based index.
        p95 = sorted(after)[(95 * len(after) - 1) // 100]
        reasons = []
        if name == THROUGHPUT:
            if median(after) < limit:
                reasons.append("median below floor")
        elif p95 > limit:
            reasons.append("p95 above ceiling")
        if name == LATENCY:
            if median(after) > 10:
                reasons.append("median above ceiling")
        elif votes >= 2 and regressed(name, before, after):
            reasons.append("stable regression")
        if reasons:
            review[name] = reasons
    return review


def _sensitive_metrics(pairs, quanta):
    favorable = _assess(pairs, quanta)
    adverse = _assess(pairs, quanta, adverse=True)
    uncertain = {}
    for name in LIMITS:
        changed = sorted(set(adverse.get(name, [])) - set(favorable.get(name, [])))
        if changed:
            uncertain[name] = changed
    return uncertain


def precision_preview(data):
    """Report every decision sensitive to one measurement increment per reading."""
    record = _read(data)
    if not isinstance(record, dict) or record.keys() != {"campaigns", "quanta"}:
        raise ValueError("expected paired samples and measurement increments")
    pairs, quanta = _pairs(record["campaigns"]), _pairs(record["quanta"])
    observed = _assess(pairs)
    for pair in quanta:
        for side in pair.values():
            if not isinstance(side, dict) or side.keys() != LIMITS.keys():
                raise ValueError("incomplete resolution inventory")
            for name, value in side.items():
                if (not isinstance(value, Fraction)
                        or (name in {"binary_bytes", "package_bytes"} and value != 0)
                        or (name not in {"binary_bytes", "package_bytes"} and value <= 0)
                        or (name == "rss_bytes" and value.denominator != 1)):
                    raise ValueError("unexpected measurement increment")
    uncertain = _sensitive_metrics(pairs, quanta)
    metrics = {}
    for name in LIMITS:
        sides = {}
        for side in ("baseline", "candidate"):
            values = [v for pair in pairs for v in pair[side][name]]
            increments = [q[side][name] for q in quanta]
            sides[side] = {
                "minimum": str(min(values)), "maximum": str(max(values)),
                "median": str(median(values)), "p95": str(sorted(values)[(95 * len(values) - 1) // 100]),
                "quanta": list(map(str, increments)),
                "near_zero": [sum(v <= q for v in pair[side][name])
                              for pair, q in zip(pairs, increments, strict=True)],
            }
        sides["median_delta"] = str(Fraction(sides["candidate"]["median"]) - Fraction(sides["baseline"]["median"]))
        metrics[name] = sides
    return {"budget_preview_only": True, "requires_review": observed,
            "repeat_for_precision": uncertain, "metrics": metrics}


def _event_ids(values):
    if (not isinstance(values, list) or len(values) != 1000
            or not all(isinstance(v, str) and re.fullmatch(r"[0-9a-f]{32}", v) for v in values)
            or len(set(values)) != len(values)):
        raise ValueError("expected 1000 distinct event identifiers")
    return set(values)


def _loaded_values(row):
    elapsed, cpu, volume = (row[k] for k in ("elapsed_ns", "cpu_ns", "io_bytes"))
    if (not all(type(v) is int and 0 <= v < 2 ** 63 for v in (elapsed, cpu, volume))
            or not elapsed):
        raise ValueError("invalid load measurement")
    return {
        THROUGHPUT: Fraction(1000 * 1_000_000_000, elapsed),
        "loaded_cpu_percent": Fraction(100 * cpu, elapsed),
        "disk_io_bytes_per_event": Fraction(volume, 1000),
    }


def waap_preview(stream, baseline, candidate, expected):
    """Compare independently captured emissions and admissions without printing event data."""
    if (not re.fullmatch(r"[0-9a-f]{64}", expected) or baseline == candidate
            or not all(re.fullmatch(r"[0-9a-f]{40}", s) and s != "0" * 40 for s in (baseline, candidate))):
        raise ValueError("expected distinct source commits and a stream digest")
    digest = hashlib.sha256()

    def line():
        raw = stream.readline(65537)
        if len(raw) > 65536 or not raw.endswith(b"\n"):
            raise ValueError("missing, incomplete or oversized record")
        digest.update(raw)
        return raw

    measurements = line()
    review = precision_preview(measurements)
    inputs = _read(measurements)
    pairs = inputs["campaigns"]
    seen = set()
    for campaign, pair in enumerate(pairs, 1):
        order = (("baseline", baseline), ("candidate", candidate))
        if campaign % 2 == 0:
            order = order[::-1]
        for side, source in order:
            for index in range(samples_per_pair(THROUGHPUT)):
                label = f"{campaign}:{side}:{index + 1}"
                emitted = None
                for field in ("emitted", "admitted"):
                    row = json.loads(line().decode("utf-8"), object_pairs_hook=unique_object)
                    fields = {"source", "sample", field}
                    if field == "admitted":
                        fields.update(("elapsed_ns", "cpu_ns", "io_bytes"))
                    if (not isinstance(row, dict) or row.keys() != fields
                            or row["sample"] != label or row["source"] != source):
                        raise ValueError("unexpected event stream or sample order")
                    identifiers = _event_ids(row[field])
                    if field == "emitted":
                        if not seen.isdisjoint(identifiers):
                            raise ValueError("event identifier reused across samples")
                        seen.update(identifiers)
                        emitted = identifiers
                        continue
                    if identifiers != emitted:
                        raise ValueError("emissions and admissions differ")
                    for metric, exact in _loaded_values(row).items():
                        if pair[side][metric][index] != round(exact, 6):
                            raise ValueError("load measurement disagrees with counters")
                        # A rounded value right at a threshold cannot hide a breach.
                        pair[side][metric][index] = exact
    if stream.read(1) or digest.hexdigest() != expected:
        raise ValueError("unexpected trailing data or stream digest")
    review["counter_review"] = _assess(pairs)
    # A sub-quantum difference can also move either endpoint across
    # a boundary. Retain every flag found in the original observations.
    for name, changes in _sensitive_metrics(pairs, inputs["quanta"]).items():
        existing = review["repeat_for_precision"].get(name, [])
        review["repeat_for_precision"][name] = sorted(set(existing).union(changes))
    review["waap"] = {"events_compared": len(seen), "stream_sha256": expected,
                      "baseline": baseline, "candidate": candidate}
    review["release_acceptance"] = False
    return review


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--samples", action="store_true", help="read three numeric pairs from stdin")
    mode.add_argument("--precision", action="store_true", help="check paired samples and instrument resolution")
    mode.add_argument("--waap-events", nargs=3, metavar=("BASELINE", "CANDIDATE", "SHA256"),
                      help="compare private WAAP batches and counters against the paired samples")
    mode.add_argument("--matrix", action="store_true", help="list proposed native cells as JSON")
    mode.add_argument("--source-commit", metavar="SHA",
                      help="check the standard package Git tree only, without accepting release evidence")
    mode.add_argument("--package-paths", metavar="RELEASE",
                      help="preview the six planned immutable v5 package URLs offline")
    args = parser.parse_args()
    try:
        if args.source_commit is not None:
            try:
                check_source_commit(Path.cwd(), args.source_commit)
            except ValueError as exc:
                print(f"Invalid package repository scope ({exc})", file=sys.stderr)
                return 1
            except (subprocess.SubprocessError, OSError):
                print("Cannot verify the exact package source commit", file=sys.stderr)
                return 2
            print(f"Checked standard package repository paths at {args.source_commit}. No release acceptance.")
            return 0
        if args.package_paths is not None:
            print(json.dumps(package_paths(args.package_paths), indent=2))
            return 0
        cells = check_contract()
        if args.matrix:
            print(json.dumps({"proposed_cells": cells}, indent=2))
            return 0
        if args.waap_events:
            assessment = waap_preview(sys.stdin.buffer, *args.waap_events)
            print(json.dumps(assessment, sort_keys=True))
            return int(any(assessment[k] for k in ("requires_review", "counter_review", "repeat_for_precision")))
        if args.precision:
            assessment = precision_preview(sys.stdin.buffer.read(65537))
            print(json.dumps(assessment, sort_keys=True))
            return int(bool(assessment["requires_review"] or assessment["repeat_for_precision"]))
        if args.samples:
            review = preview(sys.stdin.buffer.read(65537))
            print(json.dumps({"budget_preview_only": True, "requires_review": review}, sort_keys=True))
            return int(bool(review))
    except (ValueError, RecursionError, OSError, KeyError, TypeError) as exc:
        print(f"Invalid contract or samples ({type(exc).__name__})", file=sys.stderr)
        return 2
    print(f"WP01 tables match {len(cells)} native cells and {len(LIMITS)} metrics. "
          "No performance evidence evaluated.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
