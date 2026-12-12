"""Check WP01 tables and preview budget decisions. Never accept release evidence."""

from __future__ import annotations

import argparse
import json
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


def preview(data):
    if len(data) > 65536:
        raise ValueError("sample document exceeds 64 KiB")
    pairs = json.loads(data.decode("utf-8"), object_pairs_hook=unique_object,
                       parse_int=number, parse_float=number, parse_constant=number)
    if not isinstance(pairs, list) or len(pairs) != CAMPAIGNS:
        raise ValueError("expected three paired campaigns")
    for pair in pairs:
        if not isinstance(pair, dict) or pair.keys() != {"baseline", "candidate"}:
            raise ValueError("expected baseline and candidate only")

    review = {}
    for name, limit in LIMITS.items():
        before, after = [], []
        votes = 0
        for pair in pairs:
            baseline = samples(pair["baseline"], name)
            candidate = samples(pair["candidate"], name)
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


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--samples", action="store_true", help="read three numeric pairs from stdin")
    mode.add_argument("--matrix", action="store_true", help="list proposed native cells as JSON")
    args = parser.parse_args()
    try:
        cells = check_contract()
        if args.matrix:
            print(json.dumps({"proposed_cells": cells}, indent=2))
            return 0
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
