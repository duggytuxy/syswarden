"""Compare the bundled catalog with the reviewed WP15 inventory, offline."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import stat
import sys

HERE = Path(__file__).resolve().parent
CATALOG = HERE.parents[1] / "src/core/syswarden-core/signatures.json"
BASELINE = HERE / "v5_signature_inventory.json"
CATALOG_SHA256 = "a624070d8502e0601da051140d8ba2449cbb4432e6ddcbca7678a73e1dace97b"
MAX_BYTES = 64 * 1024
CATEGORIES = {"exploit", "brute_force", "reconnaissance", "denial_of_service", "abuse"}


class InventoryError(ValueError):
    """Report a fixed diagnostic without disclosing any input data."""


def read_input(path: Path) -> bytes:
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise InventoryError("expected a regular file")
        data = stream.read(MAX_BYTES + 1)
    if not data or len(data) > MAX_BYTES:
        raise InventoryError("empty or oversized inventory input")
    return data


def unique_object(items):
    obj = dict(items)
    if len(obj) != len(items):
        raise InventoryError("duplicate catalog field")
    return obj


def unique_ids(values):
    if not isinstance(values, list) or not all(isinstance(v, str) and v.strip() for v in values):
        raise InventoryError("invalid rule identifiers")
    if len(set(values)) != len(values):
        raise InventoryError("duplicate rule identifier")
    return set(values)


def metadata(catalog):
    """Project only catalog metadata. The digest covers all omitted matcher bytes."""
    fields = {"catalog_version", "risk_model_version", "risk_categories",
              "metric_excluded_rules", "rules"}
    if (set(catalog) != fields or catalog["catalog_version"] != "sw-signatures-v1"
            or catalog["risk_model_version"] != "sw-risk-v1"
            or set(catalog["risk_categories"]) != CATEGORIES):
        raise InventoryError("unexpected catalog or risk model")
    rules = catalog["rules"]
    ids = unique_ids([rule["id"] for rule in rules])
    category_by_id = {}
    for category, members in catalog["risk_categories"].items():
        if not members:
            raise InventoryError("empty risk category")
        for rule_id in unique_ids(members):
            if rule_id in category_by_id:
                raise InventoryError("multiple categories for one rule")
            category_by_id[rule_id] = category
    excluded = unique_ids(catalog["metric_excluded_rules"])
    if not ids or category_by_id.keys() != ids or not excluded <= ids:
        raise InventoryError("risk mapping or metric exclusions disagree with rule identifiers")

    fields = {"id", "type", "pattern", "patterns", "service", "match_scope", "trusted_host_capture",
              "action", "threshold", "window"}
    rows = []
    for rule in rules:
        if rule.keys() - fields:
            raise InventoryError("unreviewed rule field")
        rule_id = rule["id"]
        action = rule.get("action", "ban")
        scope = rule.get("match_scope", "record")
        capture = rule.get("trusted_host_capture", False)
        if (rule["type"] not in ("aho-corasick", "regex")
                or not isinstance(rule["service"], str) or not rule["service"].strip()
                or action not in ("ban", "detect", "track")
                or scope not in ("record", "request-target")
                or type(capture) is not bool or (capture and scope == "request-target")):
            raise InventoryError("invalid rule metadata")
        for name in ("threshold", "window"):
            if name in rule and (action != "track" or type(rule[name]) is not int
                                 or rule[name] <= 0):
                raise InventoryError("invalid tracking parameters")
        rows.append({
            "id": rule_id, "service": rule["service"], "type": rule["type"],
            "match_scope": scope, "trusted_host_capture": capture,
            "action": action, "default_action": "action" not in rule,
            "threshold": rule.get("threshold"), "window": rule.get("window"),
            "risk_category": category_by_id[rule_id], "metric_excluded": rule_id in excluded,
            "evidence": "unlinked",
        })
    return rows


def baseline_bytes(rows):
    # A row per line keeps order and individual metadata changes reviewable.
    return ("[\n  " + ",\n  ".join(json.dumps(row) for row in rows) + "\n]\n").encode("ascii")


def gaps(action):
    checks = ["positive_fixture", "benign_control", "source_attribution", "detection",
              "policy_decision", "audit_non_mutation", "protected_targets", "grc_record"]
    if action == "track":
        checks.extend(["below_threshold", "threshold_crossing", "window_boundary"])
    if action == "detect":
        checks.append("non_blocking")
    else:
        checks.extend(["native_enforcement", "kernel_verification", "expiry", "removal"])
    return checks


def check():
    raw = read_input(CATALOG)
    digest = hashlib.sha256(raw).hexdigest()
    if digest != CATALOG_SHA256:
        raise InventoryError("bundled catalog SHA-256 mismatch")
    catalog = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_object)
    rows = metadata(catalog)
    # Byte equality also rejects duplicate keys, type substitutions and extra claims.
    if read_input(BASELINE) != baseline_bytes(rows):
        raise InventoryError("reviewed inventory differs from the bundled catalog")
    return {
        "catalog_sha256": digest,
        "catalog_version": catalog["catalog_version"],
        "risk_model_version": catalog["risk_model_version"],
        "rules": [dict(row, gaps=gaps(row["action"])) for row in rows],
        "ivv": "not_assessed",
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--report", action="store_true",
                        help="print per-rule metadata and gaps as JSON")
    args = parser.parse_args()
    try:
        report = check()
    except (OSError, ValueError, KeyError, TypeError, RecursionError) as exc:
        reason = str(exc) if isinstance(exc, InventoryError) else type(exc).__name__
        print(f"Signature inventory rejected ({reason}).", file=sys.stderr)
        return 1
    if args.report:
        print(json.dumps(report, indent=2))
    else:
        print(f"Catalog SHA-256 {report['catalog_sha256']}")
        print(f"{len(report['rules'])} rules match the inventory. "
              "No linked behavioral evidence in this inventory. IVV not assessed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
