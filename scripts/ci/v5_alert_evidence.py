"""Check a private index of alert evidence for one candidate and package cell."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys

if __package__:
    from . import v5_acceptance as acceptance, v5_signature_inventory as inventory
else:
    import v5_acceptance as acceptance
    import v5_signature_inventory as inventory

MAX_BYTES = 512 * 1024
COMPONENTS = (
    "terminal_navigation", "terminal_loss", "terminal_disclosure",
    "fleet_authorization", "fleet_revocation", "fleet_selection",
    "migration_origin", "migration_interruption", "migration_repeat",
    "unprivileged_access", "installed_upgrade", "reboot", "rollback",
    "uninstall", "remove", "purge",
)
RESULTS = ("missing", "skipped", "failed", "passed")


def require(ok):
    if not ok:
        raise ValueError("invalid alert evidence index")


def valid_hash(value, length=64):
    return (isinstance(value, str) and len(value) == length and value != "0" * length
            and re.fullmatch("[0-9a-f]+", value) is not None)


def template(source, artifact_sha256, profile, package):
    """Derive every required position from maintained inventories, never the input."""
    cell = {"platform": "linux/amd64", "profile": profile, "package": package}
    require(valid_hash(source, 40) and valid_hash(artifact_sha256)
            and cell in acceptance.check_contract())
    catalog = inventory.check()

    def checks(names):
        return [{"check": name, "result": "missing", "evidence_sha256": None}
                for name in names]

    return {
        "schema": "syswarden.alert-evidence.v1",
        "source": source, "artifact_sha256": artifact_sha256,
        "cell": cell, "catalog_sha256": catalog["catalog_sha256"],
        "components": checks(COMPONENTS),
        "rules": [{"id": row["id"], "action": row["action"], "checks": checks(row["gaps"])}
                  for row in catalog["rules"]],
    }


def review(data, index_sha256, source, artifact_sha256, profile, package):
    """Check structure and references. No result or artifact is authenticated here."""
    require(0 < len(data) <= MAX_BYTES and valid_hash(index_sha256)
            and hashlib.sha256(data).hexdigest() == index_sha256)
    doc = json.loads(data.decode("utf-8"), object_pairs_hook=acceptance.unique_object)
    wanted = template(source, artifact_sha256, profile, package)
    counts = dict.fromkeys(RESULTS, 0)
    seen = set()

    def record(actual, expected):
        require(isinstance(actual, list) and len(actual) == len(expected))
        for row, slot in zip(actual, expected, strict=True):
            require(isinstance(row, dict) and row.keys() == slot.keys()
                    and row["check"] == slot["check"] and row["result"] in RESULTS)
            digest = row["evidence_sha256"]
            if row["result"] == "missing":
                require(digest is None)
            else:
                # A reference identifies a unique, check-specific record.
                require(valid_hash(digest) and digest not in seen)
                seen.add(digest)
            counts[row["result"]] += 1

    require(isinstance(doc, dict) and doc.keys() == wanted.keys())
    for name in wanted.keys() - {"rules", "components"}:
        require(doc[name] == wanted[name])
    record(doc["components"], wanted["components"])
    require(isinstance(doc["rules"], list) and len(doc["rules"]) == len(wanted["rules"]))
    for row, expected in zip(doc["rules"], wanted["rules"], strict=True):
        require(isinstance(row, dict) and row.keys() == expected.keys()
                and row["id"] == expected["id"] and row["action"] == expected["action"])
        record(row["checks"], expected["checks"])
    return {"results": counts, "rules": len(doc["rules"]), "ivv": "not_assessed",
            "outstanding": sum(counts.values()) - counts["passed"]}


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for name in ("source", "artifact-sha256", "profile", "package"):
        parser.add_argument("--" + name, required=True)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--template", action="store_true", help="emit an empty index")
    mode.add_argument("--index-sha256", help="independent digest of exact stdin bytes")
    args = parser.parse_args()
    pins = (args.source, args.artifact_sha256, args.profile, args.package)
    try:
        if args.template:
            print(json.dumps(template(*pins), indent=2))
            return 0
        summary = review(sys.stdin.buffer.read(MAX_BYTES + 1), args.index_sha256, *pins)
    except (OSError, ValueError, KeyError, TypeError, RecursionError):
        print("Alert evidence index rejected. IVV not assessed.", file=sys.stderr)
        return 2
    print(json.dumps(summary, sort_keys=True))
    return 1 if summary["outstanding"] else 0


if __name__ == "__main__":
    sys.exit(main())
