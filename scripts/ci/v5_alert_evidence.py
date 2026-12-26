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
MAX_RECORD_BYTES = 1 << 20
MAX_TOTAL_BYTES = 64 << 20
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


def record_digest(index, rule, slot, payload):
    """Bind the exact private bytes to one role before independent index approval."""
    require(isinstance(payload, bytes) and 0 < len(payload) <= MAX_RECORD_BYTES)
    require(slot["result"] in RESULTS[1:])
    context = {
        "schema": "syswarden.alert-record.v1",
        "source": index["source"], "artifact_sha256": index["artifact_sha256"],
        "catalog_sha256": index["catalog_sha256"], "cell": index["cell"],
        "rule": None if rule is None else {"id": rule["id"], "action": rule["action"]},
        "check": slot["check"], "result": slot["result"],
    }
    encoded = json.dumps(context, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    digest = hashlib.sha256(encoded.encode("ascii") + b"\0")
    digest.update(len(payload).to_bytes(4, "big"))
    digest.update(payload)
    return digest.hexdigest()


def _verify_records(index, stream):
    """Consume only bounded frames from the caller. Never open a referenced path."""
    seen = set()
    total = 0
    for rule in [None, *index["rules"]]:
        checks = index["components"] if rule is None else rule["checks"]
        for slot in checks:
            if slot["result"] == "missing":
                continue
            size = stream.read(4)
            require(len(size) == 4)
            length = int.from_bytes(size, "big")
            total += length
            require(0 < length <= MAX_RECORD_BYTES and total <= MAX_TOTAL_BYTES)
            payload = stream.read(length)
            require(len(payload) == length)
            fingerprint = hashlib.sha256(payload).digest()
            require(fingerprint not in seen)
            seen.add(fingerprint)
            require(record_digest(index, rule, slot, payload) == slot["evidence_sha256"])
    require(stream.read(1) == b"")
    return len(seen)


def _coverage(index):
    """Separate complete rule rows from individual check counts."""
    actions = {}
    categories = {}
    catalog = inventory.check()
    for rule, expected in zip(index["rules"], catalog["rules"], strict=True):
        require(rule["id"] == expected["id"])
        complete = all(slot["result"] == "passed" for slot in rule["checks"])
        for groups, name in ((actions, rule["action"]), (categories, expected["risk_category"])):
            group = groups.setdefault(name, {"rules": 0, "all_reported_passed": 0})
            group["rules"] += 1
            group["all_reported_passed"] += int(complete)
    return {"by_action": actions, "by_category": categories,
            "components": {s["check"]: s["result"] for s in index["components"]}}


def review(data, index_sha256, source, artifact_sha256, profile, package, *, records=None):
    """Compare optional record bytes without authenticating the reported outcomes."""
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
    summary = {"results": counts, "rules": len(doc["rules"]), "ivv": "not_assessed",
               "outstanding": sum(counts.values()) - counts["passed"]}
    if records is not None:
        summary["records_matched"] = _verify_records(doc, records)
        summary["coverage"] = _coverage(doc)
    return summary


class _Once(argparse.Action):
    def __call__(self, parser, namespace, values, option_string=None):
        if getattr(namespace, self.dest) is not None:
            parser.error("repeated argument")
        setattr(namespace, self.dest, values)


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        self.exit(2, "Invalid alert evidence arguments. IVV not assessed.\n")


def main():
    parser = _Parser(description=__doc__, allow_abbrev=False)
    for name in ("source", "artifact-sha256", "profile", "package"):
        parser.add_argument("--" + name, required=True, action=_Once)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--template", action="store_true", help="emit an empty index")
    mode.add_argument("--index-sha256", action=_Once, help="independent digest of exact index bytes")
    parser.add_argument("--records-after", action=_Once, metavar="INDEX_BYTES",
                        help="read the exact index size followed by length-prefixed private records")
    args = parser.parse_args()
    if args.records_after is not None:
        if (args.template or not re.fullmatch("[1-9][0-9]{0,5}", args.records_after)
                or int(args.records_after) > MAX_BYTES):
            parser.error("invalid index boundary")
    pins = (args.source, args.artifact_sha256, args.profile, args.package)
    try:
        if args.template:
            print(json.dumps(template(*pins), indent=2))
            return 0
        stream = sys.stdin.buffer
        if args.records_after is None:
            summary = review(stream.read(MAX_BYTES + 1), args.index_sha256, *pins)
        else:
            size = int(args.records_after)
            data = stream.read(size)
            require(len(data) == size)
            summary = review(data, args.index_sha256, *pins, records=stream)
    except (OSError, ValueError, KeyError, TypeError, RecursionError):
        print("Alert evidence index rejected. IVV not assessed.", file=sys.stderr)
        return 2
    print(json.dumps(summary, sort_keys=True))
    return 1 if summary["outstanding"] else 0


if __name__ == "__main__":
    sys.exit(main())
