"""Compare private historical firewalld and Docker records for a standard RPM.

The caller approves the campaign, checks the AlmaLinux history and verifies
the retained files. No live bindings, packets or policy are inspected here.
"""

from __future__ import annotations

import hashlib

if __package__:
    from .v5_migration_filter import check_filters
    from .v5_migration_history import _distinct, _record
else:
    from v5_migration_filter import check_filters
    from v5_migration_history import _distinct, _record


_INVENTORIES = {
    "bindings": ("networkmanager_sha256", "client_interface_sha256", "client_zone_sha256",
                 "api_interface_sha256", "api_zone_sha256", "container_interface_sha256",
                 "container_zone_sha256"),
    "runtime": ("unrelated_rules_sha256",),
    "permanent": ("unrelated_rules_sha256",),
    "forwarding": ("docker_policy_sha256",),
}
_PATH = ("client-to-proxy", "proxy-to-backend", "backend-reply")
_DENIED = ("denied-client", "private-source", "source-ban", "destination-ban", "api-denied")


def _retain(name, record, seen, pins):
    digest = record["evidence_sha256"]
    _distinct(digest, seen)
    pins[name + ".bin"] = digest


def _policy(baseline, seen, pins):
    """Derive the expected scoped v5 state from the pre-upgrade inventories."""
    _record(baseline, {}, *_INVENTORIES)
    required = {
        "bindings": {"firewalld": "active", "host_manager": "NetworkManager",
                     "container_manager": "Docker", "bindings_unique": True},
        "forwarding": {"enabled": True},
    }
    expected = {}
    for kind, keys in _INVENTORIES.items():
        record = baseline[kind]
        status = required.get(kind, {})
        _record(record, status, *keys, "evidence_sha256")
        # Compare role-specific commitments separately from the original
        # records. Runtime and permanent exports can contain different rules.
        for key in keys:
            _distinct(record[key], seen)
        expected[kind] = status | {key: record[key] for key in keys}
        _retain("initial-" + kind, record, seen, pins)

    bindings = expected["bindings"]
    for scope in ("runtime", "permanent"):
        expected[scope].update(api_interface_sha256=bindings["api_interface_sha256"],
                               api_zone_sha256=bindings["api_zone_sha256"],
                               api_permissions="selected-zone-only", ownership="verified")
    expected["forwarding"].update(zone_sha256=bindings["container_zone_sha256"],
                                  strict_allow_interface_sha256=bindings["client_interface_sha256"])
    return expected


def _traffic(name, family, seen, pins):
    # All three legs must describe one completed transaction. Each leg
    # retains its own record. A timeout is insufficient for a blocked case.
    _record(family, {}, "trace_sha256", *_PATH, *_DENIED, "api-allowed")
    trace = family["trace_sha256"]
    _distinct(trace, seen)
    for case in (*_PATH, *_DENIED, "api-allowed"):
        expected = {"result": "blocked" if case in _DENIED else "delivered"}
        if case in _PATH:
            expected["trace_sha256"] = trace
        _record(family[case], expected, "evidence_sha256")
        _retain(name + "-" + case, family[case], seen, pins)


def check_firewall(filters: list, interop: dict, stages: list[tuple[str, int, int]], *,
                   reserved: frozenset[str] = frozenset()) -> dict[str, str]:
    """Require the ordinary migration checks and return only additional file pins."""
    check_filters(filters, stages, reserved=reserved)
    _record(interop, {"schema": "syswarden.rpm-firewall.v1"}, "baseline", "observations")
    rows = interop["observations"]
    if type(rows) is not list or len(rows) != len(stages):
        raise ValueError("incomplete firewall history")

    seen = set(reserved)
    receipts = []
    for item in filters:
        receipt = hashlib.sha256(item["receipt"].encode("ascii")).hexdigest()
        receipts.append(receipt)
        seen.add(receipt)
        for family in ("ipv4", "ipv6"):
            seen.update(probe["evidence_sha256"] for probe in item[family].values())

    pins = {}
    policy = _policy(interop["baseline"], seen, pins)
    for row, receipt, (stage, earliest, observed) in zip(rows, receipts, stages, strict=True):
        _record(row, {"stage": stage, "receipt_sha256": receipt},
                "captured_unix_ms", *policy, "ipv4", "ipv6")
        captured = row["captured_unix_ms"]
        if type(captured) is not int or not earliest <= captured <= observed:
            raise ValueError("firewall capture outside stage")
        for kind, expected in policy.items():
            _record(row[kind], expected, "evidence_sha256")
            _retain(stage + "-" + kind, row[kind], seen, pins)
        for family in ("ipv4", "ipv6"):
            _traffic(stage + "-" + family, row[family], seen, pins)
    return pins
