"""Synthetic private firewalld and Docker comparisons. No live firewall access."""

from __future__ import annotations

from copy import deepcopy
import hashlib
import json
import unittest

if __package__:
    from .v5_migration_filter_test import filter_fixture
    from .v5_rpm_firewall import check_firewall
else:
    from v5_migration_filter_test import filter_fixture
    from v5_rpm_firewall import check_firewall


def _digest(label):
    return hashlib.sha256(label.encode("ascii")).hexdigest()


def interop_fixture(stages, filters):
    """Return one synthetic campaign section and every additional file's bytes."""
    files = {}

    def retain(name, **fields):
        blob = ("synthetic interop " + name).encode("ascii")
        files[name + ".bin"] = blob
        return dict(fields, evidence_sha256=hashlib.sha256(blob).hexdigest())

    bindings = dict(networkmanager_sha256=_digest("connection profiles"), firewalld="active",
                    host_manager="NetworkManager", container_manager="Docker", bindings_unique=True)
    for role in ("client", "api", "container"):
        for field in ("interface", "zone"):
            bindings[f"{role}_{field}_sha256"] = _digest(f"{role} {field}")
    base = {
        "bindings": bindings,
        "runtime": {"unrelated_rules_sha256": _digest("runtime rules")},
        "permanent": {"unrelated_rules_sha256": _digest("permanent rules")},
        "forwarding": {"docker_policy_sha256": _digest("forward policy"), "enabled": True},
    }
    initial = {kind: retain("initial-" + kind, **fields) for kind, fields in base.items()}
    rows = []
    for (stage, earliest, observed), sample in zip(stages, filters, strict=True):
        row = dict(stage=stage, captured_unix_ms=(earliest + observed) // 2,
                   receipt_sha256=_digest(sample["receipt"]))
        row["bindings"] = retain(stage + "-bindings", **bindings)
        for scope in ("runtime", "permanent"):
            row[scope] = retain(stage + "-" + scope, **base[scope],
                                api_interface_sha256=bindings["api_interface_sha256"],
                                api_zone_sha256=bindings["api_zone_sha256"],
                                api_permissions="selected-zone-only", ownership="verified")
        row["forwarding"] = retain(stage + "-forwarding", **base["forwarding"],
                                   zone_sha256=bindings["container_zone_sha256"],
                                   strict_allow_interface_sha256=bindings["client_interface_sha256"])
        for family in ("ipv4", "ipv6"):
            prefix = stage + "-" + family + "-"
            trace = _digest(prefix + "trace")
            probes = {"trace_sha256": trace}
            for case in ("client-to-proxy", "proxy-to-backend", "backend-reply"):
                probes[case] = retain(prefix + case, trace_sha256=trace, result="delivered")
            for case in ("denied-client", "private-source", "source-ban", "destination-ban", "api-denied"):
                probes[case] = retain(prefix + case, result="blocked")
            probes["api-allowed"] = retain(prefix + "api-allowed", result="delivered")
            row[family] = probes
        rows.append(row)
    return {"schema": "syswarden.rpm-firewall.v1", "baseline": initial, "observations": rows}, files


class RPMFirewallTests(unittest.TestCase):
    stages = [
        ("recovered", 100, 200),
        ("reloaded", 300, 400),
        ("rebooted", 500, 600),
        ("repeated", 700, 800),
    ]

    def setUp(self):
        self.filters = filter_fixture(self.stages)
        self.interop, self.files = interop_fixture(self.stages, self.filters)
        self.rows = self.interop["observations"]
        self.baseline = self.interop["baseline"]

    def reject(self, obj, key, *changes):
        saved = obj.copy()
        try:
            for value in changes:
                obj[key] = value
                with self.subTest(field=key, change=value), self.assertRaises(ValueError):
                    check_firewall(self.filters, self.interop, self.stages)
            if key in saved:
                del obj[key]
                with self.subTest(missing=key), self.assertRaises(ValueError):
                    check_firewall(self.filters, self.interop, self.stages)
        finally:
            obj.clear()
            obj.update(saved)

    def test_exact_pins_without_mutation(self):
        original = deepcopy((self.filters, self.interop))
        pins = check_firewall(self.filters, self.interop, self.stages)
        self.assertEqual(len(pins), 92)
        self.assertEqual(pins, {name: hashlib.sha256(blob).hexdigest() for name, blob in self.files.items()})
        self.assertEqual(original, (self.filters, self.interop))
        self.assertIn("initial-permanent.bin", pins)
        self.assertIn("rebooted-ipv6-backend-reply.bin", pins)
        self.assertIn("repeated-ipv4-destination-ban.bin", pins)

    def test_order_and_trusted_window(self):
        self.reject(self.interop, "schema", "other")
        self.reject(self.interop, "baseline", None, {})
        self.reject(self.interop, "observations", None, tuple(self.rows), self.rows[:-1],
                    self.rows[::-1], self.rows + self.rows)
        for row, (_, earliest, observed) in zip(self.rows, self.stages, strict=True):
            self.reject(row, "stage", "unknown")
            self.reject(row, "receipt_sha256", _digest("another receipt"))
            self.reject(row, "captured_unix_ms", earliest - 1, observed + 1, True, float(earliest))
            for boundary in (earliest, observed):
                row["captured_unix_ms"] = boundary
                check_firewall(self.filters, self.interop, self.stages)

    def test_filters_remain_mandatory_even_with_corresponding_receipt(self):
        self.reject(self.filters[1]["ipv6"]["administrator"], "result", "skipped")
        self.reject(self.filters[3]["ipv4"], "allowed", None)
        self.reject(self.filters[0]["ipv6"], "blocked", {})
        wire = self.filters[2]["receipt"].replace('"forward":"matched"', '"forward":"unknown"')
        self.filters[2]["receipt"] = wire
        self.rows[2]["receipt_sha256"] = _digest(wire)
        with self.assertRaises(ValueError):
            check_firewall(self.filters, self.interop, self.stages)

    def test_preservation_and_ownership_at_each_stage(self):
        for policy in (self.baseline, *self.rows):
            for kind in ("bindings", "runtime", "permanent", "forwarding"):
                self.reject(policy, kind, None, [])
                for key, value in list(policy[kind].items()):
                    if key == "evidence_sha256":
                        self.reject(policy[kind], key, "0" * 64, None)
                    elif value is True:
                        self.reject(policy[kind], key, False, 1)
                    else:
                        self.reject(policy[kind], key, _digest("changed"), "unknown", None)
        for scope in ("permanent", "runtime"):
            self.reject(self.rows[1][scope], "ownership", "pending")
            self.reject(self.rows[2][scope], "api_zone_sha256", self.baseline["bindings"]["client_zone_sha256"])

    def test_roles_must_remain_distinct_even_if_every_stage_agrees(self):
        baseline = self.baseline["bindings"]
        wire = json.dumps(self.interop)
        for role, alias in (("client", "api"), ("container", "client"), ("api", "container")):
            for field in ("zone", "interface"):
                key = baseline[f"{role}_{field}_sha256"]
                other = baseline[f"{alias}_{field}_sha256"]
                doc = json.loads(wire.replace(key, other))
                with self.assertRaises(ValueError):
                    check_firewall(self.filters, doc, self.stages)

    def test_whole_transaction_and_negative_probes(self):
        for row in self.rows:
            for family in ("ipv4", "ipv6"):
                self.reject(row, family, {})
                probes = row[family]
                for case, probe in list(probes.items()):
                    if case == "trace_sha256":
                        self.reject(probes, case, _digest("wrong transaction"))
                        continue
                    self.reject(probes, case, None)
                    if "trace_sha256" in probe:
                        self.reject(probe, "trace_sha256", _digest("unrelated connection"))
                    opposite = "blocked" if probe["result"] == "delivered" else "delivered"
                    self.reject(probe, "result", opposite, "timeout", "passed", True)

    def test_no_aliases_or_private_fields(self):
        sample = self.rows[1]["ipv6"]["api-denied"]
        for item in (self.interop, self.baseline, self.rows[0], self.rows[1]["bindings"],
                     self.rows[2]["ipv4"], sample):
            self.reject(item, "address", "unexpected")
        self.reject(sample, "evidence_sha256", "0" * 64, "A" * 64, "a" * 63, "a" * 65, [], None,
                    self.baseline["bindings"]["client_interface_sha256"],
                    self.rows[3]["ipv4"]["trace_sha256"], self.rows[0]["forwarding"]["evidence_sha256"],
                    self.filters[3]["ipv4"]["blocked"]["evidence_sha256"], _digest(self.filters[3]["receipt"]))
        for pin in (sample["evidence_sha256"], self.baseline["runtime"]["unrelated_rules_sha256"],
                    self.filters[2]["ipv6"]["administrator"]["evidence_sha256"]):
            with self.assertRaises(ValueError):
                check_firewall(self.filters, self.interop, self.stages, reserved=frozenset({pin}))


if __name__ == "__main__":
    unittest.main()
