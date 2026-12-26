"""Private handoff fixtures only. No test case establishes installed behavior."""

import hashlib
import io
import json
import unittest
from unittest import mock

if __package__:
    from . import v5_isolation_review as isolation, v5_package_records_test as packages
else:
    import v5_isolation_review as isolation
    import v5_package_records_test as packages


def frame(raw):
    return len(raw).to_bytes(4, "big") + raw


def pin(raw):
    return hashlib.sha256(raw).hexdigest()


def report(gate):
    events = [{"Action": "start", "Package": gate.PACKAGE}]
    for test in sorted(gate.required_tests()):
        events.extend({"Action": action, "Package": gate.PACKAGE, "Test": test} for action in ("run", "pass"))
    events.append({"Action": "pass", "Package": gate.PACKAGE})
    return b"\n".join(json.dumps(event).encode() for event in events)


def attach(row, data, status="passed"):
    row["checks"] = dict.fromkeys(isolation.CHECKS, "passed")
    row["checks"]["expected_refusal"] = status
    row["record_sha256"] = pin(data)
    return frame(data)


class IsolationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.raw, cls.files = packages.synthetic_bundle()
        cls.pins = (packages.fixtures.RELEASE, packages.fixtures.RELEASE_SHA, pin(cls.raw))
        cls.cross = report(isolation.cross)
        cls.exe = report(isolation.executable)
        cls.prefix = frame(cls.raw) + frame(cls.cross) + frame(cls.exe)
        cls.inventory = json.dumps(isolation.template(io.BytesIO(cls.prefix), *cls.pins)).encode()

    def setUp(self):
        self.doc = json.loads(self.inventory)

    def review(self, suffix=b"", raw=None):
        data = json.dumps(self.doc).encode() if raw is None else raw
        return isolation.review(io.BytesIO(self.prefix + frame(data) + suffix), *self.pins, pin(data))

    def test_component_reports_never_fill_native_profiles(self):
        summary = self.review()
        self.assertEqual(summary["components"], {"cross_uid": 152, "executable": 296})
        self.assertEqual(summary["native"], dict(reported_pass=0, failed=0, incomplete=0, missing=384))
        self.assertEqual(len(summary["cells"]), 16)
        self.assertEqual(len({cell["artifact_sha256"] for cell in self.doc["cells"]}), 6)
        for cell, target in zip(summary["cells"], isolation.acceptance.check_contract(), strict=True):
            self.assertEqual((cell["profile"], cell["package"]), (target["profile"], target["package"]))
            self.assertEqual(set(cell["stages"]), set(isolation.STAGES))
            self.assertTrue(all(values["missing"] == 3 for values in cell["stages"].values()))

    def test_duplicate_actions_cannot_mask_failed_component_cases(self):
        for gate, raw in ((isolation.cross, self.cross), (isolation.executable, self.exe)):
            for change in (b'"Action": "fail", "Action": "pass"', b'"Acti\\u006fn": "skip", "Action": "pass"',
                           b'"Action": "pass", "Test": null', b'"Action": "pass", "Test": []'):
                with self.assertRaises(ValueError):
                    gate.verify(raw.replace(b'"Action": "pass"', change, 1))
            self.assertEqual(gate.verify(raw), len(gate.required_tests()) - 1)

    def test_component_output_has_an_active_owner(self):
        for gate, raw in ((isolation.cross, self.cross), (isolation.executable, self.exe)):
            lines = raw.splitlines()
            event = {"Action": "output", "Package": gate.PACKAGE, "Output": "sample"}
            for position, extra in ((0, {}), (1, {"Test": "other"}), (3, {"Test": json.loads(lines[1])["Test"]}),
                                    (1, {"Output": 2}), (1, {"Elapsed": float("nan")})):
                line = json.dumps(event | extra).encode()
                with self.assertRaises(ValueError):
                    gate.verify(b"\n".join([*lines[:position], line, *lines[position:]]))
            line = json.dumps(event | {"Test": json.loads(lines[1])["Test"]}).encode()
            self.assertEqual(gate.verify(b"\n".join([*lines[:2], line, *lines[2:]])),
                             len(gate.required_tests()) - 1)

    def test_independent_pins_and_exact_role_order(self):
        for prefix in (self.prefix[:-1], self.prefix + b"x", frame(self.raw) + frame(self.exe) + frame(self.cross)):
            with self.assertRaises(ValueError):
                isolation.template(io.BytesIO(prefix), *self.pins)
        pins = [*self.pins, pin(self.inventory)]
        for i, alternate in enumerate(("v5.00.1", "f" * 40, "d" * 64, "c" * 64)):
            with self.assertRaises(ValueError):
                isolation.review(io.BytesIO(self.prefix + frame(self.inventory)),
                                 *pins[:i], alternate, *pins[i + 1:])
        self.prefix = frame(self.raw) + frame(self.cross + b"\n") + frame(self.exe)
        with self.assertRaises(ValueError):
            self.review()

    def test_native_scope_and_reported_outcomes_are_distinct(self):
        tail = bytearray()
        for cell in self.doc["cells"]:
            for row in cell["rows"]:
                tail.extend(attach(row, str(len(tail)).encode()))
        summary = self.review(tail)
        self.assertEqual(summary["native"]["reported_pass"], 384)
        self.assertFalse(summary["release_acceptance"])
        self.assertEqual(summary["ivv"], "not_assessed")
        rows = self.doc["cells"][0]["rows"]
        rows[5]["checks"]["positive_control"] = "skipped"
        rows[6]["checks"]["recovery"] = "failed"
        rows[6]["checks"]["authorized_operation"] = "unsupported"
        rows[7]["checks"]["identity"] = "timed_out"
        summary = self.review(tail)
        self.assertEqual(summary["native"], dict(reported_pass=381, incomplete=2, failed=1, missing=0))
        stages = summary["cells"][0]["stages"]
        self.assertEqual(stages["uninstall"]["incomplete"], 1)
        self.assertEqual(stages["remove"]["failed"], 1)
        self.assertEqual(stages["purge"]["incomplete"], 1)
        self.assertNotIn("record_sha256", json.dumps(summary))

    def test_repinned_index_cannot_change_inventory(self):
        changes = (
            lambda d: d["cells"].pop(),
            lambda d: d["cells"].reverse(),
            lambda d: d["cells"][0].update(artifact_sha256=d["cells"][1]["artifact_sha256"]),
            lambda d: d["cells"][0]["rows"].pop(),
            lambda d: d["cells"][0]["rows"].reverse(),
            lambda d: d["cells"][0]["rows"][0].update(identity="operator"),
            lambda d: d["cells"][0]["rows"][0].update(stage="purge"),
            lambda d: d["cells"][0]["rows"][0].update(record_sha256="b" * 64),
            lambda d: d["components"]["cross_uid"].update(cases=152.0),
            lambda d: d.update(release_acceptance=True),
        )
        for change in changes:
            self.doc = json.loads(self.inventory)
            change(self.doc)
            with self.assertRaises(ValueError):
                self.review()
        with self.assertRaises(ValueError):
            self.review(raw=b'{"source": "other",' + self.inventory[1:])

    def test_reuse_truncation_and_missing_postconditions(self):
        rows = self.doc["cells"][0]["rows"]
        first = attach(rows[0], b"private one")
        second = attach(rows[1], b"private two")
        for tail in (first, second + first, first + second[:-1], first + second + b"x",
                     first + frame(b"private new"), b"\xff" * 4):
            with self.assertRaises(ValueError):
                self.review(tail)
        with mock.patch.object(isolation, "MAX_TOTAL", len(b"private oneprivate two") - 1):
            with self.assertRaises(ValueError):
                self.review(first + second)
        self.assertEqual(self.review(first + second)["native"]["reported_pass"], 2)
        del rows[0]["checks"]["integrity"]
        with self.assertRaises(ValueError):
            self.review(first + second)
        for data in (b"private two", self.raw, self.cross, self.exe, *self.files.values()):
            with self.assertRaises(ValueError):
                self.review(attach(rows[0], data) + second)
