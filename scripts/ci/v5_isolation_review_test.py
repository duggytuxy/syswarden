"""Private handoff fixtures only. No test case establishes installed behavior."""

import hashlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

if __package__:
    from . import v5_migration_build_test as builds
    from .v5_migration_seal_test import make_seal
    from . import v5_isolation_review as isolation, v5_package_records_test as packages
else:
    import v5_migration_build_test as builds
    from v5_migration_seal_test import make_seal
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

    def native_inventory(self):
        self.doc = isolation.template(io.BytesIO(self.prefix), *self.pins, native=True)

    def receipt(self, cell, position, data, status="passed", *, edits=None, rewrite=None, checks=None):
        target = self.doc["cells"][cell]
        row = target["rows"][position]
        row["checks"] = dict.fromkeys(isolation.CHECKS, "passed")
        row["checks"]["integrity"] = status
        row["checks"].update(checks or {})
        observed = {
            "schema": "syswarden.isolation-receipt.v1",
            "release": self.doc["release"], "source": self.doc["source"],
            "qualification_sha256": self.doc["qualification_sha256"],
            "profile": target["profile"], "package": target["package"], "platform": target["platform"],
            "artifact_sha256": target["artifact_sha256"], "stage": row["stage"], "identity": row["identity"],
            "checks": row["checks"], "evidence_sha256": pin(data),
        }
        receipt = json.dumps({**observed, **(edits or {})}).encode()
        if rewrite:
            receipt = rewrite(receipt)
        row["record_sha256"] = pin(receipt)
        return frame(receipt) + frame(data)

    def review_native(self, suffix):
        index = json.dumps(self.doc).encode()
        stream = io.BytesIO(self.prefix + frame(index) + suffix)
        return isolation.review(stream, *self.pins, pin(index), native=True)

    def progress(self, previous, records, *, approved=None, native=True):
        current = json.dumps(self.doc).encode()
        stream = io.BytesIO(self.prefix + frame(current) + frame(previous) + records)
        return isolation.review(stream, *self.pins, pin(current), native=native,
                                previous_sha256=approved or pin(previous))

    def command(self, mode, pins, data, status=0):
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(isolation.sys, "argv", ["tool", mode, *self.pins, *pins]), \
                mock.patch.object(isolation.sys, "stdin", buffer=io.BytesIO(data)), \
                mock.patch.object(isolation.sys, "stdout", out), mock.patch.object(isolation.sys, "stderr", err):
            self.assertEqual(isolation.main(), status)
        if status in (0, 3):
            self.assertEqual(err.getvalue(), "")
            return out.getvalue()
        self.assertEqual(out.getvalue(), "")
        if status == 1:
            self.assertEqual(err.getvalue(), "Private isolation review failed.\n")

    def test_merge_native_replays_parallel_collections_without_replacing_failures(self):
        self.native_inventory()
        common = self.receipt(0, 6, b"private remove", "failed")
        shared = json.dumps(self.doc).encode()
        early = self.receipt(0, 5, b"private uninstall")
        late = self.receipt(15, 23, b"private purge", "timed_out")
        original = json.dumps(self.doc).encode()
        self.doc = json.loads(shared)
        first = self.receipt(0, 0, b"private install")
        last = self.receipt(15, 22, b"private remove elsewhere", "skipped")
        incoming = json.dumps(self.doc).encode()
        records = first + early + common + last + late

        def merge(status, left=original, right=incoming, suffix=records):
            return self.command("merge-native", [pin(left), pin(right)],
                                self.prefix + frame(left) + frame(right) + suffix, status)

        merged = merge(0)
        self.assertNotIn("private", merged)
        self.assertEqual(merge(0, incoming, original), merged)
        self.doc = json.loads(merged)
        report = self.progress(original, records)
        self.assertEqual(report["native"], dict(reported_pass=2, failed=1, incomplete=2, missing=379))
        self.assertEqual(report["progress"]["retained"], 3)
        merge(1, right=shared, suffix=early + common + late)
        merge(1, right=original)
        for invalid in (records[1:], records[:-1], records + common, first + early + common * 2 + last + late):
            merge(1, suffix=invalid)
        with mock.patch.object(isolation, "MAX_TOTAL", len(records) - 40):
            self.assertEqual(merge(0), merged)
        with mock.patch.object(isolation, "MAX_TOTAL", len(records) - 41):
            merge(1)
        for field in ("source", "schema", "qualification_sha256"):
            merge(1, right=json.dumps(json.loads(incoming) | {field: "other"}).encode())
        self.doc = json.loads(incoming)
        for status in ("passed", "failed"):
            self.receipt(0, 6, b"new receipt", status)
            merge(1, right=json.dumps(self.doc).encode())
        self.doc = json.loads(incoming)
        reused = self.receipt(0, 0, b"private uninstall")
        merge(1, right=json.dumps(self.doc).encode(), suffix=reused + early + common + last + late)
        for left, right, position in ((original, incoming, 0), (incoming, original, 5)):
            doc = json.loads(left)
            doc["cells"][0]["rows"][position]["record_sha256"] = pin(b"lost")
            merge(1, left=json.dumps(doc).encode(), right=right)

    def test_extend_native_replays_mixed_receipts_and_fills_only_one_slot(self):
        self.native_inventory()
        empty = json.dumps(self.doc).encode()
        passed = self.receipt(0, 6, b"private remove")
        first = self.command("extend-native", [pin(empty), self.doc["cells"][0]["rows"][6]["record_sha256"]],
                             self.prefix + frame(empty) + passed)
        self.assertEqual(json.loads(first), self.doc)
        failed = self.receipt(1, 5, b"private uninstall", "failed")
        partial = self.receipt(15, 23, b"private purge", "timed_out")
        previous = json.dumps(self.doc).encode()
        # The last pair in the extension stream belongs first in the new inventory.
        skipped = self.receipt(0, 0, b"private install\r\n", "skipped")
        receipt_pin = self.doc["cells"][0]["rows"][0]["record_sha256"]
        data = self.prefix + frame(previous) + passed + failed + partial + skipped
        result = self.command("extend-native", [pin(previous), receipt_pin], data)
        self.assertEqual(result, json.dumps(self.doc, sort_keys=True) + "\n")
        self.assertNotIn("private", result)
        self.assertNotIn(pin(b"private install\r\n"), result)
        report = self.progress(previous, skipped + passed + failed + partial)
        self.assertEqual(report["progress"]["retained"], 3)
        self.assertEqual(report["progress"]["added_by_operation"]["install"], 1)
        self.assertEqual(report["native"], dict(reported_pass=1, incomplete=2, failed=1, missing=380))
        pins = [pin(previous), receipt_pin]
        self.command("extend-native", pins[:-1], data, 2)
        self.command("extend-native", [pin(empty), receipt_pin], data, 1)
        self.command("extend-native", [pin(previous), pin(b"other")], data, 1)
        for records in (passed + partial, failed + passed + partial, passed + failed + partial[:-1]):
            self.command("extend-native", pins, self.prefix + frame(previous) + records + skipped, 1)
        changed = json.loads(previous)
        changed["cells"][1]["rows"][5]["checks"]["integrity"] = "passed"
        relabeled = json.dumps(changed).encode()
        self.command("extend-native", [pin(relabeled), receipt_pin],
                     self.prefix + frame(relabeled) + passed + failed + partial + skipped, 1)
        for invalid in (data[:-1], data[:-1] + b"X", data + b"x", data + skipped):
            self.command("extend-native", pins, invalid, 1)
        limit = len(passed + failed + partial + skipped) - 8 * 4
        with mock.patch.object(isolation, "MAX_TOTAL", limit):
            self.assertEqual(self.command("extend-native", pins, data), result)
        with mock.patch.object(isolation, "MAX_TOTAL", limit - 1):
            self.command("extend-native", pins, data, 1)

    def test_extend_native_refuses_occupied_slots_and_invalid_new_receipts(self):
        self.native_inventory()
        old = b"".join(self.receipt(0, i, status.encode(), status)
                       for i, status in enumerate(isolation.RESULTS))
        previous = json.dumps(self.doc).encode()
        data = self.prefix + frame(previous) + old

        def refuse(position=7, payload=b"private replacement", **changes):
            new = self.receipt(0, position, payload, **changes)
            receipt_pin = self.doc["cells"][0]["rows"][position]["record_sha256"]
            self.command("extend-native", [pin(previous), receipt_pin], data + new, 1)

        for i, status in enumerate(isolation.RESULTS):
            with self.subTest(status=status):
                refuse(i)
        for payload in (b"failed", self.raw, self.cross, self.exe, previous, *self.files.values()):
            refuse(payload=payload)
        for edits in (dict(checks=None), dict(checks={}), dict(checks=dict.fromkeys(isolation.CHECKS, "ok")),
                      dict(extra="private path"), dict(stage="other"), dict(artifact_sha256="7" * 64),
                      dict(source="0" * 40), dict(evidence_sha256=pin(b"other"))):
            refuse(edits=edits)
        refuse(rewrite=lambda raw: b'{"checks":null,' + raw[1:])
        refuse(rewrite=lambda raw: raw.ljust(isolation.MAX_RECEIPT + 1))
        refuse(payload=b"x" * (isolation.MAX_RECORD + 1))

    def test_roadmap_separates_postconditions_for_all_native_operations(self):
        self.native_inventory()
        records = (self.receipt(0, 5, b"private uninstall")
                   + self.receipt(0, 6, b"private remove", "timed_out")
                   + self.receipt(0, 7, b"private purge", "failed",
                                  checks={"unrelated_protection": "skipped", "recovery": "unsupported"})
                   + self.receipt(15, 23, b"private second purge", checks={"recovery": "failed"}))
        index = json.dumps(self.doc).encode()
        data = self.prefix + frame(index) + records
        out = self.command("summarize-native", [pin(index)], data)
        report = json.loads(out)
        self.assertEqual(report["index_sha256"], pin(index))
        self.assertEqual(report["receipts_compared"], 4)
        self.assertFalse(report["execution_verified"] or report["release_acceptance"])
        self.assertEqual(report["ivv"], "not_assessed")
        self.assertEqual(report["native_by_operation"]["purge"]["failed"], 2)
        counts = report["checks_by_operation"]
        self.assertEqual(set(counts), set(isolation.STAGES))
        for stage, checks in counts.items():
            self.assertEqual(set(checks), set(isolation.CHECKS))
            for tally in checks.values():
                self.assertEqual(sum(tally.values()), 48)
                self.assertEqual(tally["missing"], {"uninstall": 47, "remove": 47, "purge": 46}.get(stage, 48))
        self.assertEqual(counts["uninstall"]["integrity"]["passed"], 1)
        self.assertEqual(counts["remove"]["integrity"]["timed_out"], 1)
        self.assertEqual(counts["purge"]["integrity"]["passed"], 1)
        self.assertEqual(counts["purge"]["unrelated_protection"]["skipped"], 1)
        self.assertEqual(counts["purge"]["recovery"], dict(passed=0, failed=1, skipped=0, timed_out=0,
                                                            unsupported=1, missing=46))
        for value in ("private", "cells", pin(b"private remove"), self.doc["cells"][0]["rows"][5]["record_sha256"]):
            self.assertNotIn(value, out)
        for invalid in (data[:-1], data + b"x", data.replace(b"private purge", b"changed purge")):
            self.command("summarize-native", [pin(index)], invalid, 1)

    def test_native_coverage_prioritizes_failed_operations_on_each_target(self):
        self.native_inventory()
        records = (self.receipt(0, 5, b"private pending", "timed_out")
                   + self.receipt(0, 14, b"private failure", "failed")
                   + self.receipt(0, 23, b"other failure", "failed")
                   + self.receipt(1, 7, b"not observed", "skipped"))
        coverage = isolation._coverage(self.review_native(records))
        first, second, third = coverage["targets"][:3]
        self.assertFalse(coverage["all_rows_reported_pass"])
        self.assertEqual(first["next"], dict(identity="unrelated_service", stage="remove",
                                             status="failed", checks={"integrity": "failed"}))
        self.assertEqual(second["next"]["stage"], "purge")
        self.assertEqual(second["next"]["status"], "incomplete")
        self.assertEqual(third["next"]["status"], "missing")
        self.assertEqual(sum(coverage["open_by_operation"].values()), 384)
        self.assertEqual([item["open_rows"] for item in coverage["targets"]], [24] * 16)
        self.assertNotIn("private", json.dumps(coverage))

    def test_native_coverage_requires_every_last_removal_receipt(self):
        self.native_inventory()
        records = b"".join(self.receipt(cell, i, f"sample {cell} {i}".encode())
                           for cell in range(16) for i in range(24) if (cell, i) != (15, 23))
        for status in (None, "failed", "skipped", "timed_out", "unsupported", "passed"):
            with self.subTest(status=status):
                last = self.receipt(15, 23, b"final purge", status) if status else b""
                review = self.review_native(records + last)
                coverage = isolation._coverage(review)
                self.assertEqual(coverage["all_rows_reported_pass"], status == "passed")
                self.assertEqual(coverage["open_by_operation"]["purge"], int(status != "passed"))
                self.assertIsNone(coverage["targets"][0]["next"])
                if status != "passed":
                    self.assertEqual(coverage["targets"][-1]["next"]["identity"], "unintended_group")
                self.assertFalse(review["execution_verified"])
                self.assertFalse(review["release_acceptance"])
                self.assertEqual(review["ivv"], "not_assessed")

    def test_require_coverage_dispatches_all_pins_and_signals_open_rows(self):
        self.native_inventory()
        report = self.review_native(b"")
        pins = [*self.pins, *[digit * 64 for digit in "abcd"]]
        stream = io.BytesIO()
        out = io.StringIO()
        # Isolate argument routing and process status from the tests of
        # component, archive and receipt validation.
        with mock.patch.object(isolation.sys, "argv", ["tool", "require-native-coverage", *pins]), \
                mock.patch.object(isolation.sys, "stdin", buffer=stream), \
                mock.patch.object(isolation.sys, "stdout", out), \
                mock.patch.object(isolation, "review", return_value=report) as verify:
            self.assertEqual(isolation.main(), 3)
        verify.assert_called_once_with(stream, *pins, native=True, archives=True)
        self.assertEqual(json.loads(out.getvalue())["coverage"]["open_by_operation"], dict.fromkeys(isolation.STAGES, 48))

    def coverage_fixture(self):
        files = [builds.elf(name, static_apk=True) for name in isolation.TOOLS]
        tools = dict(zip(isolation.TOOLS, map(pin, files), strict=True))
        prefix, plan, denied = self.pair_inputs(list(tools.values()))
        self.doc = isolation.template(io.BytesIO(prefix), *self.pins, native=True)

        def combined(previous, records, status, *, first_record=None, writes=True, checkpoint=None,
                     collectors=False, witness=False, ledger=None, ledger_pin=None):
            current = json.dumps(self.doc).encode()
            build = json.dumps(dict(schema="syswarden.isolation-builds.v1", index_sha256=pin(current),
                                    executables=tools)).encode()
            pair = json.dumps(plan | dict(builds_sha256=pin(build))).encode()
            expiry, reports = self.expiry_streams(plan, pin(pair))
            if writes:
                reports = self.write_reports(*reports)
                expiry.update(schema="syswarden.expiry-files.v2")
            expiry.update(permitted_sha256=pin(reports[0]), denied_sha256=pin(reports[1]))
            controls = json.dumps(expiry).encode()
            pins = list(map(pin, (current, build, pair, controls)))
            guest = (frame(build) + b"".join(map(frame, files)) + frame(pair) + denied
                     + frame(controls) + b"".join(map(frame, reports)))
            archives = b"".join(map(frame, self.files.values()))
            head = prefix + frame(current)
            mode = "require-native-coverage"
            if previous is not None:
                pins.append(pin(previous))
                head += frame(previous)
                mode = "require-native-progress"
            if checkpoint is not None:
                mode = "require-native-collectors" if collectors else "require-native-checkpoint"
                if witness:
                    mode = "require-native-witness"
                extra, signed = checkpoint(pins)
                if ledger is not None:
                    mode = "require-native-witness-once"
                    extra.insert(4, ledger)
                    if ledger_pin is not None:
                        mode = "require-native-witness-pinned"
                        extra.insert(5, ledger_pin)
                pins.extend(extra)
                head += signed
            data = head + guest + archives + records
            # The fixture has synthetic ELF headers and no Go metadata.
            with mock.patch.object(isolation.build, "_check_metadata"):
                result = self.command(mode, pins, data, status)
                if first_record is not None:
                    self.command(mode, pins[:-1], data, 2)
                    for i in range(len(pins)):
                        wrong = pins.copy()
                        wrong[i] = pin(b"wrong pin")
                        self.command(mode, wrong, data, 1)
                    self.command(mode, pins, prefix + frame(current) + guest + frame(previous) + archives + records, 1)
                    self.command(mode, pins, head + guest + records, 1)
                    self.command(mode, pins, head + guest + archives + records[len(first_record):], 1)
                    self.command(mode, pins, data + b"x", 1)
            if result:
                self.assertNotIn("private", result)
                return json.loads(result)
        return combined

    def test_signed_native_checkpoint_binds_both_indices_and_all_collection_plans(self):
        combined = self.coverage_fixture()
        first = self.receipt(0, 0, b"private install")
        prior = json.dumps(self.doc).encode()
        records = first + b"".join(self.receipt(i, j, f"sample {i} {j}".encode())
                                   for i in range(16) for j in range(24) if (i, j) != (0, 0))

        def signer(*, change=None, revoked=False, corrupt=False):
            def checkpoint(pins):
                current, build, pair, expiry, previous = pins
                scope = [self.pins[-1], previous, current, build, pair, expiry]
                if change is not None:
                    scope[change] = pin(b"different scope")
                _, signature, key, authority = make_seal(
                    evidence_sha256=current, binding_sha256=previous, channel_sha256=self.pins[-1],
                    commit=self.pins[1], latest_ms=1, _domain=b"syswarden.isolation-checkpoint.v1\0",
                    _transform=lambda _: bytes.fromhex("".join(scope)),
                )
                if corrupt:
                    signature = bytes(64)
                return [authority, authority if revoked else pin(b"old key")], frame(key) + frame(signature)
            return checkpoint

        signed = combined(prior, records, 0, checkpoint=signer())
        self.assertTrue(signed["progress"]["checkpoint_signature_verified"])
        self.assertEqual(signed["receipts_compared"], 384)
        self.assertFalse(signed["release_acceptance"] or signed["execution_verified"])
        self.assertEqual(signed["ivv"], "not_assessed")
        for index in range(6):
            combined(prior, records, 1, checkpoint=signer(change=index))
        combined(prior, records, 1, checkpoint=signer(revoked=True))
        combined(prior, records, 1, checkpoint=signer(corrupt=True))
        combined(prior, records, 1, checkpoint=lambda _: ([pin(b"absent")], b""))
        combined(prior, records, 3, writes=False, checkpoint=signer())
        failed = self.receipt(15, 23, b"private failure", "failed")
        # Replay the first 383 complete results alongside the failed purge.
        partial = first + b"".join(self.receipt(i, j, f"sample {i} {j}".encode())
                                  for i in range(16) for j in range(24) if (i, j) not in ((0, 0), (15, 23)))
        incomplete = combined(prior, partial + failed, 3, checkpoint=signer())
        self.assertTrue(incomplete["progress"]["checkpoint_signature_verified"])
        self.assertEqual(incomplete["native"]["failed"], 1)

    def sign_pins(self, domain, *pins):
        _, signature, key, authority = make_seal(
            evidence_sha256=pins[0], binding_sha256=pins[1], channel_sha256=self.pins[-1],
            commit=self.pins[1], latest_ms=1, _domain=domain + b"\0",
            _transform=lambda _: bytes.fromhex("".join(pins)),
        )
        return authority, frame(key) + frame(signature)

    def witness_fixture(self, challenge):
        combined = self.coverage_fixture()
        prior = json.dumps(self.doc).encode()
        records = b"".join(self.receipt(i, j, f"sample {i} {j}".encode())
                           for i in range(16) for j in range(24) if (i, j) != (15, 23))
        qualification = self.pins[-1]

        def verify(status, *, change=None, revoked=False, nonce=challenge, missing=False, reuse=False,
                   ledger=None, ledger_pin=None, fail=False):
            final = self.receipt(15, 23, b"private failure" if fail else b"private final",
                                 "failed" if fail else "passed")

            def checkpoint(pins):
                current, build, pair, expiry, previous = pins
                scope = (qualification, previous, current, build, pair, expiry)
                authority, custody = self.sign_pins(b"syswarden.isolation-checkpoint.v1", *scope)
                cells = self.doc["cells"]
                body = json.dumps(cells, sort_keys=True, separators=(",", ":")).encode()
                collector, proof = self.sign_pins(b"syswarden.isolation-collector.v1", qualification, pin(body))
                roster = json.dumps(dict(schema="syswarden.isolation-roster.v1", qualification_sha256=qualification,
                                         collectors={cell["profile"]: collector for cell in cells})).encode()
                signed = [challenge, authority, pin(roster), *scope]
                if change is not None:
                    signed[change] = pin(b"other context")
                key, signature = self.sign_pins(b"syswarden.isolation-witness.v1", *signed)
                extra = [authority, pin(roster), collector if reuse else key, nonce]
                if revoked:
                    extra.append(key)
                return extra, custody + frame(roster) + proof + (b"" if missing else signature)
            return combined(prior, records + final, status, checkpoint=checkpoint, witness=True,
                            ledger=ledger, ledger_pin=ledger_pin)

        return verify

    def test_witness_requires_fresh_challenge_and_exact_collector_checkpoint(self):
        challenge = pin(b"synthetic challenge")
        qualification = self.pins[-1]
        verify = self.witness_fixture(challenge)
        result = verify(0)
        self.assertTrue(result["progress"]["witness_signature_verified"])
        self.assertTrue(result["progress"]["checkpoint_signature_verified"])
        self.assertEqual(result["progress"]["collector_signatures_verified"], 1)
        self.assertNotIn(challenge, json.dumps(result))
        self.assertFalse(result["release_acceptance"] or result["execution_verified"])
        for i in range(9):
            verify(1, change=i)
        for nonce in (pin(b"new challenge"), qualification, "0" * 64, "invalid"):
            verify(1, nonce=nonce)
        verify(1, missing=True)
        verify(1, revoked=True)
        verify(1, reuse=True)
        incomplete = verify(3, fail=True)
        self.assertEqual(incomplete["coverage"]["open_by_operation"]["purge"], 1)

    def test_witness_challenges_are_spent_before_replay_even_on_failed_or_incomplete_reviews(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / isolation._LEDGER
            expected = isolation._HEADER
            path.write_bytes(expected)
            path.chmod(0o600)
            for attempt, status in enumerate((0, 1, 3)):
                challenge = pin(f"test challenge {attempt}".encode())
                verify = self.witness_fixture(challenge)
                result = verify(status, ledger=directory, revoked=status == 1, fail=status == 3)
                expected += pin(bytes.fromhex(challenge)).encode() + b"\n"
                self.assertEqual(path.read_bytes(), expected)
                if status != 1:
                    self.assertTrue(result["progress"]["witness_challenge_retired"])
                    self.assertTrue(result["progress"]["witness_signature_verified"])
                    self.assertEqual(result["receipts_compared"], 384)
                    self.assertEqual(result["coverage"]["open_by_operation"]["purge"], int(status == 3))
                    self.assertNotIn(challenge, json.dumps(result))
                    self.assertNotIn(directory, json.dumps(result))
                verify(1, ledger=directory)
                self.assertEqual(path.read_bytes(), expected)

    def test_pinned_witness_ledger_refuses_a_restored_prefix_or_substitution_before_append(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / isolation._LEDGER
            approved = isolation._HEADER + pin(b"previous entry").encode() + b"\n"
            for attempt, status in enumerate((0, 1, 3)):
                challenge = pin(f"ledger attempt {attempt}".encode())
                verify = self.witness_fixture(challenge)
                for other in (isolation._HEADER, approved[:-65] + pin(b"replacement").encode() + b"\n"):
                    path.write_bytes(other)
                    path.chmod(0o600)
                    verify(1, ledger=directory, ledger_pin=pin(approved))
                    self.assertEqual(path.read_bytes(), other)
                path.write_bytes(approved)
                result = verify(status, ledger=directory, ledger_pin=pin(approved),
                                fail=status == 3, revoked=status == 1)
                if status != 1:
                    self.assertTrue(result["progress"]["witness_ledger_matched"])
                    self.assertTrue(result["progress"]["witness_challenge_retired"])
                    self.assertEqual(result["coverage"]["open_by_operation"]["purge"], int(status == 3))
                    self.assertFalse(result["release_acceptance"])
                    self.assertNotIn(pin(approved), json.dumps(result))
                approved += pin(bytes.fromhex(challenge)).encode() + b"\n"
                verify(1, ledger=directory, ledger_pin=pin(approved))
                self.assertEqual(path.read_bytes(), approved)

    def test_witness_ledger_stays_locked_and_unchanged_during_native_replay(self):
        replay = isolation.review
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / isolation._LEDGER
            for attempt, action in enumerate(("untouched", "truncate", "replace", "append")):
                challenge = pin(f"attempt {attempt}".encode())
                original = isolation._HEADER
                path.write_bytes(original)
                path.chmod(0o600)
                expected = original + pin(bytes.fromhex(challenge)).encode() + b"\n"

                def during_review(*args, **kwargs):
                    self.assertEqual(path.read_bytes(), expected)
                    with path.open("rb") as second, self.assertRaises(BlockingIOError):
                        isolation.fcntl.flock(second, isolation.fcntl.LOCK_EX | isolation.fcntl.LOCK_NB)
                    result = replay(*args, **kwargs)
                    if action == "truncate":
                        path.write_bytes(original)
                    elif action == "replace":
                        path.rename(path.with_suffix(".retained"))
                        path.write_bytes(expected)
                        path.chmod(0o600)
                    elif action == "append":
                        path.write_bytes(expected + pin(b"additional entry").encode() + b"\n")
                    return result

                verify = self.witness_fixture(challenge)
                with self.subTest(action=action), mock.patch.object(isolation, "review", side_effect=during_review):
                    result = verify(0 if action == "untouched" else 1, ledger=directory, ledger_pin=pin(original))
                    if action == "untouched":
                        self.assertTrue(result["progress"]["witness_ledger_matched"])
                        self.assertFalse(result["release_acceptance"])
                with path.open("rb") as released:
                    isolation.fcntl.flock(released, isolation.fcntl.LOCK_EX | isolation.fcntl.LOCK_NB)

    def test_witness_ledger_requires_complete_private_uncontended_state(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path = root / isolation._LEDGER
            challenge = pin(b"private test")

            def retire(root, challenge):
                with isolation._locked_challenge(root, challenge):
                    pass

            with self.assertRaises(FileNotFoundError):
                retire(root, challenge)
            old = b"f" * 64 + b"\n"
            for content in (b"", old, isolation._HEADER + old[:-1], isolation._HEADER + old * 2,
                            isolation._HEADER + old.upper()):
                path.write_bytes(content)
                path.chmod(0o600)
                with self.assertRaises(ValueError):
                    retire(root, challenge)
                self.assertEqual(path.read_bytes(), content)
            path.write_bytes(isolation._HEADER)
            with path.open("rb") as held:
                isolation.fcntl.flock(held, isolation.fcntl.LOCK_EX)
                with self.assertRaises(BlockingIOError):
                    retire(root, challenge)
            path.chmod(0o644)
            with self.assertRaises(ValueError):
                retire(root, challenge)
            path.chmod(0o600)
            with mock.patch.object(isolation.os, "fsync", side_effect=OSError), self.assertRaises(OSError):
                retire(root, challenge)
            with self.assertRaises(ValueError):
                retire(root, challenge)
            original = path.rename(root / "retained")
            path.symlink_to(original)
            with self.assertRaises(ValueError):
                retire(root, pin(b"another"))

    def test_collector_roster_authenticates_all_assigned_profiles_and_preserves_failed_results(self):
        combined = self.coverage_fixture()
        prior = json.dumps(self.doc).encode()
        records = b"".join(self.receipt(i, j, f"sample {i} {j}".encode())
                           for i in range(16) for j in range(24) if (i, j) != (15, 23))
        final = self.receipt(15, 23, b"private final")
        qualification = self.pins[-1]

        def signed_collections(only=None):
            groups = {}
            for cell in self.doc["cells"]:
                if only is not None and cell["profile"] != only:
                    continue
                groups.setdefault(cell["profile"] == self.doc["cells"][0]["profile"], []).append(cell)
            assignments, proofs = {}, []
            for cells in groups.values():
                body = json.dumps(cells, sort_keys=True, separators=(",", ":")).encode()
                key, signature = self.sign_pins(b"syswarden.isolation-collector.v1", qualification, pin(body))
                assignments.update({cell["profile"]: key for cell in cells})
                proofs.append(signature)
            return assignments, proofs

        def verify(expected, *, assignment=None, signatures=None, denied=None, altered=False, reuse=False):
            def checkpoint(pins):
                current, build, pair, expiry, previous = pins
                authority, custody = self.sign_pins(b"syswarden.isolation-checkpoint.v1",
                                                   qualification, previous, current, build, pair, expiry)
                collectors = assignment if assignment is not None else approved
                if reuse:
                    collectors = dict.fromkeys(approved, authority)
                roster = json.dumps(dict(schema="syswarden.isolation-roster.v1", qualification_sha256=qualification,
                                         collectors=collectors)).encode()
                extra = [authority, pin(b"wrong roster") if altered else pin(roster)]
                if denied:
                    extra.append(denied)
                evidence = custody if reuse else b"".join(signatures if signatures is not None else proofs)
                return extra, custody + frame(roster) + evidence
            return combined(prior, records + final, expected, checkpoint=checkpoint, collectors=True)

        approved, proofs = signed_collections()
        result = verify(0)
        self.assertEqual(result["progress"]["collector_signatures_verified"], 2)
        self.assertEqual(result["receipts_compared"], 384)
        self.assertFalse(result["execution_verified"] or result["release_acceptance"])
        first = next(iter(approved))
        self.assertNotIn(approved[first], json.dumps(result))
        verify(1, denied=approved[first])
        verify(1, altered=True)
        verify(1, reuse=True)
        verify(1, assignment={name: key for name, key in approved.items() if name != first})
        verify(1, assignment=approved | {first: pin(b"another collector")})
        verify(1, signatures=proofs[::-1])
        verify(1, signatures=proofs[:-1])
        # A fresh custody signature cannot speak for either collector.
        final = self.receipt(15, 23, b"private failure", "failed")
        verify(1)
        approved, proofs = signed_collections()
        failed = verify(3)
        self.assertEqual(failed["native"]["failed"], 1)
        self.assertEqual(failed["coverage"]["open_by_operation"]["purge"], 1)
        self.doc = json.loads(prior)
        records, final = self.receipt(0, 0, b"one installation"), b""
        approved, proofs = signed_collections(only=first)
        partial = verify(3)
        self.assertEqual(partial["progress"]["collector_signatures_verified"], 1)
        self.assertEqual(partial["native"]["missing"], 383)

    def test_required_coverage_keeps_archived_read_controls_incomplete_despite_all_native_passes(self):
        combined = self.coverage_fixture()
        empty = json.dumps(self.doc).encode()
        records = b"".join(self.receipt(i, j, f"sample {i} {j}".encode())
                           for i in range(16) for j in range(24))
        for previous in (None, empty):
            with self.subTest(progress=previous is not None):
                archived = combined(previous, records, 3, writes=False)
                current = combined(previous, records, 0)
                self.assertEqual(archived["native"], current["native"])
                self.assertTrue(archived["coverage"]["all_rows_reported_pass"])
                self.assertFalse(archived["coverage"]["expiry_writes_compared"])
                self.assertTrue(current["coverage"]["expiry_writes_compared"])
                self.assertFalse(current["release_acceptance"])

    def test_require_native_progress_rejects_replaced_failure_at_full_coverage(self):
        combined = self.coverage_fixture()
        first = self.receipt(0, 0, b"private install")
        initial = json.dumps(self.doc).encode()
        failed = self.receipt(15, 23, b"private failure", "failed")
        prior = json.dumps(self.doc).encode()
        others = b"".join(self.receipt(i, j, f"sample {i} {j}".encode())
                          for i in range(16) for j in range(24) if (i, j) not in ((0, 0), (15, 23)))

        incomplete = combined(prior, first + others + failed, 3)
        self.assertEqual(incomplete["progress"]["retained"], 2)
        self.assertEqual(incomplete["coverage"]["open_by_operation"]["purge"], 1)
        self.assertEqual(incomplete["coverage"]["targets"][-1]["next"]["status"], "failed")
        self.doc["cells"][15]["rows"][23].update(checks=None, record_sha256=None)
        combined(prior, first + others, 1)
        passed = self.receipt(15, 23, b"replacement")
        complete = first + others + passed
        combined(prior, complete, 1)
        combined(json.dumps(self.doc).encode() + b"\n", complete, 1)
        # The same 384 passes extend only the checkpoint before the failure.
        result = combined(initial, complete, 0, first_record=first)
        self.assertTrue(result["coverage"]["all_rows_reported_pass"])
        self.assertEqual(result["progress"]["previous_sha256"], pin(initial))
        self.assertEqual(sum(result["progress"]["added_by_operation"].values()), 383)
        self.assertEqual(result["receipts_compared"], 384)
        self.assertEqual(result["archives_compared"]["packages"], 6)
        self.assertEqual(result["expiry_file_controls"]["denied"]["write_opens_denied"], 12)
        self.assertFalse(result["execution_verified"] or result["release_acceptance"])
        self.assertEqual(result["ivv"], "not_assessed")

    def test_native_progress_counts_new_observations_without_erasing_failures(self):
        self.native_inventory()
        remove = self.receipt(0, 6, b"remove", "failed")
        partial = self.receipt(1, 7, b"unresolved", "timed_out")
        prior = json.dumps(self.doc).encode()
        uninstall = self.receipt(0, 5, b"uninstall")
        purge = self.receipt(0, 7, b"purge", "skipped")
        records = uninstall + remove + purge + partial
        review = self.progress(prior, records)
        delta = dict.fromkeys(isolation.STAGES, 0)
        delta.update(uninstall=1, purge=1)
        self.assertEqual(review["progress"], dict(previous_sha256=pin(prior), retained=2, added_by_operation=delta))
        self.assertEqual(review["native"], dict(reported_pass=1, incomplete=2, failed=1, missing=380))
        self.assertEqual(review["native_campaigns"]["removal"], dict(reported_pass=0, failed=1, incomplete=1, missing=46))
        self.assertFalse(review["execution_verified"] or review["release_acceptance"])
        self.assertEqual(review["ivv"], "not_assessed")
        self.assertNotIn("unresolved", json.dumps(review))
        with self.assertRaises(ValueError):
            self.progress(prior, uninstall + purge + partial)
        with self.assertRaises(ValueError):
            self.progress(prior, records + remove)
        with self.assertRaises(ValueError):
            self.progress(prior, uninstall + remove + self.receipt(0, 7, b"remove") + partial)

    def test_native_progress_refuses_replacement_or_relabeling_of_previous_evidence(self):
        self.native_inventory()
        failed = self.receipt(0, 6, b"original", "failed")
        prior = json.dumps(self.doc).encode()
        with self.assertRaises(ValueError):
            self.progress(prior, failed)
        # Re-encoding alone changes the pin without adding evidence.
        with self.assertRaises(ValueError):
            self.progress(prior + b"\n", failed)
        purge = self.receipt(0, 7, b"purge")
        with self.assertRaises(ValueError):
            self.progress(prior, failed + purge, approved="0" * 64)
        with self.assertRaises(ValueError):
            self.progress(prior, failed + purge, native=False)
        for key in ("source", "components", "schema"):
            changed = json.dumps({**json.loads(prior), key: "different"}).encode()
            with self.assertRaises(ValueError):
                self.progress(changed, failed + purge)
        for key, value in (("stage", "purge"), ("identity", "other"), ("record_sha256", pin(b"unexpected"))):
            doc = json.loads(prior)
            doc["cells"][0]["rows"][5][key] = value
            with self.assertRaises(ValueError):
                self.progress(json.dumps(doc).encode(), failed + purge)
        for outcome in ("failed", "passed"):
            replacement = self.receipt(0, 6, b"replacement", outcome)
            with self.assertRaises(ValueError):
                self.progress(prior, replacement + purge)
        self.doc["cells"][0]["rows"][6].update(checks=None, record_sha256=None)
        with self.assertRaises(ValueError):
            self.progress(prior, purge)

    def test_native_campaigns_require_one_target_and_account(self):
        self.native_inventory()
        records = []
        # The first three outcomes belong to three different campaigns.
        for cell, position in ((0, 5), (0, 14), (1, 7)):
            records.append(self.receipt(cell, position, f"sample {cell} {position}".encode()))
        separate = self.review_native(b"".join(records))
        for group in separate["native_campaigns"].values():
            self.assertEqual(group, dict(reported_pass=0, failed=0, incomplete=3, missing=45))

        self.native_inventory()
        partial = b"".join(self.receipt(0, i, f"sample {i}".encode()) for i in (5, 6, 7))
        partial += self.receipt(0, 13, b"failed", "failed")
        partial += self.receipt(0, 22, b"timed out", "timed_out")
        grouped = self.review_native(partial)["native_campaigns"]
        self.assertEqual(grouped["removal"], dict(reported_pass=1, failed=1, incomplete=1, missing=45))
        self.assertEqual(grouped["all_stages"], dict(reported_pass=0, failed=1, incomplete=2, missing=45))
        self.native_inventory()
        one = self.review_native(b"".join(self.receipt(1, i, str(i).encode()) for i in range(8)))
        for group in one["native_campaigns"].values():
            self.assertEqual(group, dict(reported_pass=1, failed=0, incomplete=0, missing=47))

    def test_native_archives_match_the_qualified_packages_and_signatures(self):
        self.native_inventory()
        records = self.receipt(0, 7, b"purge observation")
        index = json.dumps(self.doc).encode()
        snapshot = list(self.files.values())
        self.assertEqual(len(snapshot), 8)

        def compare(parts, tail=records):
            stream = io.BytesIO(self.prefix + frame(index) + b"".join(frame(b) for b in parts) + tail)
            return isolation.review(stream, *self.pins, pin(index), native=True, archives=True)

        result = compare(snapshot)
        self.assertEqual(result.pop("archives_compared"),
                         dict(packages=6, detached_signatures=2, signatures_verified=False, installed_bytes_verified=False))
        self.assertEqual(result, self.review_native(records))
        for position, original in enumerate(snapshot):
            for replacement in (original[:-1], bytes([original[0] ^ 1]) + original[1:], original + b"X"):
                parts = snapshot.copy()
                parts[position] = replacement
                with self.subTest(position=position), self.assertRaises(ValueError):
                    compare(parts)
        for parts in (snapshot[:-1], snapshot[::-1], snapshot + [snapshot[0]], []):
            with self.assertRaises(ValueError):
                compare(parts)
        with self.assertRaises(ValueError):
            compare(snapshot, records[:-1])
        with self.assertRaises(ValueError):
            compare(snapshot, records + b"X")

    def test_archive_review_reads_bounded_chunks(self):
        class Bounded(io.BytesIO):
            def read(self, n=-1):
                if not 0 < n <= 65536:
                    raise AssertionError("unbounded read")
                return super().read(min(n, 1051))

        summary = json.loads(self.raw)
        payload = b"binary" * 25000
        file = summary["native_signatures"]["artifacts"][0]["file"]
        file.update(size=len(payload), sha256=pin(payload))
        data = frame(payload) + b"".join(frame(blob) for blob in list(self.files.values())[1:])
        self.assertEqual(isolation._compare_archives(Bounded(data), summary)["packages"], 6)
        for short in (data[:1], data[:65542], data[:-1]):
            with self.assertRaises(ValueError):
                isolation._compare_archives(Bounded(short), summary)

    def test_native_progress_counts_operations_without_granting_ivv(self):
        self.native_inventory()
        empty = self.review_native(b"")
        self.assertEqual(empty["receipts_compared"], 0)
        self.assertEqual(empty["native"]["missing"], 384)
        self.assertEqual(set(empty["native_by_operation"]), set(isolation.STAGES))
        for totals in empty["native_by_operation"].values():
            self.assertEqual(totals["missing"], 48)
        data = (self.receipt(0, 5, b"private uninstall") +
                self.receipt(0, 6, b"private remove", "failed") +
                self.receipt(0, 7, b"private purge", "timed_out"))
        partial = self.review_native(data)
        for stage, status in (("uninstall", "reported_pass"), ("remove", "failed"), ("purge", "incomplete")):
            totals = partial["native_by_operation"][stage]
            self.assertEqual((totals[status], totals["missing"], sum(totals.values())), (1, 47, 48))
        self.assertEqual(partial["receipts_compared"], 3)
        self.assertNotIn("private", json.dumps(partial))
        self.assertNotIn(pin(b"private remove"), json.dumps(partial))
        self.native_inventory()
        all_rows = b"".join(self.receipt(i, j, f"fixture {i} {j}".encode())
                            for i in range(16) for j in range(24))
        complete = self.review_native(all_rows)
        self.assertEqual(complete["receipts_compared"], 384)
        self.assertEqual(complete["native"]["reported_pass"], 384)
        self.assertFalse(complete["execution_verified"])
        self.assertEqual(complete["ivv"], "not_assessed")
        self.assertFalse(complete["release_acceptance"])

    def test_native_receipt_requires_the_original_candidate_and_result(self):
        self.native_inventory()
        original = b"raw fixture\r\n"
        for key, wrong in (
            ("schema", "unexpected"), ("source", "f" * 40), ("release", "v5.00.1"),
            ("qualification_sha256", "0" * 64), ("artifact_sha256", "e" * 64),
            ("package", self.doc["cells"][1]["package"]), ("platform", "other"),
            ("profile", self.doc["cells"][2]["profile"]), ("identity", "unintended_group"),
            ("stage", "purge"), ("extra", True), ("evidence_sha256", pin(original.rstrip())),
            ("checks", dict.fromkeys(isolation.CHECKS, "failed")),
        ):
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.review_native(self.receipt(0, 6, original, edits={key: wrong}))
        for rewrite in (lambda raw: b'{"stage":"uninstall",' + raw[1:],
                        lambda raw: raw.ljust(isolation.MAX_RECEIPT + 1), lambda raw: b"{}"):
            with self.assertRaises(ValueError):
                self.review_native(self.receipt(0, 6, original, rewrite=rewrite))
        data = self.receipt(0, 6, original)
        with self.assertRaises(ValueError):
            self.review(data)
        self.doc["schema"] = "syswarden.isolation.v1"
        with self.assertRaises(ValueError):
            self.review_native(data)

    def test_native_receipt_cannot_relabel_or_reuse_observation_bytes(self):
        self.native_inventory()
        data = self.receipt(0, 5, b"original")
        for tail in (data[:-1], data[:-1] + b"X", data + frame(b"extra")):
            with self.assertRaises(ValueError):
                self.review_native(tail)
        with mock.patch.object(isolation, "MAX_TOTAL", len(data) - 8):
            self.assertEqual(self.review_native(data)["receipts_compared"], 1)
        with mock.patch.object(isolation, "MAX_TOTAL", len(data) - 9), self.assertRaises(ValueError):
            self.review_native(data)
        with self.assertRaises(ValueError):
            self.review_native(data + self.receipt(0, 6, b"original", "failed"))
        self.native_inventory()
        with self.assertRaises(ValueError):
            self.review_native(self.receipt(0, 0, self.cross))
        self.native_inventory()
        with self.assertRaises(ValueError):
            self.review_native(attach(self.doc["cells"][0]["rows"][5], b"old format"))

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

    def test_gaps_preserve_individual_checks_and_removal_paths(self):
        rows = self.doc["cells"][0]["rows"]
        tail = b"".join(attach(rows[i], f"private {i}".encode()) for i in (0, 5, 6, 7, 14))
        rows[5]["checks"]["recovery"] = "skipped"
        rows[6]["checks"].update(identity="failed", recovery="timed_out")
        rows[7]["checks"]["expected_refusal"] = "unsupported"
        result = self.review(tail)
        gaps = result["cells"][0]["gaps"]
        self.assertEqual(len(gaps), 22)
        self.assertEqual(gaps[0], dict(identity="ordinary_user", stage="migration", status="missing", checks={}))
        self.assertEqual(gaps[4]["checks"], {"recovery": "skipped"})
        self.assertEqual(gaps[5], dict(identity="ordinary_user", stage="remove", status="failed",
                                       checks={"identity": "failed", "recovery": "timed_out"}))
        self.assertEqual(gaps[6]["checks"], {"expected_refusal": "unsupported"})
        self.assertFalse(any(g["stage"] == "remove" and g["identity"] == "unrelated_service" for g in gaps))
        self.assertEqual(sum(len(cell["gaps"]) for cell in result["cells"]), 382)
        self.assertNotIn("private", json.dumps(result))
        self.assertNotIn(rows[6]["record_sha256"], json.dumps(result))

    def test_review_binds_all_three_component_builds_to_approved_index(self):
        tools = isolation.TOOLS
        files = [builds.elf(name, static_apk=True) for name in tools]
        base = dict(schema="syswarden.isolation-builds.v1", index_sha256=pin(self.inventory),
                    executables=dict(zip(tools, map(pin, files), strict=True)))

        def compare(plan=base, bodies=files, trusted=None, **changes):
            raw = json.dumps(plan).encode()
            data = self.prefix + frame(self.inventory) + frame(raw) + b"".join(map(frame, bodies))

            def metadata(command, environment):
                self.assertEqual(command[:4], ["go", "version", "-m", "-json"])
                with open(command[4], "rb") as stream:
                    name = tools[files.index(stream.read())]
                values = builds.SETTINGS | {"-buildmode": "exe", "vcs.time": "2026-10-24T00:00:00Z"}
                info = dict(GoVersion="go1.26.12", Path="syswarden-core/cmd/" + name,
                            Main={"Path": "syswarden-core", "Version": "(devel)"},
                            Settings=[dict(Key=k, Value=v) for k, v in values.items()])
                if name == tools[-1]:
                    info.update(changes)
                return json.dumps(info).encode()

            with mock.patch.object(isolation.build, "_output", side_effect=metadata):
                return isolation.review(io.BytesIO(data), *self.pins, pin(self.inventory), trusted or pin(raw))

        result = compare()
        self.assertEqual(result["component_builds_compared"], 3)
        self.assertEqual(result["native"]["missing"], 384)
        self.assertFalse(result["execution_verified"] or result["release_acceptance"])
        self.assertNotIn("component_builds_compared", self.review())
        with mock.patch.object(isolation.os, "memfd_create", side_effect=AttributeError):
            with self.assertRaisesRegex(ValueError, "component build comparison failed"):
                compare()
        for invalid in (dict(trusted="f" * 64), dict(bodies=files[::-1]), dict(bodies=files[:-1]),
                        dict(plan=base | {"index_sha256": "a" * 64}), dict(plan=base | {"other": True}),
                        dict(Main={"Path": "syswarden-cli"}), dict(Path="syswarden-core/cmd/" + tools[0]),
                        dict(GoVersion="go1.26.11")):
            with self.assertRaises(ValueError):
                compare(**invalid)
        for key in ("vcs.time", "vcs.revision", "vcs.modified", "GOOS", "GOARCH", "-buildmode"):
            bad = builds.SETTINGS | {"-buildmode": "exe", "vcs.time": "2026-10-24T00:00:00Z", key: "invalid"}
            with self.assertRaises(ValueError):
                compare(Settings=[dict(Key=k, Value=v) for k, v in bad.items()])
        for body in (files[0], self.exe, b"invalid", builds.elf(tools[-1])):
            wrong = base | {"executables": base["executables"] | {tools[-1]: pin(body)}}
            with self.assertRaises(ValueError):
                compare(wrong, [*files[:-1], body])

    @staticmethod
    def expiry_streams(plan, approved):
        reports = []
        harness = pin(b"private response harness")
        for profile in ("permitted", "denied"):
            root = "TestPrivateExpiryFileControls"
            events = []

            def emit(action, **attrs):
                events.append(dict(Action=action, Package="syswarden-core/response", **attrs))

            emit("start")
            emit("run", Test=root)
            for name in ("authorized-before", "ordinary_user", "unrelated_service",
                         "unintended_group", "authorized-after"):
                if name == "ordinary_user":
                    msg = "    expiry_permissions_linux_amd64_test.go:80: SYSWARDEN_PRIVATE_EXPIRY_V1 "
                    emit("output", Test=root, Output=msg + plan[profile + "_run"] + " " + harness + "\n")
                emit("run", Test=root + "/" + name)
                emit("pass", Test=root + "/" + name)
            emit("pass", Test=root)
            emit("pass")
            reports.append(b"\n".join(json.dumps(item).encode() for item in events))
        return dict(schema="syswarden.expiry-files.v1", pair_sha256=approved, harness_sha256=harness), reports

    def test_expiry_roles_are_bracketed_by_authorized_reviews(self):
        result = self.pair(expiry={})
        self.assertNotIn("expiry_file_controls", self.pair())
        for profile in ("permitted", "denied"):
            self.assertEqual(result["expiry_file_controls"][profile], dict(
                identities=list(isolation.IDENTITIES), authorized_reviews=2, files_per_identity=4))
        self.assertEqual(result["native"]["missing"], 384)
        self.assertEqual(result["ivv"], "not_assessed")
        self.assertFalse(result["execution_verified"] or result["release_acceptance"])
        self.assertNotIn(pin(b"private response harness"), json.dumps(result))
        report = self.expiry_streams({name + "_run": pin(name.encode()) for name in isolation._LINKS},
                                     pin(b"pair"))[1][0]

        def check(data):
            with self.assertRaises(ValueError):
                isolation._expiry_events(data, pin(b"permitted"), pin(b"private response harness"))

        lines = report.splitlines()
        for i in range(len(lines)):
            check(b"\n".join(lines[:i] + lines[i + 1:]))
            check(b"\n".join(lines[:i] + [lines[i]] + lines[i:]))
            if i:
                check(b"\n".join(lines[:i - 1] + [lines[i], lines[i - 1]] + lines[i + 1:]))
        for old, new in ((b'"pass"', b'"skip"'), (b'"pass"', b'"fail"'),
                         (b'"pass"', b'"fail", "Action": "pass"'), (b'"output"', b'"capture"'),
                         (b"unrelated_service", b"ordinary_user"), (b"response", b"journal"),
                         (b"authorized-after", b"authorized-before")):
            check(report.replace(old, new, 1))

    @staticmethod
    def write_reports(*reports):
        upgraded = []
        for raw in reports:
            records = []
            for line in raw.splitlines():
                event = json.loads(line.replace(b"EXPIRY_V1", b"EXPIRY_V2"))
                records.append(event)
                role = event.get("Test", "").rsplit("/", 1)[-1]
                if event["Action"] == "run" and role in isolation.IDENTITIES:
                    msg = "    expiry_permissions_linux_amd64_test.go:221: SYSWARDEN_PRIVATE_EXPIRY_WRITE_V2 "
                    records.append(dict(event, Action="output", Output=msg + role + " 4\n"))
            upgraded.append(b"\n".join(json.dumps(item).encode() for item in records))
        return upgraded

    def test_expiry_write_controls_are_separate_from_native_results(self):
        plan = dict(schema="syswarden.expiry-files.v2")
        result = self.pair(expiry=plan, change_expiry=self.write_reports)
        earlier = self.pair(expiry={})
        for profile in ("permitted", "denied"):
            original = earlier["expiry_file_controls"][profile]
            self.assertNotIn("positive_writes", original)
            self.assertEqual(result["expiry_file_controls"][profile],
                             dict(original, positive_writes=12, write_opens_denied=12, parent_writes_denied=12))
        self.assertEqual(result["native"], earlier["native"])
        self.assertEqual(result["native"]["missing"], 384)
        self.assertFalse(result["execution_verified"] or result["release_acceptance"])
        with self.assertRaises(ValueError):
            self.pair(expiry=plan)
        with self.assertRaises(ValueError):
            self.pair(expiry={}, change_expiry=self.write_reports)
        with self.assertRaises(ValueError):
            self.pair(expiry=plan, change_expiry=lambda a, b: (self.write_reports(a)[0], b))

    def test_expiry_write_markers_require_their_own_role_and_four_files(self):
        def modify(a, b):
            first, second = self.write_reports(a, b)
            lines = second.splitlines()
            index = next(i for i, line in enumerate(lines) if b"WRITE_V2 ordinary_user" in line)
            lines[index:index + 1] = mutation(lines[index])
            return first, b"\n".join(lines)

        for mutation in (lambda line: [], lambda line: [line, line],
                         lambda line: [line.replace(b"ordinary_user 4", b"ordinary_user 3")],
                         lambda line: [line.replace(b"ordinary_user 4", b"unrelated_service 4")],
                         lambda line: [line.replace(b"/ordinary_user", b"/unrelated_service")],
                         lambda line: [line.replace(b"WRITE_V2", b"WRITE_V1")],
                         lambda line: [line.replace(b'"output"', b'"write"')]):
            with self.assertRaises(ValueError):
                self.pair(expiry=dict(schema="syswarden.expiry-files.v2"), change_expiry=modify)

    def test_expiry_captures_require_the_exact_guest_pair_and_response_harness(self):
        for changes in (dict(pair_sha256=pin(b"other pair")), dict(harness_sha256=pin(b"other harness")),
                        dict(harness_sha256=pin(b"test harness")), dict(schema="other"), dict(extra=True),
                        dict(permitted_sha256=pin(b"changed")), dict(denied_sha256=pin(b"other"))):
            with self.assertRaises(ValueError):
                self.pair(expiry=changes)
        for change in (lambda a, b: (a, a), lambda a, b: (b, a), lambda a, b: (a, b[:-1]),
                       lambda a, b: (a.replace(pin(b"permitted").encode(), pin(b"denied").encode()), b),
                       lambda a, b: (a, b.replace(pin(b"private response harness").encode(), b"d" * 64))):
            with self.assertRaises(ValueError):
                self.pair(expiry={}, change_expiry=change)
        with self.assertRaises(ValueError):
            self.pair(expiry={}, approval="d" * 64)
        with self.assertRaises(ValueError):
            self.pair(expiry={}, change_expiry=lambda a, b: (a, b + b" " * isolation._MAX_EXPIRY))

    def pair_inputs(self, tools, change=None):
        harness = pin(b"test harness")
        runs = {profile: pin(profile.encode()) for profile in isolation._LINKS}

        def captured(profile, gate):
            root = gate.ROOT_TEST
            fields = [runs[profile], harness] + (tools if gate == isolation.executable else [])
            lines = []
            children = {}
            names = gate.required_tests()
            for name in sorted(names - {root}):
                parent = name.rpartition("/")[0]
                while parent not in names:
                    parent = parent.rpartition("/")[0]
                children.setdefault(parent, []).append(name)

            def emit(action, **attrs):
                lines.append(json.dumps(dict(Action=action, Package=gate.PACKAGE, **attrs)).encode())

            def child(name):
                emit("run", Test=name)
                if name in (root + "/endpoint-hardlink", root + "/endpoint-owner-hardlink"):
                    text = "unprivileged_linux_test.go:159: " + isolation._LINKS[profile]
                    emit("output", Test=name, Output="    " + text + "\n")
                for nested in children.get(name, []):
                    child(nested)
                emit("pass", Test=name)

            emit("start")
            emit("run", Test=root)
            if gate is isolation.executable:
                for name in ("verified-binary", "verified-bootstrap", "verified-launcher"):
                    children[root].remove(root + "/" + name)
                    child(root + "/" + name)
            text = "isolation_capture_linux_test.go:51: SYSWARDEN_PRIVATE_CAPTURE_V1 " + " ".join(fields)
            emit("output", Test=root, Output="    " + text + "\n")
            first = root + ("/launch-configuration" if gate == isolation.cross else "/executable-snapshot")
            children[root].remove(first)
            child(first)
            for name in children[root]:
                child(name)
            emit("pass", Test=root)
            emit("pass")
            return b"\n".join(lines)

        reports = [captured(profile, gate) for profile in isolation._LINKS
                   for gate in (isolation.cross, isolation.executable)]
        if change:
            change(reports)
        prefix = frame(self.raw) + frame(reports[0]) + frame(reports[1])
        plan = dict(schema="syswarden.isolation-pair.v1", harness_sha256=harness,
                    permitted_run=runs["permitted"], denied_run=runs["denied"],
                    denied_cross_sha256=pin(reports[2]), denied_executable_sha256=pin(reports[3]))
        return prefix, plan, frame(reports[2]) + frame(reports[3])

    def pair(self, change=None, trusted=None, expiry=None, change_expiry=None, approval=None, **edits):
        tools = [pin(name.encode()) for name in isolation.TOOLS]
        prefix, plan, denied = self.pair_inputs(tools, change)
        index = json.dumps(isolation.template(io.BytesIO(prefix), *self.pins)).encode()
        builds_pin = pin(b"builds")
        plan["builds_sha256"] = builds_pin
        raw = json.dumps(plan | edits).encode()
        data = prefix + frame(index) + frame(raw) + denied
        if expiry is not None:
            base, reports = self.expiry_streams(plan, pin(raw))
            if change_expiry:
                reports = change_expiry(*reports)
            base.update(permitted_sha256=pin(reports[0]), denied_sha256=pin(reports[1]))
            evidence = json.dumps(base | expiry).encode()
            data += frame(evidence) + frame(reports[0]) + frame(reports[1])
            approval = approval or pin(evidence)
        with mock.patch.object(isolation, "_compare_builds", return_value=tools):
            return isolation.review(io.BytesIO(data), *self.pins, pin(index), builds_pin, trusted or pin(raw), approval)

    def test_pair_requires_both_observed_link_outcomes_in_both_subtests(self):
        result = self.pair()
        self.assertEqual(result["paired_components"], {
            "permitted": {"cross": 152, "executable": 296}, "denied": {"cross": 152, "executable": 296}})
        self.assertEqual(result["native"]["missing"], 384)
        self.assertFalse(result["execution_verified"] or result["release_acceptance"])
        self.assertNotIn(pin(b"denied"), json.dumps(result))
        for index in (0, 2):
            def change(reports, index=index):
                lines = reports[index].splitlines()
                positions = [i for i, line in enumerate(lines) if b"cross-UID link," in line]
                self.assertEqual(len(positions), 2)
                lines[positions[target]:positions[target] + 1] = replace(lines[positions[target]])
                reports[index] = b"\n".join(lines)
            for target in (0, 1):
                for replace in (lambda line: [], lambda line: [line, line],
                                lambda line: [line.replace(b"kernel ", b"unexpected kernel ")]):
                    with self.assertRaises(ValueError):
                        self.pair(change)

    def test_pair_refuses_replayed_guests_and_unbound_images(self):
        for edits in (dict(trusted=pin(b"wrong")), dict(builds_sha256=pin(b"other")),
                      dict(denied_run=pin(b"permitted")), dict(permitted_run="0" * 64),
                      dict(harness_sha256=pin(b"wrong")), dict(unknown=True),
                      dict(denied_cross_sha256="a" * 64), dict(denied_executable_sha256="f" * 64)):
            with self.assertRaises(ValueError):
                self.pair(**edits)
        for i in range(4):
            def change(reports, i=i):
                lines = reports[i].splitlines()
                pos, = [j for j, line in enumerate(lines) if b"SYSWARDEN_PRIVATE_CAPTURE" in line]
                lines[pos:pos + 1] = replace(lines[pos])
                reports[i] = b"\n".join(lines)
            for replace in (lambda line: [], lambda line: [line, line],
                            lambda line: [line.replace(pin(b"test harness").encode(), b"b" * 64)]):
                with self.assertRaises(ValueError):
                    self.pair(change)
            if i % 2:
                for tool in isolation.TOOLS:
                    replace = lambda line: [line.replace(pin(tool.encode()).encode(), b"c" * 64)]
                    with self.assertRaises(ValueError):
                        self.pair(change)

    def test_pair_requires_ordered_fixture_capture_inside_running_suite(self):
        for index in range(4):
            def reorder(reports, index=index):
                lines = reports[index].splitlines()
                if early_pass:
                    lines.insert(2, lines.pop(-2))
                else:
                    pos, = [j for j, line in enumerate(lines) if b"SYSWARDEN_PRIVATE_CAPTURE" in line]
                    lines.insert(2 if index % 2 else -2, lines.pop(pos))
                reports[index] = b"\n".join(lines)
            for early_pass in (True, False):
                with self.assertRaises(ValueError):
                    self.pair(reorder)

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
