"""Exercise stable channel serialization, validity and continuity offline."""

from __future__ import annotations

from dataclasses import replace
import json
import unittest

if __package__:
    from . import v5_origin_channel as channel
else:
    import v5_origin_channel as channel


FIRST = channel.Channel("v5.00.9", "a" * 40, "b" * 64, 1, 100, 200)
RENEWAL = replace(FIRST, sequence=2, issued_at=201, expires_at=300)
NEXT = replace(RENEWAL, release="v5.00.10", commit="c" * 40, inventory_sha256="d" * 64)


class OriginChannelTests(unittest.TestCase):
    def test_exact_bytes_and_bounds(self):
        expected = (
            b'{"channel":"stable","commit":"' + b"a" * 40 + b'","expires_at":200,'
            b'"inventory_sha256":"' + b"b" * 64 + b'","issued_at":100,"release":"v5.00.9",'
            b'"schema":"syswarden-origin-channel/v1","sequence":1}'
        )
        self.assertEqual(channel.canonical(FIRST), expected)
        self.assertEqual(channel.decode(expected), FIRST)
        maximum = replace(FIRST, release="v5.99.2147483647", sequence=2**63 - 1,
                          issued_at=253402300799 - 86400, expires_at=253402300799)
        self.assertEqual(channel.decode(channel.canonical(maximum)), maximum)
        channel.check_transition(maximum, maximum, maximum.expires_at - 1)

    def test_malformed_or_alternate_bytes(self):
        raw = channel.canonical(FIRST)
        for data in (
            None, bytearray(raw), raw.decode(), b"", b"\xff", b"[]", b"{}", raw.ljust(4097),
            b"[" * 2000 + b"]" * 2000, raw + b"\n", raw + raw, raw.replace(b":", b": "),
            b'{"channel":"stable",' + raw[1:], raw.replace(b'"sequence":1', b'"sequence":NaN'),
            raw.replace(b'"stable"', b'"preview"'), raw.replace(b'/v1"', b'/v2"'),
            raw.replace(b"stable", br"\u0073table"), raw.replace(b',"sequence":1', b""),
            raw.replace(b',"sequence":1', b',"release_acceptance":true,"sequence":1'),
            b'{"sequence":1,' + raw[1:].replace(b',"sequence":1', b""),
        ):
            with self.subTest(data_type=type(data), prefix=str(data)[:64]), self.assertRaises(ValueError):
                channel.decode(data)

    def test_field_validation_applies_to_both_directions(self):
        for field, values in (
            ("release", (None, "v4.00.9", "v5.0.9", "v5.00.09", "v5.00.2147483648", "v5.00.9-rc1")),
            ("commit", (None, "0" * 40, "a" * 39, "A" * 40, "g" * 40, "a" * 41)),
            ("inventory_sha256", (None, "0" * 64, "b" * 63, "B" * 64, "g" * 64, "b" * 65)),
            ("sequence", (True, 1.0, "1", 0, -1, 2**63)),
            ("issued_at", (True, 100.0, 0, 200, 201)),
            ("expires_at", (True, 200.0, 100, 99, 100 + 86401)),
        ):
            for value in values:
                with self.subTest(field=field, value=value):
                    with self.assertRaises(ValueError):
                        channel.canonical(replace(FIRST, **{field: value}))
                    doc = json.loads(channel.canonical(FIRST))
                    doc[field] = value
                    with self.assertRaises(ValueError):
                        channel.decode(json.dumps(doc, sort_keys=True, separators=(",", ":")).encode())
        with self.assertRaises(ValueError):
            channel.canonical(replace(FIRST, issued_at=253402300799, expires_at=253402300800))

    def test_first_adoption_and_replay_require_a_live_record(self):
        for previous in (None, FIRST):
            for now in (100, 199):
                channel.check_transition(previous, FIRST, now)
            for now in (99, 200, 101.0, "100", None):
                with self.subTest(now=now), self.assertRaises(ValueError):
                    channel.check_transition(previous, FIRST, now)
        with self.assertRaises(ValueError):
            channel.check_transition(None, replace(FIRST, issued_at=1), True)
        with self.assertRaises(ValueError):
            channel.check_transition(None, NEXT, 201)

    def test_renewal_and_numeric_upgrade_after_expiry(self):
        channel.check_transition(FIRST, RENEWAL, 201)
        channel.check_transition(FIRST, NEXT, 201)
        channel.check_transition(FIRST, replace(NEXT, release="v5.01.0"), 201)
        with self.assertRaises(ValueError):
            channel.check_transition(replace(FIRST, release="v5.00.10"), replace(NEXT, release="v5.00.9"), 201)

    def test_reject_sequence_issuance_and_binding_changes(self):
        for candidate in (
            replace(FIRST, expires_at=201), replace(RENEWAL, sequence=1), replace(NEXT, sequence=3),
            replace(NEXT, issued_at=100), replace(RENEWAL, issued_at=99),
            replace(RENEWAL, commit=NEXT.commit), replace(RENEWAL, inventory_sha256=NEXT.inventory_sha256),
            replace(NEXT, commit=FIRST.commit), replace(NEXT, inventory_sha256=FIRST.inventory_sha256),
        ):
            with self.subTest(candidate=candidate), self.assertRaises(ValueError):
                channel.check_transition(FIRST, candidate, candidate.issued_at)

    def test_validate_both_records_before_equality(self):
        for invalid in (False, replace(FIRST, sequence=True), replace(FIRST, expires_at=200.0)):
            with self.subTest(invalid=invalid):
                with self.assertRaises(ValueError):
                    channel.check_transition(invalid, FIRST, 100)
                with self.assertRaises(ValueError):
                    channel.check_transition(FIRST, invalid, 100)

    def test_retention_replays_only_the_live_head_and_collapses_renewals(self):
        latest = replace(NEXT, sequence=3, issued_at=301, expires_at=400)
        history = [FIRST, RENEWAL]
        self.assertEqual(channel.retained(history, latest, 301), [RENEWAL, latest])
        self.assertEqual(channel.retained([*history, latest], latest, 301), [RENEWAL, latest])
        for records in ([], [RENEWAL], [FIRST], [FIRST, FIRST, RENEWAL], history[::-1],
                        [FIRST, replace(RENEWAL, commit="e" * 40)]):
            with self.subTest(records=records), self.assertRaises(ValueError):
                channel.retained(records, latest, 301)
        with self.assertRaises(ValueError):
            channel.retained([*history, latest], latest, 400)

    def test_retention_rejects_nonadjacent_reuse_and_excess_history(self):
        history = [replace(FIRST, release=f"v5.00.{index}", sequence=index + 1,
                           issued_at=100 + index, commit=f"{index + 1:040x}",
                           inventory_sha256=f"{index + 1:064x}") for index in range(channel.MAX_RELEASES + 1)]
        self.assertEqual(channel.retained(history[:-2], history[-2], 150), history[:-1])
        for current in (history[-1], replace(history[2], commit=history[0].commit),
                        replace(history[2], inventory_sha256=history[0].inventory_sha256)):
            with self.subTest(current=current), self.assertRaises(ValueError):
                channel.retained(history[:current.sequence - 1], current, 150)
        renewals = [replace(FIRST, sequence=index + 1, issued_at=100 + index)
                    for index in range(channel.MAX_CHECKPOINTS + 1)]
        self.assertEqual(channel.retained(renewals[:-2], renewals[-2], 190), [renewals[-2]])
        self.assertEqual(channel.retained(renewals[:-1], renewals[-2], 190), [renewals[-2]])
        with self.assertRaises(ValueError):
            channel.retained(renewals[:-1], renewals[-1], 190)
        with self.assertRaises(ValueError):
            channel.retained(renewals, renewals[-1], 190)


if __name__ == "__main__":
    unittest.main()
