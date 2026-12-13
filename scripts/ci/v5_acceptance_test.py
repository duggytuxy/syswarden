"""Synthetic tests for the WP01 comparison rules, independent of release IVV."""

from __future__ import annotations

import json
import unittest

try:
    from scripts.ci import v5_acceptance as wp
except ModuleNotFoundError:
    import v5_acceptance as wp


def campaigns():
    def side():
        return {
            name: [200 if name == wp.THROUGHPUT else min(5, limit)] * wp.samples_per_pair(name)
            for name, limit in wp.LIMITS.items()
        }

    return [{"baseline": side(), "candidate": side()} for _ in range(3)]


def set_metric(pairs, name, before, after):
    for pair, old, new in zip(pairs, before, after, strict=True):
        pair["baseline"][name] = [old] * wp.samples_per_pair(name)
        pair["candidate"][name] = [new] * wp.samples_per_pair(name)


def evaluate(pairs):
    return wp.preview(json.dumps(pairs).encode())


class AcceptanceTests(unittest.TestCase):
    def test_documented_contract(self):
        cells = wp.check_contract()
        self.assertEqual(len(cells), 16)
        self.assertEqual({cell["platform"] for cell in cells}, {"linux/amd64"})
        for identity in ("syswarden-base", "syswarden"):
            self.assertEqual({cell["profile"] for cell in cells if cell["package"] == identity}, {
                "DEB-13", "DEB-U2404", "DEB-U2604", "RPM-F44",
                "RPM-A9", "RPM-A10", "APK-322", "APK-324",
            })
        self.assertEqual(evaluate(campaigns()), {})

    def test_table_drift(self):
        doc = "## Limits\n| Metric |\n| --- |\n| 10 |\n## Next\n| 20 |"
        wp.check_table(doc, "## Limits", "| Metric |", ["| 10 |"])
        for old, new in (("10", "20"), ("Metric", "Unit"), ("---", "X"),
                         ("| 10", "\n| 10"), ("## Next", "## Limits")):
            with self.subTest(old=old), self.assertRaises(ValueError):
                wp.check_table(doc.replace(old, new), "## Limits", "| Metric |", ["| 10 |"])

    def test_strict_ten_percent_in_both_directions(self):
        pairs = campaigns()
        cpu = "loaded_cpu_percent"
        set_metric(pairs, cpu, [1.0] * 3, [1.1] * 3)
        set_metric(pairs, wp.THROUGHPUT, [200] * 3, [180] * 3)
        self.assertEqual(evaluate(pairs), {})
        set_metric(pairs, cpu, [10] * 3, [11.000001] * 3)
        set_metric(pairs, wp.THROUGHPUT, [200] * 3, [179.999999] * 3)
        self.assertEqual(evaluate(pairs), {
            cpu: ["stable regression"], wp.THROUGHPUT: ["stable regression"],
        })

    def test_campaign_majority_and_pooled_change_are_both_required(self):
        pairs = campaigns()
        name = "startup_milliseconds"
        # Only one adverse campaign, but a large pooled change.
        set_metric(pairs, name, [10, 20, 80], [10, 60, 80])
        self.assertEqual(evaluate(pairs), {})
        # Two adverse campaigns, but an unchanged pooled median.
        set_metric(pairs, name, [10, 20, 80], [15, 20, 100])
        self.assertEqual(evaluate(pairs), {})
        set_metric(pairs, name, [10, 20, 80], [15, 30, 80])
        self.assertEqual(evaluate(pairs), {name: ["stable regression"]})

    def test_zero_comparator(self):
        pairs = campaigns()
        name = "disk_io_bytes_per_event"
        set_metric(pairs, name, [0] * 3, [0] * 3)
        self.assertEqual(evaluate(pairs), {})
        set_metric(pairs, name, [0] * 3, [1] * 3)
        self.assertEqual(evaluate(pairs), {name: ["stable regression"]})

    def test_latency_exception_and_nearest_rank(self):
        pairs = campaigns()
        set_metric(pairs, wp.LATENCY, [1] * 3, [10] * 3)
        tail = pairs[-1]["candidate"][wp.LATENCY]
        tail[-2:] = [20, 21]
        self.assertEqual(evaluate(pairs), {})
        tail[-2] = 21
        self.assertEqual(evaluate(pairs), {wp.LATENCY: ["p95 above ceiling"]})
        set_metric(pairs, wp.LATENCY, [1] * 3, [11] * 3)
        self.assertEqual(evaluate(pairs), {wp.LATENCY: ["median above ceiling"]})

    def test_absolute_limits_also_apply_to_slow_comparators(self):
        pairs = campaigns()
        name = "install_milliseconds"
        set_metric(pairs, name, [130000] * 3, [120000, 120000, 120001])
        set_metric(pairs, wp.THROUGHPUT, [90] * 3, [99] * 3)
        self.assertEqual(evaluate(pairs), {
            name: ["p95 above ceiling"], wp.THROUGHPUT: ["median below floor"],
        })

    def test_shape_and_inventory(self):
        for side in ("candidate", "baseline"):
            for change in ("missing", "extra", "long", "short"):
                pairs = campaigns()
                metrics = pairs[-1][side]
                if change == "missing":
                    del metrics["rss_bytes"]
                elif change == "extra":
                    metrics["unknown"] = [1]
                elif change == "long":
                    metrics["binary_bytes"].append(2)
                else:
                    metrics[wp.THROUGHPUT].pop()
                with self.subTest(side=side, change=change), self.assertRaises(ValueError):
                    evaluate(pairs)
        for malformed in (campaigns()[:2], campaigns() * 2, [{}] * 3, [None] * 3):
            with self.assertRaises(ValueError):
                evaluate(malformed)

    def test_reject_invalid_values(self):
        for value in (True, False, None, "5", 0, -1, 1.25, float("nan"), float("inf"), [], {}):
            pairs = campaigns()
            pairs[0]["candidate"]["rss_bytes"][0] = value
            with self.subTest(value=value), self.assertRaises(ValueError):
                evaluate(pairs)

    def test_bounded_input(self):
        data = json.dumps(campaigns()).encode()
        for bad in (data.replace(b'"baseline":', b'"baseline": {}, "baseline":', 1),
                    data.replace(b"[5,", b"[1e400,", 1),
                    data.replace(b"[5,", b"[1.2345678,", 1),
                    data + b" " * 65536, b"\xff", data + b"{}"):
            with self.assertRaises(ValueError):
                wp.preview(bad)


if __name__ == "__main__":
    unittest.main()
