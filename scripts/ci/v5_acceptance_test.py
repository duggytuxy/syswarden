"""Synthetic tests for the WP01 comparison rules, independent of release IVV."""

from __future__ import annotations

import hashlib
import io
import json
import subprocess
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest import mock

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


class RepositoryScopeTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.git("init", "--quiet", "--object-format=sha1")
        for path in ["build_packages.sh", "scripts/ci/package_variant_metadata.sh",
                     "docs/releases/v4.10.0/RELEASE_IVV.json", "docs/newline\nname"]:
            target = self.root / path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(b"fixture")
        self.clean = self.snapshot()

    def git(self, *args):
        return subprocess.check_output(
            ["git", "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
             *args], cwd=self.root, timeout=10,
            env={"PATH": "/usr/bin:/bin", "GIT_CONFIG_GLOBAL": "/dev/null",
                 "GIT_CONFIG_NOSYSTEM": "1", "LC_ALL": "C"},
        ).decode("ascii").strip()

    def snapshot(self):
        self.git("add", "--all")
        return self.git("commit-tree", self.git("write-tree"), "-m", "Synthetic scope check")

    def test_tracks_the_commit_instead_of_local_or_archived_visibility(self):
        target = self.root / "extensions/rhel-image/example"
        target.parent.mkdir(parents=True)
        target.write_bytes(b"fixture")
        (self.root / ".gitattributes").write_bytes(b"extensions export-ignore\n")
        retired = self.snapshot()
        archive = subprocess.check_output(
            ["git", "--no-replace-objects", "archive", retired], cwd=self.root, timeout=10,
            env={"PATH": "/usr/bin:/bin", "GIT_CONFIG_GLOBAL": "/dev/null",
                 "GIT_CONFIG_NOSYSTEM": "1", "LC_ALL": "C"},
        )
        with tarfile.open(fileobj=io.BytesIO(archive)) as bundle:
            self.assertIn("build_packages.sh", bundle.getnames())
            self.assertNotIn("extensions/rhel-image/example", bundle.getnames())
        wp.check_source_commit(self.root, self.clean)
        target.unlink()
        self.git("add", "--all")
        self.git("replace", retired, self.clean)
        with self.assertRaisesRegex(ValueError, "retired extension"):
            wp.check_source_commit(self.root, retired)

    def test_all_extension_paths_and_dedicated_helpers_are_excluded(self):
        for name in ["extensions/rhel-package-owned/stage.py", "Extensions/other",
                     "scripts/ci/package_rhel_image_rpm.sh", "other/stage-syswarden-rhel-image.sh",
                     "src/init/systemd/90-syswarden-rhel-image.preset",
                     "moved/rhel-image/stage.sh", "moved/rhel-package-owned/tests/test.py"]:
            with self.subTest(path=name):
                path = self.root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(b"fixture")
                with self.assertRaisesRegex(ValueError, "retired extension"):
                    wp.check_source_commit(self.root, self.snapshot())
                path.unlink()

    def test_known_extension_blobs_cannot_be_renamed(self):
        target = self.root / "other-name"
        target.write_bytes(b"dedicated staging script")
        commit = self.snapshot()
        blob = self.git("rev-parse", f"{commit}:other-name").encode("ascii")
        with mock.patch.object(wp, "RETIRED_BLOBS", {blob}):
            wp.check_source_commit(self.root, self.clean)
            with self.assertRaisesRegex(ValueError, "retired extension"):
                wp.check_source_commit(self.root, commit)

    def test_symlink_and_gitlink_do_not_hide_extensions(self):
        path = self.root / "extensions"
        path.symlink_to("elsewhere")
        with self.assertRaisesRegex(ValueError, "retired extension"):
            wp.check_source_commit(self.root, self.snapshot())
        path.unlink()
        self.git("update-index", "--add", "--cacheinfo", f"160000,{self.clean},extensions")
        retired = self.git("commit-tree", self.git("write-tree"), "-m", "Gitlink")
        with self.assertRaisesRegex(ValueError, "retired extension"):
            wp.check_source_commit(self.root, retired)

    def test_package_builders_check_the_exact_commit_for_every_version(self):
        repo = Path(__file__).resolve().parents[2]
        for builder, source, sha, end, indent in [
            ("build_packages.sh", '"${SOURCE_ROOT}/scripts/ci/v5_acceptance.py"',
             "SOURCE_COMMIT", "syswarden_select_local_package_variant", ""),
            (".github/workflows/package.yml", "scripts/ci/v5_acceptance.py",
             "SOURCE_COMMIT_SHA", 'echo "RELEASE_TAG=', "          "),
        ]:
            with self.subTest(builder=builder):
                script = (repo / builder).read_text(encoding="utf-8")
                check = f'python3 -B {source} --source-commit "${{{sha}}}"'
                self.assertEqual(script.count(check), 1)
                self.assertIn(indent + check, script.splitlines())
                timestamp = f'log -1 --format=%ct "${{{sha}}}"'
                self.assertLess(script.index(f"{sha}="), script.index(timestamp))
                self.assertLess(script.index(timestamp), script.index(check))
                self.assertLess(script.index(check), script.index(end))
                prefix = script[:script.index(check)]
                if sha.endswith("_SHA"):
                    self.assertIn('rev-parse --verify "${GITHUB_SHA}^{commit}"', prefix)
                    self.assertIn('!= "${SOURCE_COMMIT_SHA}"', prefix)
                    self.assertTrue(prefix.endswith("\n          fi\n" + indent))
                else:
                    self.assertTrue(prefix.endswith('VERSION="${SOURCE_TAG#v}"\n'))

    def test_exact_commit_and_standard_builder_are_required(self):
        for bad in ["HEAD", self.clean[:12], self.clean + "^", self.git("write-tree")]:
            with self.subTest(commit=bad), self.assertRaises(ValueError):
                wp.check_source_commit(self.root, bad)
        builder = self.root / "build_packages.sh"
        builder.unlink()
        builder.symlink_to("unverified")
        with self.assertRaisesRegex(ValueError, "standard package sources"):
            wp.check_source_commit(self.root, self.snapshot())


class PackagePathTests(unittest.TestCase):
    def test_only_immutable_standard_package_paths(self):
        for release in ("v5.00.0", "v5.00.1", "v5.12.2147483647"):
            plan = wp.package_paths(release)
            self.assertIs(plan["preview_only"], True)
            self.assertIs(plan["release_acceptance"], False)
            root = f"https://syswarden.io/prod/linux/releases/{release}/"
            version = release[1:]
            self.assertEqual(plan["packages"], [
                {"package": name, "format": family, "url": root + filename}
                for name in ("syswarden", "syswarden-base")
                for family, filename in (
                    ("deb", f"{name}_{version}_amd64.deb"),
                    ("rpm", f"{name}-{version}-1.x86_64.rpm"),
                    ("apk", f"{name}_{version}_x86_64.apk"),
                )
            ])
        for value in ("latest", "v4.10.4", "v5.0.0", "v5.00.00", "v5.00.0/../", "v5.00.2147483648"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                wp.package_paths(value)

    def test_documented_package_paths_match_the_offline_plan(self):
        packages = wp.package_paths("v5.00.0")["packages"]
        rows = [f'| {item["package"]} | {item["format"]} | `{item["url"].rsplit("/", 1)[1]}` |'
                for item in packages]
        wp.check_table((wp.DOCS / "NATIVE_PACKAGE_IDENTITIES.md").read_text(encoding="utf-8"),
                       "## Planned package paths", "| Identity | Format | Filename |", rows)


class AdmissionTests(unittest.TestCase):
    baseline, candidate = "a" * 40, "b" * 40

    @classmethod
    def setUpClass(cls):
        pairs = campaigns()
        quantum = {name: 0.001 for name in wp.LIMITS}
        quantum.update(binary_bytes=0, package_bytes=0, rss_bytes=1)
        quanta = [{"baseline": quantum, "candidate": quantum} for _ in pairs]
        rows = [json.dumps({"campaigns": pairs, "quanta": quanta}).encode() + b"\n"]
        for campaign in range(1, 4):
            order = (("baseline", cls.baseline), ("candidate", cls.candidate))
            for side, source in order if campaign % 2 else reversed(order):
                for iteration in range(1, 11):
                    tag = {"sample": f"{campaign}:{side}:{iteration}", "source": source}
                    ids = [f"{len(rows) * 1000 + seq:032x}" for seq in range(1000)]
                    rows.append(json.dumps(dict(tag, emitted=ids)).encode() + b"\n")
                    rows.append(json.dumps(dict(tag, admitted=ids[::-1], elapsed_ns=5_000_000_000,
                                                cpu_ns=250_000_000, io_bytes=5000)).encode() + b"\n")
        cls.rows = rows

    def review(self, rows, pin=None):
        data = b"".join(rows)
        return wp.waap_preview(io.BytesIO(data), self.baseline, self.candidate,
                               pin or hashlib.sha256(data).hexdigest())

    def test_exact_emissions_and_admissions_across_all_pairs(self):
        result = self.review(self.rows)
        self.assertEqual(result["waap"]["events_compared"], 60000)
        self.assertEqual(result["counter_review"], {})
        self.assertFalse(result["release_acceptance"])
        self.assertNotIn(json.loads(self.rows[1])["emitted"][0], json.dumps(result))
        for index, key in ((1, "emitted"), (2, "admitted")):
            row = json.loads(self.rows[index])
            row[key][0] = row[key][1]
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "distinct event"):
                self.review(self.rows[:index] + [json.dumps(row).encode() + b"\n"] + self.rows[index + 1:])
        for index, key in ((2, "admitted"), (3, "emitted")):
            row = json.loads(self.rows[index])
            row[key][0] = "f" * 32 if index == 2 else json.loads(self.rows[1])[key][0]
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "differ|reused"):
                self.review(self.rows[:index] + [json.dumps(row).encode() + b"\n"] + self.rows[index + 1:])

    def test_counter_agreement_and_unrounded_thresholds(self):
        for name, value in (("elapsed_ns", 0), ("elapsed_ns", 5000000100),
                            ("cpu_ns", True), ("cpu_ns", 1.5), ("cpu_ns", 1),
                            ("io_bytes", 5001), ("io_bytes", -1), ("io_bytes", 2 ** 63)):
            rows = self.rows.copy()
            rows[2] = json.dumps(dict(json.loads(rows[2]), **{name: value})).encode() + b"\n"
            with self.subTest(field=name, value=value), self.assertRaisesRegex(ValueError, "load measurement"):
                self.review(rows)
        rows = self.rows.copy()
        summary = json.loads(rows[0])
        for pair in summary["campaigns"]:
            pair["candidate"]["loaded_cpu_percent"] = [5.5] * 10
        rows[0] = json.dumps(summary).encode() + b"\n"
        for index in range(2, len(rows), 2):
            row = json.loads(rows[index])
            if row["source"] == self.candidate:
                rows[index] = json.dumps(dict(row, cpu_ns=275000001)).encode() + b"\n"
        result = self.review(rows)
        self.assertNotIn("loaded_cpu_percent", result["requires_review"])
        self.assertEqual(result["counter_review"]["loaded_cpu_percent"], ["stable regression"])

    def test_raw_resolution_can_cross_a_rounded_boundary(self):
        rows = self.rows.copy()
        summary = json.loads(rows[0])
        for pair in summary["campaigns"]:
            for side, value in (("baseline", 5.001), ("candidate", 5.499)):
                pair[side]["loaded_cpu_percent"] = [value] * 10
                pair[side]["idle_cpu_percent"] = [4] * 10
                pair[side]["rss_bytes"] = [50000] * 10
        rows[0] = json.dumps(summary).encode() + b"\n"
        self.assertEqual(wp.precision_preview(rows[0])["repeat_for_precision"], {})
        for index in range(2, len(rows), 2):
            row = json.loads(rows[index])
            row["cpu_ns"] = 250049980 if row["source"] == self.baseline else 274950020
            rows[index] = json.dumps(row).encode() + b"\n"
        result = self.review(rows)
        self.assertEqual(result["counter_review"], {})
        self.assertEqual(result["repeat_for_precision"], {"loaded_cpu_percent": ["stable regression"]})

    def test_admission_order_scope_and_framing(self):
        first = self.rows[1]
        for record in (first.replace(b"1:baseline:1", b"2:baseline:1"),
                       first.replace(self.baseline.encode(), self.candidate.encode()),
                       first.replace(b'{"sample"', b'{"sample":"duplicate","sample"'),
                       first.replace(b'"emitted"', b'"admitted"'), b" " * 65536 + b"\n", b"\xff\n"):
            with self.assertRaises(ValueError):
                self.review([self.rows[0], record] + self.rows[2:])
        with self.assertRaises(ValueError):
            self.review(self.rows, "f" * 64)
        for rows in (self.rows[:-1], self.rows + [b"\n"], self.rows[:-1] + [self.rows[-1].rstrip()]):
            with self.assertRaises(ValueError):
                self.review(rows)
        with self.assertRaises(ValueError):
            wp.waap_preview(io.BytesIO(), self.baseline, self.baseline, "a" * 64)


class PrecisionTests(unittest.TestCase):
    def setUp(self):
        self.pairs = campaigns()
        for pair in self.pairs:
            for metrics in pair.values():
                metrics["idle_cpu_percent"] = [2] * 10
                metrics["rss_bytes"] = [1024] * 10
        quantum = {name: 0.001 for name in wp.LIMITS}
        quantum.update(binary_bytes=0, package_bytes=0, rss_bytes=1)
        self.quanta = [{"baseline": dict(quantum), "candidate": dict(quantum)} for _ in self.pairs]

    def raw(self):
        return json.dumps({"campaigns": self.pairs, "quanta": self.quanta}).encode()

    def test_exact_boundary_and_opposite_directions(self):
        name = "loaded_cpu_percent"
        set_metric(self.pairs, name, [10] * 3, [11] * 3)
        set_metric(self.pairs, wp.THROUGHPUT, [200] * 3, [180] * 3)
        report = wp.precision_preview(self.raw())
        self.assertEqual(report["requires_review"], {})
        self.assertEqual(report["repeat_for_precision"], {
            name: ["stable regression"], wp.THROUGHPUT: ["stable regression"]})
        self.assertEqual(report["metrics"][wp.THROUGHPUT]["median_delta"], "-20")
        set_metric(self.pairs, name, [10] * 3, [12] * 3)
        set_metric(self.pairs, wp.THROUGHPUT, [200] * 3, [80] * 3)
        report = wp.precision_preview(self.raw())
        self.assertEqual(report["requires_review"], evaluate(self.pairs))
        self.assertEqual(report["repeat_for_precision"], {})

    def test_known_failure_survives_measurement_uncertainty(self):
        set_metric(self.pairs, wp.LATENCY, [1] * 3, [10.001] * 3)
        tail = self.pairs[-1]["candidate"][wp.LATENCY]
        tail[-2:] = [20, 91]
        report = wp.precision_preview(self.raw())
        self.assertEqual(report["requires_review"], {wp.LATENCY: ["median above ceiling"]})
        self.assertEqual(report["repeat_for_precision"],
                         {wp.LATENCY: ["median above ceiling", "p95 above ceiling"]})
        values = report["metrics"][wp.LATENCY]["candidate"]
        self.assertEqual((values["p95"], values["maximum"]), ("20", "91"))

    def test_unequal_resolution_and_floor(self):
        name = "disk_io_bytes_per_event"
        set_metric(self.pairs, name, [0] * 3, [0] * 3)
        self.quanta[1]["candidate"][name] = 0.25
        report = wp.precision_preview(self.raw())
        self.assertEqual(report["repeat_for_precision"], {name: ["stable regression"]})
        values = report["metrics"][name]["candidate"]
        self.assertEqual(values["near_zero"], [10, 10, 10])
        self.assertEqual(values["quanta"], ["1/1000", "1/4", "1/1000"])

    def test_no_default_precision_or_approximate_file_sizes(self):
        for name, bad in (("rss_bytes", 0.25), ("package_bytes", 1), ("binary_bytes", -1),
                          (wp.LATENCY, 0), (wp.THROUGHPUT, False), ("unknown", 1)):
            side = self.quanta[1]["baseline"]
            original = side.copy()
            side[name] = bad
            with self.subTest(name=name), self.assertRaises(ValueError):
                wp.precision_preview(self.raw())
            self.quanta[1]["baseline"] = original
        del self.quanta[1]["baseline"][wp.LATENCY]
        with self.assertRaises(ValueError):
            wp.precision_preview(self.raw())

    def test_cli_precision_requires_repeat(self):
        for value, code in ((9, 0), (10, 1), (12, 1), (0, 2)):
            set_metric(self.pairs, wp.LATENCY, [1] * 3, [value] * 3)
            out = io.StringIO()
            with (self.subTest(value=value), mock.patch("sys.argv", ["test", "--precision"]),
                  mock.patch("sys.stdin", io.TextIOWrapper(io.BytesIO(self.raw()))),
                  mock.patch("sys.stdout", out), mock.patch("sys.stderr", io.StringIO())):
                self.assertEqual(wp.main(), code)
                if code == 2:
                    self.assertEqual(out.getvalue(), "")
                else:
                    self.assertIs(json.loads(out.getvalue())["budget_preview_only"], True)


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
