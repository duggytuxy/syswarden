"""Private compiler comparison with inert ELF fixtures and real local Git objects."""

import contextlib
import hashlib
import io
import json
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest import mock

if __package__:
    from . import v5_build_review as review
    from . import v5_migration_build_test as fixtures
    from . import v5_source_review as source
    from . import v5_source_review_test as sources
else:
    import v5_build_review as review
    import v5_migration_build_test as fixtures
    import v5_source_review as source
    import v5_source_review_test as sources


class BuildReviewTests(sources.SourceFixture):
    def pins(self, version):
        super().pins(version)
        use = "".join(f"\t./src/core/{name}\n" for name in fixtures.NAMES)
        self.write("go.work", b"go " + version + b"\n\nuse (\n" + use.encode() + b")\n")
        for path, module in review.build.MODULES.items():
            self.write(path, b"module " + module.encode() + b"\n\ngo " + version + b"\n")

    def setUp(self):
        super().setUp()
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)
        self.plan = {"schema": "syswarden.build-plan.v1", "base": self.base, "stages": {}}
        self.metadata = {}
        self.reads = []
        self.original = review.build.verifier.capture
        reader = mock.patch.object(review.build.verifier, "capture", side_effect=self.inspect)
        reader.start()
        self.addCleanup(reader.stop)

    def inspect(self, command, env, *, timeout):
        if command[0] == "git":
            return self.original(command, env, timeout=timeout)
        self.assertEqual(command[:-1], ["go", "version", "-m", "-json"])
        self.assertEqual(env["GOTOOLCHAIN"], "local")
        self.assertEqual(env["GOPROXY"], "off")
        label = Path(command[-1]).read_bytes()[120:].decode()
        self.reads.append(label)
        raw = json.dumps(self.metadata[label]).encode()
        return review.build.verifier.VerifierProcessResult(0, raw, b"")

    def stage(self, role, commit, version, *, static_apk=False):
        root = self.directory / role
        root.mkdir(mode=0o700)
        binaries = root / "opt/syswarden/bin"
        binaries.mkdir(parents=True)
        pins = {}
        for name in fixtures.NAMES:
            label = role + "/" + name
            data = fixtures.elf(label, static_apk=static_apk)
            path = binaries / name
            path.write_bytes(data)
            path.chmod(0o750)
            pins[name] = hashlib.sha256(data).hexdigest()
            settings = {**fixtures.SETTINGS, "vcs.revision": commit}
            if static_apk:
                settings["-buildmode"] = "exe"
            self.metadata[label] = {
                "Path": name, "Main": {"Path": name}, "GoVersion": "go" + version,
                "Settings": [{"Key": key, "Value": value} for key, value in settings.items()],
            }
        self.plan["stages"][role] = {
            "commit": commit, "go_version": "go" + version, "source_date_epoch": 1700000000,
            "built_unix_ms": 1700000001000 + len(self.plan["stages"]), "executables": pins,
        }

    def candidate(self):
        self.write("former", b"intermediate")
        first = self.commit(self.base)
        self.write("former", b"reviewed")
        self.head = self.commit(first)
        self.merge = self.commit(self.base)
        self.stage("candidate", self.merge, "1.26.12")
        self.args = ["--candidate", self.merge, "--go-version", "1.26.12"]

    def trial(self, *, static_apk=False):
        self.pins(b"1.27.1")
        trial = self.commit(self.base)
        self.pins(b"1.26.12")
        restored = self.commit(trial)
        self.stage("baseline", self.base, "1.26.12", static_apk=static_apk)
        self.stage("trial", trial, "1.27.1", static_apk=static_apk)
        self.stage("restored", restored, "1.26.12", static_apk=static_apk)
        self.args = ["--candidate", trial, "--go-version", "1.27.1",
                     "--baseline-go-version", "1.26.12", "--rollback", restored]

    def repeat(self):
        private = tempfile.TemporaryDirectory()
        self.addCleanup(private.cleanup)
        self.second = shutil.copytree(self.directory, Path(private.name) / "repeat")
        self.repeated = json.loads(json.dumps(self.plan))
        for stage in self.repeated["stages"].values():
            stage["built_unix_ms"] += 1000

    def repeat_args(self):
        raw = json.dumps(self.repeated).encode()
        path = self.second / "builds.json"
        path.write_bytes(raw)
        path.chmod(0o600)
        return ("--rebuilds", str(self.second), "--rebuilds-sha256", hashlib.sha256(raw).hexdigest())

    def run_review(self, *extra, reject=False, raw=None, pin=None):
        data = json.dumps(self.plan).encode() if raw is None else raw
        path = self.directory / "builds.json"
        path.write_bytes(data)
        path.chmod(0o600)
        args = ["--repository", str(self.repo), "--base", self.base, *self.args,
                "--builds", str(self.directory), "--builds-sha256",
                pin or hashlib.sha256(data).hexdigest(), *extra]
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            status = source.main(args)
        if reject:
            self.assertEqual(status, 1)
            self.assertEqual(out.getvalue(), "")
            self.assertEqual(err.getvalue(), "Source review refused. Preserve the previous inventory.\n")
            return
        self.assertEqual(status, 0)
        self.assertEqual(err.getvalue(), "")
        self.assertNotIn(str(self.directory), out.getvalue())
        record = json.loads(out.getvalue())
        schema = "syswarden.rebuild-review.v1" if "--rebuilds" in extra else "syswarden.build-review.v1"
        if "--static-apk" in extra:
            schema = "syswarden.static-apk-rebuild-review.v1"
        self.assertEqual(record["schema"], schema)
        self.assertEqual(record["plan_sha256"], hashlib.sha256(data).hexdigest())
        for field in ("toolchain_accepted", "release_acceptance", "publishing"):
            self.assertIs(record[field], False)
        return record

    def test_squash_rebuild_requires_two_exports_of_the_merged_commit(self):
        self.candidate()
        self.repeat()
        args = ("--reviewed-head", self.head)
        report = self.run_review(*args, *self.repeat_args())
        self.assertEqual(report["stages"][0]["commit"], self.merge)
        self.assertEqual(report["source"]["reviewed_head"], self.head)
        self.assertEqual(self.reads, list(self.metadata) * 2)
        stage = self.repeated["stages"]["candidate"]
        for change in ({"commit": self.head}, {"source_date_epoch": 1699999999},
                       {"built_unix_ms": self.plan["stages"]["candidate"]["built_unix_ms"]}):
            with self.subTest(field=next(iter(change))), mock.patch.dict(stage, change):
                self.run_review(*args, *self.repeat_args(), reject=True)
        options = self.repeat_args()
        for invalid in (options[:2], options[2:], options + options, options[:3] + ("b" * 64,),
                        ("--rebuilds", str(self.directory), *options[2:])):
            self.run_review(*args, *invalid, reject=True)
        self.assertEqual(self.reads, list(self.metadata) * 2)

    def test_rebuild_records_sizes_and_keeps_native_acceptance_separate(self):
        self.candidate()
        self.repeat()
        original = self.run_review()
        self.assertNotIn("matching_pairs", original)
        options = self.repeat_args()
        report = self.run_review(*options)
        self.assertEqual(report["rebuild_plan_sha256"], options[-1])
        self.assertNotEqual(report["rebuild_plan_sha256"], report["plan_sha256"])
        self.assertEqual((report["executables_compared"], report["matching_pairs"]), (6, 3))
        self.assertFalse(report["native_lifecycle_verified"])
        self.assertFalse(report["package_signatures_verified"])
        self.assertNotIn(str(self.second), json.dumps(report))
        binaries = report["stages"][0]["binaries"]
        self.assertEqual(set(binaries), set(fixtures.NAMES))
        for name, row in binaries.items():
            data = (self.second / "candidate/opt/syswarden/bin" / name).read_bytes()
            self.assertEqual(row, {"size": len(data), "sha256": hashlib.sha256(data).hexdigest(),
                                   "migration_matches": 0})

    def test_trial_rebuild_requires_matching_bytes_in_all_three_stages(self):
        self.trial()
        self.repeat()
        report = self.run_review(*self.repeat_args())
        self.assertEqual((report["executables_compared"], report["matching_pairs"]), (18, 9))
        self.assertEqual(self.reads, list(self.metadata) * 2)
        for role, name in zip(("baseline", "trial", "restored"), fixtures.NAMES, strict=True):
            path = self.second / role / "opt/syswarden/bin" / name
            data = path.read_bytes()
            changed = data[:-1] + b"!"
            path.write_bytes(changed)
            with self.subTest(role=role):
                self.run_review(*self.repeat_args(), reject=True)
                pins = self.repeated["stages"][role]["executables"]
                with mock.patch.dict(pins, {name: hashlib.sha256(changed).hexdigest()}):
                    self.run_review(*self.repeat_args(), reject=True)
            path.write_bytes(data)

    def compiler_archives(self):
        private = tempfile.TemporaryDirectory()
        self.addCleanup(private.cleanup)
        names = ["go" + version + ".linux-amd64.tar.gz" for version in ("1.26.12", "1.27.1")]
        paths = [Path(private.name) / name for name in names]
        for path in paths:
            path.write_bytes(b"synthetic " + path.name.encode())
        pins = [hashlib.sha256(path.read_bytes()).hexdigest() for path in paths]
        return paths, ("--compiler-archives", private.name), pins

    def test_paired_trial_compares_both_compiler_archives_through_return(self):
        self.trial()
        self.repeat()
        paths, option, pins = self.compiler_archives()
        args = (*self.repeat_args(), *option, *pins)
        report = self.run_review(*args)
        self.assertEqual(report["matching_pairs"], 9)
        self.assertFalse(report["compiler_provenance_verified"])
        self.assertEqual(report["compiler_archives"], [
            dict(url="https://go.dev/dl/" + path.name, size=path.stat().st_size, sha256=pin)
            for path, pin in zip(paths, pins, strict=True)])
        self.assertNotIn(option[1], json.dumps(report))
        for invalid in ((*option, *pins), (*args, *option, *pins), (*args[:-2], *pins[::-1]),
                        (*args[:-1], pins[0]), (*args[:-1], "0" * 64)):
            self.run_review(*invalid, reject=True)
        original = review.build.check_build

        def intervene(*values, **kwargs):
            original(*values, **kwargs)
            if values[2].parent == self.second and values[2].name == "restored":
                shutil.copyfile(paths[0], paths[0].with_suffix(".copy")).replace(paths[0])

        with mock.patch.object(review.build, "check_build", side_effect=intervene):
            self.run_review(*args, reject=True)
        paths[1].write_bytes(b"changed")
        self.run_review(*args, reject=True)
        paths[1].unlink()
        self.run_review(*args, reject=True)

    def test_trial_and_restored_size_limits_bind_the_approved_compilers_and_source(self):
        self.trial()
        stages = self.plan["stages"]
        private = tempfile.TemporaryDirectory()
        self.addCleanup(private.cleanup)
        path = Path(private.name) / "budget.json"
        _, option, pins = self.compiler_archives()
        limits = {role: dict.fromkeys(fixtures.NAMES, 0) for role in ("trial", "restored")}
        # A smaller program must never offset growth in a different one.
        for role, name, extra in (("trial", "syswarden-cli", 7), ("restored", "syswarden-core", 2)):
            label = role + "/" + name
            data = fixtures.elf(label + "x" * extra)
            self.metadata[label + "x" * extra] = self.metadata[label]
            binary = self.directory / role / "opt/syswarden/bin" / name
            binary.write_bytes(data)
            stages[role]["executables"][name] = hashlib.sha256(data).hexdigest()
            limits[role][name] = len(data) - (self.directory / "baseline/opt/syswarden/bin" / name).stat().st_size
        self.repeat()
        args = (*self.repeat_args(), *option, *pins)
        budget = dict(schema="syswarden.compiler-size-budget.v1", baseline=self.base,
                      trial=stages["trial"]["commit"], restored=stages["restored"]["commit"],
                      compiler_sha256=pins, executable_format="pie", approved_unix_ms=1700000000999,
                      max_growth_bytes=limits)

        def selection(plan):
            wire = json.dumps(plan).encode()
            path.write_bytes(wire)
            path.chmod(0o600)
            return ("--size-budget", private.name, hashlib.sha256(wire).hexdigest())

        chosen = selection(budget)
        report = self.run_review(*args, *chosen)
        self.assertEqual(report["size_growth_bytes"]["trial"],
                         {"syswarden-cli": 4, "syswarden-core": -3, "syswarden-tui": -3})
        self.assertEqual(report["size_growth_bytes"]["restored"], limits["restored"])
        self.assertEqual(report["size_budget_sha256"], chosen[-1])
        self.assertFalse(report["runtime_performance_verified"] or report["toolchain_accepted"])
        self.assertNotIn(private.name, json.dumps(report))
        self.run_review(*args, *chosen, *chosen, reject=True)
        self.run_review(*self.repeat_args(), *chosen, reject=True)
        for change in (dict(approved_unix_ms=True), dict(approved_unix_ms=1700000001000),
                       dict(approved_unix_ms=1699999999999), dict(trial=self.base), dict(compiler_sha256=pins[::-1]),
                       dict(executable_format="static-apk"), dict(max_growth_bytes={})):
            self.run_review(*args, *selection(budget | change), reject=True)
        for role, name in (("trial", "syswarden-cli"), ("restored", "syswarden-core")):
            for value in (limits[role][name] - 1, True, -1, 4.0):
                with self.subTest(role=role, value=value), mock.patch.dict(limits[role], {name: value}):
                    self.run_review(*args, *selection(budget), reject=True)
        self.run_review(*args, *chosen, reject=True)
        selection(budget)
        original = review.build.check_build

        def intervene(*values, **kwargs):
            original(*values, **kwargs)
            if values[2].parent == self.second and values[2].name == "restored":
                shutil.copy2(path, path.with_suffix(".copy")).replace(path)

        with mock.patch.object(review.build, "check_build", side_effect=intervene) as checked:
            self.run_review(*args, *chosen, reject=True)
            self.assertEqual(checked.call_count, 6)

    def test_runtime_rounds_bind_predeclared_limits_both_builds_and_the_exact_workload(self):
        self.trial()
        self.repeat()
        _, option, pins = self.compiler_archives()
        repeat = self.repeat_args()
        stages = self.plan["stages"]
        private = tempfile.TemporaryDirectory()
        self.addCleanup(private.cleanup)
        root = Path(private.name)
        size = root / "size"
        size.mkdir(mode=0o700)
        runtime = root / "runtime"
        runtime.mkdir(mode=0o700)

        def retain(path, data):
            wire = json.dumps(data).encode()
            path.write_bytes(wire)
            path.chmod(0o600)
            return hashlib.sha256(wire).hexdigest()

        approved = 1700000000500
        size_pin = retain(size / "budget.json", dict(
            schema="syswarden.compiler-size-budget.v1", baseline=self.base, trial=stages["trial"]["commit"],
            restored=stages["restored"]["commit"], compiler_sha256=pins, executable_format="pie",
            approved_unix_ms=approved,
            max_growth_bytes={role: dict.fromkeys(fixtures.NAMES, 0) for role in ("trial", "restored")}))
        args = (*repeat, *option, *pins, "--size-budget", str(size), size_pin)
        scope = dict(workload_sha256=retain(runtime / "workload.bin", "synthetic input"),
                     environment_sha256=retain(runtime / "environment.bin", "synthetic environment"),
                     operations=1000)
        limits = {role: dict(allocations=0, peak_rss_bytes=2000, cpu_ns=2000, throughput=2000)
                  for role in ("trial", "restored")}
        budget = dict(schema="syswarden.compiler-runtime-budget.v1", **scope, size_budget_sha256=size_pin,
                      approved_unix_ms=approved, max_regression_bps=limits)
        rows = []
        for role in ("baseline", "trial", "restored", "trial", "restored", "baseline",
                     "restored", "baseline", "trial"):
            factor = 100 if role == "baseline" else 120
            rows.append(dict(role=role, started_unix_ms=1700000003000 + len(rows), **scope,
                             allocations=0, cpu_ns=factor, peak_rss_bytes=factor * 1024,
                             elapsed_ns=100 if role == "baseline" else 125))
        samples = dict(schema="syswarden.compiler-runtime-samples.v1", samples=rows,
                       plan_sha256=hashlib.sha256(json.dumps(self.plan).encode()).hexdigest(),
                       rebuild_plan_sha256=repeat[-1])

        def selected():
            pin = retain(runtime / "runtime-budget.json", budget)
            results = retain(runtime / "measurements.json", dict(samples, runtime_budget_sha256=pin))
            return ("--runtime-comparison", str(runtime), pin, results)

        options = selected()
        result = self.run_review(*args, *options)
        self.assertEqual((result["runtime_rounds_compared"], result["runtime_samples_compared"]), (3, 9))
        self.assertFalse(result["runtime_performance_verified"] or result["toolchain_accepted"])
        for item in (*options[1:], scope["environment_sha256"], scope["workload_sha256"]):
            self.assertNotIn(item, json.dumps(result))
        self.run_review(*args, *options, *options, reject=True)
        self.run_review(*args[:-3], *options, reject=True)
        for target, changes in (
                (rows[0], dict(started_unix_ms=approved - 1)),
                (rows[0], dict(started_unix_ms=approved)),
                (rows[0], dict(started_unix_ms=1700000002002)),
                (rows[1], dict(started_unix_ms=rows[0]["started_unix_ms"])),
                (rows[2], dict(cpu_ns=121)), (rows[3], dict(peak_rss_bytes=120 * 1024 + 1)),
                (rows[4], dict(allocations=1)), (rows[5], dict(operations=True)),
                (rows[6], dict(role="trial")), (rows[7], dict(environment_sha256=scope["workload_sha256"])),
                (rows[8], dict(elapsed_ns=126)), (rows[8], dict(elapsed_ns=0)),
                (samples, dict(samples=rows[:-1])), (samples, dict(plan_sha256=repeat[-1])),
                (budget, dict(approved_unix_ms=approved + 1)), (budget, dict(size_budget_sha256=repeat[-1])),
                (limits["trial"], dict(throughput=10000)), (limits["restored"], dict(cpu_ns=2000.0))):
            with self.subTest(change=changes), mock.patch.dict(target, changes):
                self.run_review(*args, *selected(), reject=True)
        selected()
        original = review.build.check_build

        def intervene(*values, **kwargs):
            original(*values, **kwargs)
            if values[2].parent == self.second and values[2].name == "restored":
                path = runtime / "workload.bin"
                shutil.copy2(path, path.with_suffix(".copy")).replace(path)

        with mock.patch.object(review.build, "check_build", side_effect=intervene) as checked:
            self.run_review(*args, *options, reject=True)
            self.assertEqual(checked.call_count, 6)
        (runtime / "environment.bin").write_bytes(b"changed")
        self.run_review(*args, *options, reject=True)

    def test_static_trial_compares_both_exports_through_return(self):
        self.trial(static_apk=True)
        self.repeat()
        options = self.repeat_args()
        self.run_review("--static-apk", reject=True)
        self.run_review("--static-apk", "--static-apk", *options, reject=True)
        self.run_review(*options, reject=True)
        self.assertEqual(self.reads, [])
        report = self.run_review("--static-apk", *options)
        self.assertEqual(report["executable_format"], "static-apk")
        self.assertEqual((report["executables_compared"], report["matching_pairs"]), (18, 9))
        self.assertEqual(self.reads, list(self.metadata) * 2)
        self.assertEqual([row["go_version"] for row in report["stages"]],
                         ["go1.26.12", "go1.27.1", "go1.26.12"])
        private = tempfile.TemporaryDirectory()
        self.addCleanup(private.cleanup)
        path = Path(private.name) / "budget.json"
        _, archives, pins = self.compiler_archives()
        stages = self.plan["stages"]
        wire = json.dumps(dict(
            schema="syswarden.compiler-size-budget.v1", baseline=self.base, trial=stages["trial"]["commit"],
            restored=stages["restored"]["commit"], compiler_sha256=pins, executable_format="static-apk",
            approved_unix_ms=1700000000000,
            max_growth_bytes={role: dict.fromkeys(fixtures.NAMES, 0) for role in ("trial", "restored")},
        )).encode()
        path.write_bytes(wire)
        path.chmod(0o600)
        checked = self.run_review("--static-apk", *options, *archives, *pins,
                                  "--size-budget", private.name, hashlib.sha256(wire).hexdigest())
        self.assertEqual(checked["size_growth_bytes"]["restored"], dict.fromkeys(fixtures.NAMES, 0))
        self.metadata["restored/syswarden-tui"]["GoVersion"] = "go1.27.1"
        self.run_review("--static-apk", *options, reject=True)

    def test_retired_reporting_in_repeated_static_trial_blocks_return(self):
        self.trial(static_apk=True)
        name = "syswarden-core"
        label = "trial/" + name
        path = self.directory / "trial/opt/syswarden/bin" / name
        marker = "Report" + "AbuseAsync"
        data = fixtures.elf(label + marker, static_apk=True)
        self.metadata[label + marker] = self.metadata[label]
        self.plan["stages"]["trial"]["executables"][name] = hashlib.sha256(data).hexdigest()
        path.write_bytes(data)
        self.repeat()
        self.run_review("--static-apk", *self.repeat_args(), reject=True)
        self.assertEqual(self.reads, ["baseline/" + binary for binary in fixtures.NAMES])

    def test_replacement_during_rebuild_withholds_both_results(self):
        self.candidate()
        self.repeat()
        check = review.build.check_build

        def change(*args, **kwargs):
            check(*args, **kwargs)
            if args[2].parent == self.second:
                path = self.directory / "candidate/opt/syswarden/bin/syswarden-cli"
                replacement = path.with_suffix(".replacement")
                shutil.copy2(path, replacement)
                replacement.replace(path)

        with mock.patch.object(review.build, "check_build", side_effect=change):
            self.run_review(*self.repeat_args(), reject=True)
        self.assertEqual(len(self.reads), 6)

    def test_pinned_build_screen_rejects_retired_calls_and_limits_recognition(self):
        self.candidate()
        root = self.directory / "candidate/opt/syswarden/bin"
        pins = self.plan["stages"]["candidate"]["executables"]

        def append(name, marker):
            label = "candidate/" + name
            data = fixtures.elf(label + marker)
            self.metadata[label + marker] = self.metadata[label]
            (root / name).write_bytes(data)
            pins[name] = hashlib.sha256(data).hexdigest()

        key = "Abuse" + "APIKey"
        for name in fixtures.NAMES:
            append(name, "Report" + "AbuseAsync")
            self.run_review(reject=True)
            append(name, key)
        self.run_review(reject=True)
        append("syswarden-tui", "")
        self.repeat()
        report = self.run_review(*self.repeat_args())
        counts = report["stages"][0]["binaries"]
        self.assertEqual([counts[name]["migration_matches"] for name in fixtures.NAMES], [1, 1, 0])
        self.assertNotIn(key, json.dumps(report))

    def test_candidate_and_squash_require_the_merged_build(self):
        self.candidate()
        self.assertEqual(self.run_review()["executables_compared"], 3)
        args = ("--reviewed-head", self.head)
        self.assertEqual(self.run_review(*args)["source"]["merged"]["candidate"], self.merge)
        settings = self.metadata["candidate/syswarden-tui"]["Settings"]
        next(row for row in settings if row["Key"] == "vcs.revision")["Value"] = self.head
        self.run_review(*args, reject=True)

    def test_trial_and_restoration_require_all_nine_distinct_builds(self):
        self.trial()
        report = self.run_review()
        self.assertEqual(report["executables_compared"], 9)
        self.assertEqual([s["role"] for s in report["stages"]], ["baseline", "trial", "restored"])
        self.assertEqual(self.reads, list(self.metadata))
        self.metadata["trial/syswarden-core"]["GoVersion"] = "go1.26.12"
        self.run_review(reject=True)
        self.metadata["trial/syswarden-core"]["GoVersion"] = "go1.27.1"
        settings = self.metadata["restored/syswarden-tui"]["Settings"]
        next(row for row in settings if row["Key"] == "vcs.modified")["Value"] = "true"
        self.run_review(reject=True)

    def test_wrong_stage_time_and_reused_binary_pins(self):
        self.trial()
        stages = self.plan["stages"]
        baseline = stages["baseline"]
        for key, value in (("commit", self.base), ("go_version", "go1.27.1"),
                           ("source_date_epoch", True), ("built_unix_ms", baseline["built_unix_ms"]),
                           ("built_unix_ms", 253402300800000), ("executables", baseline["executables"])):
            with self.subTest(key=key), mock.patch.dict(stages["restored"], {key: value}):
                self.run_review(reject=True)
        del stages["baseline"]
        self.run_review(reject=True)
        self.assertEqual(self.reads, [])

    def test_input_scope_rejected_before_metadata_inspection(self):
        self.candidate()
        self.run_review("--builds", str(self.directory), reject=True)
        self.run_review(pin="a" * 64, reject=True)
        duplicate = b'{"schema":"private",' + json.dumps(self.plan).encode()[1:]
        self.run_review(raw=duplicate, reject=True)
        self.run_review(raw=b" " * 8193, reject=True)
        with mock.patch.dict(self.plan, {"unexpected": True}):
            self.run_review(reject=True)
        with mock.patch.dict(self.plan, {"base": self.head}):
            self.run_review(reject=True)
        with mock.patch.dict(self.plan["stages"]["candidate"], {"source_date_epoch": 1699999999}):
            self.run_review(reject=True)
        path = self.directory / "candidate/opt/syswarden/bin/syswarden-cli"
        path.write_bytes(b"unexpected bytes")
        self.run_review(reject=True)
        path.unlink()
        path.symlink_to("syswarden-core")
        self.run_review(reject=True)
        self.assertEqual(self.reads, [])

    def test_partial_build_flags_and_unknown_arguments_do_not_expose_paths(self):
        self.candidate()
        args = ["--repository", str(self.repo), "--base", self.base, *self.args]
        for option in ("--builds", "--builds-sha256", "--unexpected"):
            out, err = io.StringIO(), io.StringIO()
            with self.subTest(option=option), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                command = [*args, option, str(self.directory)]
                if option == "--unexpected":
                    with self.assertRaises(SystemExit) as failure:
                        source.main(command)
                    self.assertEqual(failure.exception.code, 2)
                else:
                    self.assertEqual(source.main(command), 1)
                self.assertEqual(out.getvalue(), "")
                self.assertNotIn(str(self.directory), err.getvalue())

    def test_private_export_and_complete_trial_required(self):
        self.candidate()
        self.directory.chmod(0o755)
        self.run_review(reject=True)
        self.directory.chmod(0o700)
        extra = self.directory / "candidate/opt/syswarden/bin/unexpected"
        extra.touch()
        self.run_review(reject=True)
        extra.unlink()
        self.pins(b"1.27.1")
        trial = self.commit(self.base)
        self.args = ["--candidate", trial, "--go-version", "1.27.1"]
        self.plan["stages"]["candidate"].update(commit=trial, go_version="go1.27.1")
        self.run_review(reject=True)
        self.assertEqual(self.reads, [])

    def test_private_modes_must_survive_the_first_plan_read(self):
        self.candidate()
        plan = self.directory / "builds.json"
        original = review.identity._ObservedFiles.read
        for target, mode in ((plan, 0o644), (self.directory, 0o755)):
            self.reads.clear()
            changed = False

            def change(observer, path, maximum):
                nonlocal changed
                if path == plan and not changed:
                    target.chmod(mode)
                    changed = True
                return original(observer, path, maximum)

            with self.subTest(mode=mode), mock.patch.object(review.identity._ObservedFiles, "read", change):
                self.run_review(reject=True)
                self.assertTrue(changed)
                self.assertEqual(self.reads, [])

    def test_mutated_baseline_during_return_prevents_a_report(self):
        self.trial()
        check = review.build.check_build

        def change(*args, **kwargs):
            check(*args, **kwargs)
            if args[2].name == "restored":
                path = self.directory / "baseline/opt/syswarden/bin/syswarden-core"
                path.write_bytes(path.read_bytes() + b"changed")

        with mock.patch.object(review.build, "check_build", side_effect=change):
            self.run_review(reject=True)
        self.assertEqual(len(self.reads), 9)


if __name__ == "__main__":
    unittest.main()
