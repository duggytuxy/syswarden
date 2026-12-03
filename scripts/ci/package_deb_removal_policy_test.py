"""Exercise the generated dpkg callback and its manager-generation selector."""

import hashlib
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

import package_deb_removal_policy as policy
import package_deb_shared_directories as shared
import package_deb_terminal_v2 as terminal
import package_lifecycle_contract_test as lifecycle


class DebianRemovalPolicyTest(unittest.TestCase):
    def test_both_builders_bind_callbacks_to_the_staged_image(self):
        lifecycle.PackageLifecycleContractTests.setUpClass()
        recipes = lifecycle.PackageLifecycleContractTests()
        for build in (recipes.script, recipes.local_build_script):
            for name in ("syswarden", "syswarden-base"):
                with self.subTest(build=build.__name__, name=name), tempfile.TemporaryDirectory() as tmp:
                    source = Path(tmp)
                    image = source / "cli"
                    image.write_bytes(b"candidate CLI")
                    config = source / "policy"
                    config.write_bytes(policy.render(image))
                    for phase in ("preinst", "postinst", "prerm", "postrm"):
                        hook = phase + ".sh"
                        (source / hook).write_text(build(hook) + "\n")
                    output = source / "deb"
                    shared.prepare_hooks(source, output, name)
                    old_postrm = (output / "postrm.sh").read_bytes()
                    policy.prepare_maintainer_hooks(output, name, image, config)
                    terminal.prepare(output, name)
                    digest = hashlib.sha256(image.read_bytes()).hexdigest()
                    for phase in ("preinst", "postinst", "prerm"):
                        program = (output / (phase + ".sh")).read_text()
                        subprocess.run(["/bin/sh", "-n"], input=program.encode(), check=True)
                        self.assertNotIn(policy.DIGEST_TOKEN, program)
                        if phase == "prerm":
                            self.assertEqual(program.count("internal-native-removal-seal"), 1)
                            self.assertIn(terminal.BEGIN, program)
                            body = program.split(terminal.BEGIN)[1].removesuffix(terminal.END)
                            if name == "syswarden":
                                self.assertEqual(hashlib.sha256(body.encode()).hexdigest(),
                                                 "8b53d2c3127158327a958c1948741f91fd91e607257df72ae783789feeb7138b")
                            else:
                                self.assertNotIn("syswarden_deb_historical_leaf", body)
                        else:
                            self.assertIn(policy.ORIGIN.read_text().replace(policy.DIGEST_TOKEN, digest), program)
                            self.assertEqual(program.count("syswarden_deb_origin_hook " + phase + " || exit 1"), 1)
                    self.assertEqual((output / "postrm.sh").read_bytes(), old_postrm)
                    self.check_preinstall_handoff((output / "preinst.sh").read_text(), source)

    def check_preinstall_handoff(self, program, directory):
        start = program.index('syswarden_set_native_install_phase preinstall "$@"\n')
        end = program.index('syswarden_require_fresh_native_install || exit 1', start)
        selection = program[start:end]
        # Exercise only phase selection on this machine. The Go coordinator checks
        # both signed policies and the original dpkg before issuing a real receipt.
        guard = 'syswarden_preflight_native_removal_admission() { echo candidate-policy; return 1; }\n'
        dispatch = (policy.SOURCE / "scripts/ci/package_native_update_hook.sh").read_text()
        gate = directory / "update-handoff"
        dispatch = dispatch.replace("/var/backups/syswarden-native-updates-v1/active-hook", str(gate))
        classify = (policy.SOURCE / "scripts/ci/package_install_phase.sh").read_text()
        shell = classify + dispatch + guard + selection + "echo unexpected-continuation\n"
        gate.write_text('#!/bin/sh\nprintf "ack %s\\n" "$1"\n')
        gate.chmod(0o700)
        for args, code, output in (
            (["upgrade", "5.00.1", "5.00.2"], 0, "ack pre-install"),
            (["install"], 1, "candidate-policy"),
            (["abort-upgrade", "5.00.1", "5.00.2"], 1, ""),
            (["failed-upgrade", "5.00.1", "5.00.2"], 1, ""),
        ):
            with self.subTest(args=args):
                result = subprocess.run(["/bin/sh", "-eu", "-c", shell, "preinst", *args],
                                        capture_output=True, text=True, timeout=5)
                self.assertEqual((result.returncode, result.stdout.strip()), (code, output), result.stderr)
        gate.unlink()
        refused = subprocess.run(["/bin/sh", "-eu", "-c", shell, "preinst", "upgrade", "5.00.1", "5.00.2"],
                                 capture_output=True, text=True, timeout=5)
        self.assertNotEqual(refused.returncode, 0)
        self.assertEqual(refused.stdout, "")


    def test_origin_probe_preserves_an_unrelated_descriptor(self):
        script = policy.ORIGIN.read_bytes() + b"\nsyswarden_deb_origin_hook preinst\n"
        with tempfile.TemporaryDirectory() as tmp:
            probe = Path(tmp) / "probe.sh"
            probe.write_bytes(script)
            descriptor = Path(tmp) / "operator-data"
            for value, expected in (("", 0), ("2", 1)):
                with self.subTest(enrollment=value):
                    descriptor.write_bytes(b"original")
                    result = subprocess.run(
                        ["/bin/sh", "-c", 'exec 3<>"$2"; . "$1"', "probe", probe, descriptor],
                        env={"SYSWARDEN_DEB_FRESH_ORIGIN": value, "DPKG_MAINTSCRIPT_NAME": "preinst"},
                        timeout=3, capture_output=True, check=False,
                    )
                    self.assertEqual(result.returncode, expected, result.stderr)
                    self.assertEqual(descriptor.read_bytes(), b"original")

    def test_signed_image_binding_and_native_line_limit(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            image = directory / "cli"
            image.write_bytes(b"test package image")
            wire = policy.render(image)
            pre, post = wire.splitlines(keepends=True)
            self.assertEqual(pre, policy.ADMISSION.read_bytes())
            self.assertLess(len(post), 1024)
            self.assertEqual(post.count(hashlib.sha256(image.read_bytes()).hexdigest().encode()), 1)
            self.assertNotIn(policy.DIGEST_TOKEN.encode(), wire)
            link = directory / "link"
            link.symlink_to(image)
            with self.assertRaises(OSError):
                policy.render(link)

    def test_inert_callbacks_and_current_manager_refusal(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            image = directory / "cli"
            image.write_bytes(b"test package image")
            command = policy.render(image).decode("ascii").splitlines()[1].removeprefix("post-invoke=")
            command = command.replace("/var/backups/syswarden-deb-removal-v1", str(directory))
            pid = os.getpid()
            boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
            ticks = Path("/proc/self/stat").read_text().rsplit(") ", 1)[1].split()[19]
            old = directory / f"native-{pid}-{boot}-{int(ticks) - 1}"
            old.touch(mode=0o600)
            os.mkfifo(directory / "finisher", mode=0o600)

            def run(action):
                return subprocess.run(
                    ["/bin/sh", "-c", command], env={"DPKG_HOOK_ACTION": action},
                    capture_output=True, timeout=3, check=False,
                )

            for action in ("configure", "install", "remove", "purge"):
                with self.subTest(action=action):
                    result = run(action)
                    self.assertEqual((result.returncode, result.stderr), (0, b""))
            current = directory / f"native-{pid}-{boot}-{ticks}"
            current.touch(mode=0o600)
            self.assertEqual(run("configure").returncode, 0)
            for action in ("remove", "purge"):
                with self.subTest(current=action):
                    result = run(action)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertNotIn(b"syntax error", result.stderr)
            self.assertTrue((directory / "finisher").is_fifo())


if __name__ == "__main__":
    unittest.main()
