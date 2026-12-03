"""Exercise prospective Debian terminal rendering on private construction inputs."""

import fcntl
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest

try:
    from scripts.ci import package_deb_shared_directories as shared
    from scripts.ci import package_deb_terminal_v2 as terminal
    from scripts.ci import package_lifecycle_contract_test as contract
except ModuleNotFoundError:
    import package_deb_shared_directories as shared
    import package_deb_terminal_v2 as terminal
    import package_lifecycle_contract_test as contract


class DebianTerminalTests(unittest.TestCase):
    def test_both_normal_builders_embed_dormant_identity_specific_data(self):
        contract.PackageLifecycleContractTests.setUpClass()
        recipes = contract.PackageLifecycleContractTests()
        for builder in (recipes.script, recipes.local_build_script):
            for name in ("syswarden", "syswarden-base"):
                with self.subTest(builder=builder.__name__, package=name), tempfile.TemporaryDirectory() as td:
                    source = Path(td)
                    for hook in ("prerm", "postrm", "postinst", "preinst"):
                        (source / (hook + ".sh")).write_text(builder(hook + ".sh") + "\n")
                    output = source / "deb"
                    shared.prepare_hooks(source, output, name)
                    prerm = output / "prerm.sh"
                    original, post = prerm.read_text(), (output / "postrm.sh").read_text()
                    before = prerm.stat()
                    terminal.prepare(output, name)
                    result = prerm.read_text()
                    self.assertEqual((before.st_mode, before.st_mtime_ns), (prerm.stat().st_mode, prerm.stat().st_mtime_ns))
                    prefix, program = result.split(terminal.BEGIN)
                    self.assertEqual(prefix, original.rstrip("\n") + "\n")
                    self.assertTrue(program.endswith(terminal.END))
                    program = program.removesuffix(terminal.END)
                    self.assertIn("syswarden_deb_shared_parent_custody verify / " + name, program)
                    self.assertIn("syswarden_finalize_retained_operator_configuration || exit 1", program)
                    self.assertIn("syswarden_empty_removal_state || exit 1", program)
                    self.assertIn("syswarden_finalize_removal_state_root || exit 1", program)
                    for script in (result, program):
                        subprocess.run(["/bin/sh", "-n"], input=script.encode(), check=True)
                    # Direct attempts through an ordinary maintainer invocation
                    # cannot dispatch the sealed program or reach cleanup.
                    for verb in ("apply", "verify", "--syswarden-deb-terminal-v2"):
                        run = subprocess.run(["/bin/sh", prerm, verb], capture_output=True)
                        self.assertNotEqual(run.returncode, 0)
                    for bad in (post.replace("syswarden_select_removal_barrier\n", "new_required_check\nsyswarden_select_removal_barrier\n"),
                                post.replace("syswarden_finalize_removal_state_root || exit 1", "true"),
                                post.replace("if (named_stat($ledger_name))", "if (0)")):
                        with self.assertRaises(ValueError):
                            terminal.render(original, bad, name)
                    with self.assertRaises(ValueError):
                        terminal.render(original, post, "syswarden" if name.endswith("-base") else "syswarden-base")
                    with self.assertRaises(ValueError):
                        terminal.prepare(output, name)

    def test_readback_cannot_consume_live_or_ambiguous_shared_parent_evidence(self):
        contract.PackageLifecycleContractTests.setUpClass()
        builder = contract.PackageLifecycleContractTests().local_build_script
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            for hook in ("prerm", "postrm", "postinst", "preinst"):
                (root / (hook + ".sh")).write_text(builder(hook + ".sh") + "\n")
            output = root / "deb"
            shared.prepare_hooks(root, output, "syswarden")
            terminal.prepare(output, "syswarden")
            funcs = (output / "prerm.sh").read_text().split(terminal.BEGIN)[1].split("syswarden_deb_terminal_move()")[0]
            host = root / "host"
            (host / "var/lib").mkdir(parents=True)
            for path in shared.shared_paths():
                (host / path).mkdir(exist_ok=True)
            check = root / "verify"
            check.write_text(funcs + '\nsyswarden_deb_shared_parent_custody verify "$1" syswarden\n')
            def verify():
                return subprocess.run(["/bin/sh", check, host], capture_output=True)
            self.assertEqual(verify().returncode, 0)
            ledger = host / "var/lib/syswarden-deb-shared-parents-v1-syswarden"
            ledger.write_bytes(b"ambiguous original ledger\n")
            before = (ledger.stat().st_ino, ledger.read_bytes())
            self.assertNotEqual(verify().returncode, 0)
            self.assertEqual(before, (ledger.stat().st_ino, ledger.read_bytes()))
            ledger.unlink()
            os.setxattr(host / "opt", "user.syswarden.deb.shared-parent.v1", b"syswarden stale")
            self.assertNotEqual(verify().returncode, 0)
            self.assertEqual(os.getxattr(host / "opt", "user.syswarden.deb.shared-parent.v1"), b"syswarden stale")

    def test_kernel_no_replace_preserves_exact_directory_and_barrier(self):
        template = terminal.TEMPLATE.read_text()
        perl = template.split("<<'SYSWARDEN_DEB_TERMINAL_MOVE'\n")[1].split("\nSYSWARDEN_DEB_TERMINAL_MOVE\n")[0]
        paths = re.search(r"my @paths = qw\(([^)]*)\);", perl).group(1).split()
        go = (contract.REPOSITORY / "src/core/syswarden-cli/pkg/system/native_deb_terminal_linux.go").read_text()
        inventory = go.split("var debTerminalPaths = [...]string{")[1].split("\n}")[0]
        self.assertEqual(paths, re.findall('"(/[^"]*)"', inventory))
        # Redirect only the two absolute observations in this disposable fixture.
        # Each no-replace transition operates on the unchanged original dirfds.
        perl = perl.replace("my @current = named($path);", 'my @current = named($ENV{TEST_ROOT}.$path);')
        perl = perl.replace("matches($fd{$path}, $path)", "matches($fd{$path}, $ENV{TEST_ROOT}.$path)")
        perl = perl.replace("next unless named($path);", "next unless named($ENV{TEST_ROOT}.$path);")
        with tempfile.TemporaryDirectory() as td:
            host = Path(td) / "host"
            host.mkdir()
            txn = Path(td) / "tx"
            txn.mkdir()
            for path in paths:
                (host / path.lstrip("/")).mkdir(exist_ok=True)
            marker = host / "var/lib/syswarden/removal-in-progress-v1"
            final = host / "var/lib/.syswarden-removal-finalizing-v1"
            spent = txn / "retired-barrier"
            marker.write_bytes(b"sealed barrier")
            # Use high-numbered duplicates so installing a fixed child fd
            # never overwrites another original before it has been installed.
            high = []
            try:
                for path in (marker, txn, *(host / x.lstrip("/") for x in paths)):
                    original = os.open(path, os.O_RDONLY)
                    try:
                        high.append(fcntl.fcntl(original, fcntl.F_DUPFD_CLOEXEC, 64))
                    finally:
                        os.close(original)
                def run(*args):
                    shim = "import os,sys\nfor i,s in enumerate(sys.argv[1].split(','),5): os.dup2(int(s),i)\nos.execv('/usr/bin/perl',['perl','-',*sys.argv[2:]])"
                    return subprocess.run([sys.executable, "-c", shim, ",".join(map(str, high)), *args], input=perl.encode(),
                                          pass_fds=high, capture_output=True, env={"TEST_ROOT": str(host)})
                self.assertEqual(run("inspect").returncode, 0)
                self.assertEqual(run("preflight").returncode, 0)
                admin = host / "opt/syswarden/bin/admin"
                admin.write_bytes(b"operator configuration")
                original_dir = admin.parent.stat().st_ino
                self.assertNotEqual(run("rmdir", "/opt/syswarden/bin").returncode, 0)
                self.assertEqual((admin.read_bytes(), admin.parent.stat().st_ino), (b"operator configuration", original_dir))
                admin.unlink()
                saved = host / "old-bin"
                admin.parent.rename(saved)
                admin.parent.mkdir()
                substitute = admin.parent.stat().st_ino
                self.assertNotEqual(run("rmdir", "/opt/syswarden/bin").returncode, 0)
                self.assertEqual(admin.parent.stat().st_ino, substitute)
                admin.parent.rmdir()
                saved.rename(admin.parent)
                self.assertEqual(run("rmdir", "/opt/syswarden/bin").returncode, 0)
                original_marker = marker.stat().st_ino
                final.write_bytes(b"administrator")
                self.assertNotEqual(run("finalize").returncode, 0)
                self.assertEqual((marker.stat().st_ino, final.read_bytes()), (original_marker, b"administrator"))
                final.unlink()
                self.assertEqual(run("finalize").returncode, 0)
                self.assertEqual(final.stat().st_ino, original_marker)
                self.assertEqual(run("rmdir", "/var/lib/syswarden").returncode, 0)
                spent.write_bytes(b"independent protected data")
                self.assertNotEqual(run("spend").returncode, 0)
                self.assertEqual((spent.read_bytes(), final.stat().st_ino), (b"independent protected data", original_marker))
                spent.unlink()
                self.assertEqual(run("spend").returncode, 0)
                self.assertEqual((spent.read_bytes(), spent.stat().st_ino), (b"sealed barrier", original_marker))
                self.assertFalse(final.exists())
            finally:
                for fd in high:
                    os.close(fd)


if __name__ == "__main__":
    unittest.main()
