"""Hostile input tests for isolated standard RPM verification, without containers."""
import ast
import hashlib
import os
from pathlib import Path
import stat
import tempfile
import unittest


class RPMInputTests(unittest.TestCase):
    def setUp(self):
        source=Path(__file__).with_name('release_native_rpmkeys.py').read_text()
        tree=ast.parse(source)
        # Load only pure host-side input functions. Never execute the native adapter.
        names={'digest','identity','open_owned_directory','read_owned','read_reviewed_package'}
        functions=ast.Module(body=[node for node in tree.body if isinstance(node,ast.FunctionDef) and node.name in names],type_ignores=[])
        self.context=dict(Path=Path,hashlib=hashlib,os=os,stat=stat)
        exec(compile(functions,'reviewed-rpm-input-functions','exec'),self.context)
        self.temp=tempfile.TemporaryDirectory(prefix='syswarden-native-package-',dir='/tmp')
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name);self.root.chmod(0o700)
        self.package=self.root/'syswarden-7.00.0-1.x86_64.rpm'
        self.wire=b'synthetic package input'
        self.package.write_bytes(self.wire);self.package.chmod(0o600)
        self.context['PACKAGES']={self.package.name:hashlib.sha256(self.wire).hexdigest()}

    def check(self,path=None):return self.context['read_reviewed_package'](path or self.package)

    def test_exact_package_anchor_is_required(self):
        self.assertEqual(self.check(),(self.wire,hashlib.sha256(self.wire).hexdigest()))
        self.package.write_bytes(b'substituted package')
        with self.assertRaises(AssertionError):self.check()

    def test_unknown_package_name_is_rejected_before_native_execution(self):
        other=self.root/'custom.rpm';other.write_bytes(self.wire);other.chmod(0o600)
        with self.assertRaises(AssertionError):self.check(other)

    def test_symbolic_hardlinked_and_wrong_mode_packages_are_rejected(self):
        alias=self.root/'alias';alias.symlink_to(self.package)
        with self.assertRaises(AssertionError):self.check(alias)
        alias.unlink();os.link(self.package,alias)
        with self.assertRaises(AssertionError):self.check()
        alias.unlink();self.package.chmod(0o640)
        with self.assertRaises(AssertionError):self.check()

    def test_shared_parent_and_empty_input_are_rejected(self):
        self.root.chmod(0o755)
        with self.assertRaises(AssertionError):self.check()
        self.root.chmod(0o700);self.package.write_bytes(b'')
        with self.assertRaises(AssertionError):self.check()


if __name__=='__main__':unittest.main()
