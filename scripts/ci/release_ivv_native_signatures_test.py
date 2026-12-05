"""Every standard family must be freshly verified before a signature receipt."""
import json
from pathlib import Path
from types import SimpleNamespace
import tempfile
import unittest
from unittest.mock import Mock, patch
from scripts.ci import release_ivv_native_signatures as native


class StandardSignatureTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        self.repository=self.root/'repository';policy=self.repository/'scripts/ci/native_package_signature_policy_v4100.json'
        policy.parent.mkdir(parents=True);policy.write_text(json.dumps(dict(apk=dict(signer_image='synthetic-image'))))
        self.bundle=self.root/'bundle';(self.bundle/'evidence').mkdir(parents=True)
        (self.bundle/'evidence/NATIVE_SIGNING_PROVENANCE.json').write_text(json.dumps(dict(packages=dict(signed=[]))))
        self.current=SimpleNamespace(PRODUCT='a'*40,load_plan=lambda:dict(release='v7.00.0'),verify_package_inputs=Mock())

    def verify(self,failed=None):
        def run(argv,**kwargs):
            family=next((item for item in argv if item in ('rpm','deb','apk')), 'rhel-inventory')
            if '--package-role' in argv:
                family = 'rhel-rpm'
            return SimpleNamespace(returncode=1 if family==failed else 0,stdout=b'verified',stderr=b'')
        with patch.object(native.frozen.bundle,'verify_bundle') as check, patch.object(native.subprocess,'run',side_effect=run) as calls:
            result=native.verify(self.repository,self.bundle,self.root/'verification',self.current)
        return result,calls,check

    def test_exact_three_families_and_double_input_revalidation(self):
        result,calls,check=self.verify()
        self.assertEqual([row['name'] for row in result['checks']],['rpm','deb','apk'])
        self.assertEqual([next(item for item in call.args[0] if item in ('rpm','deb','apk')) for call in calls.call_args_list],['rpm','deb','apk'])
        for call in calls.call_args_list:
            argv=call.args[0]
            self.assertEqual(argv[argv.index('--purpose')+1],'publishing')
            self.assertEqual(argv[argv.index('--release')+1],'v7.00.0')
        self.assertEqual(check.call_count,2)
        self.assertEqual(self.current.verify_package_inputs.call_count,2)
        self.assertIs(result['standard_native_signatures_verified'],True)
        self.assertIs(result['publication_authorized'],False)

    def test_historical_releases_reverify_the_distinct_rpm_and_its_inventory(self):
        for release in ('v4.10.0', 'v4.10.4'):
            self.current.load_plan = lambda: dict(release=release)
            for failure in (None, 'rhel-inventory', 'rhel-rpm'):
                with self.subTest(release=release, failure=failure), tempfile.TemporaryDirectory() as temporary:
                    self.root = Path(temporary)
                    if failure:
                        with self.assertRaises(native.frozen.PlanError):
                            self.verify(failure)
                        continue
                    receipt, calls, validations = self.verify()
                    self.assertEqual(receipt['schema'], 'syswarden-current-native-signature-revalidation/v1')
                    self.assertIs(receipt['four_native_signatures_verified'], True)
                    self.assertEqual([row['name'] for row in receipt['checks']],
                                     ['rhel-inventory', 'rpm', 'rhel-rpm', 'deb', 'apk'])
                    args = calls.call_args_list[2].args[0]
                    self.assertEqual(args[args.index('--package-role') + 1], 'rhel-package-owned')
                    self.assertEqual(Path(args[args.index('--package') + 1]).name,
                                     f'syswarden-{release[1:]}-1.rhelpo.x86_64.rpm')
                    self.assertEqual(validations.call_count, 2)

    def test_any_native_family_failure_prevents_receipt(self):
        for family in ['rpm','deb','apk']:
            with self.subTest(family=family), tempfile.TemporaryDirectory() as temporary:
                self.root=Path(temporary)
                with self.assertRaises(native.frozen.PlanError):self.verify(family)


if __name__=='__main__':unittest.main()
