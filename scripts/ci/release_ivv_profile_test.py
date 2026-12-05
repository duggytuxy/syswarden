"""Profile registration is explicit and cannot transfer another release's verdict."""
import copy
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from scripts.ci import release_assurance_contract as assurance
from scripts.ci import release_ivv_profile as profiles
from scripts.ci import release_ivv_producer as producer
from scripts.ci import release_ivv_consumer as consumer
from scripts.ci import release_ivv_test_fixtures as fixture


class ProfileTests(unittest.TestCase):
    def test_no_implicit_historical_or_future_registration(self):
        expected = {f'v4.10.{patch}' for patch in range(5)}
        self.assertEqual(set(profiles.REVIEWED), expected)
        for release in sorted(expected):
            selected = profiles.load(release)
            self.assertEqual(selected.current.load_plan()['release'], release)
            self.assertEqual(selected.product, selected.current.PRODUCT)
            self.assertEqual(selected.updater.original.MANIFEST, 'node01/syswarden-update-manifest-v1.json')
        for release in ('v4.9.9', 'v4.10.5', 'v5.00.0', 'v6.00.0', None):
            with self.subTest(release=release), self.assertRaises(profiles.frozen.PlanError):
                profiles.load(release)

    def test_each_frozen_plan_selects_only_its_original_transition_and_producer(self):
        bindings = set()
        for patch in range(5):
            release = f'v4.10.{patch}'
            selected = profiles.load(release)
            plan = selected.current.load_plan()
            selected.current.load_manifest(plan)
            origin = plan['originating_transition']
            publication = 'a' * 40
            track = dict(schema='syswarden-release-track/v1', release=release,
                previous_version=origin['previous_version'], transition_commit=origin['commit'],
                transition_parent='b' * 40, prefix=origin['prefix'], track='intermediate-validation',
                candidate_commit=publication, followup_commits=1, qualification_passed=False,
                publication_authorized=False)
            contract = assurance.from_classification(track, release, publication)
            self.assertEqual(contract.workflow_path, selected.workflow)
            self.assertEqual(contract.product_candidate, selected.product)
            self.assertFalse(contract.as_dict()['publication_authorized'])
            self.assertFalse(contract.as_dict()['intermediate_release_validated'])
            self.assertNotIn((selected.product, selected.workflow), bindings)
            bindings.add((selected.product, selected.workflow))
            with self.assertRaises(profiles.frozen.PlanError):
                assurance.from_classification(dict(track, transition_commit='c' * 40), release, publication)

    def test_registry_requires_exact_plan_release_product_and_assurance(self):
        registration = ('synthetic_current', 'synthetic_updater', fixture.WORKFLOW, fixture.PRODUCT)
        plan = fixture.current.load_plan()
        for change in [None, dict(release='v6.00.0'), dict(product_candidate='f'*40), dict(required_assurance='none')]:
            value=copy.deepcopy(plan)
            if change: value.update(change)
            current=SimpleNamespace(PRODUCT=fixture.PRODUCT, load_plan=lambda: value)
            with patch.dict(profiles.REVIEWED, {'v7.00.0': registration}), \
                    patch.object(profiles, 'import_module', side_effect=[current, fixture.updater]):
                if change:
                    with self.assertRaises(profiles.frozen.PlanError): profiles.load('v7.00.0')
                else:
                    selected=profiles.load('v7.00.0')
                    self.assertEqual(selected.product, fixture.PRODUCT)
                    self.assertEqual(selected.workflow, fixture.WORKFLOW)

    def test_old_native_or_updater_verdict_cannot_move_to_selected_profile(self):
        current, updater = fixture.current, fixture.updater
        inputs=consumer.expected_inputs(current)
        signatures=dict(standard_native_signatures_verified=True, purpose='publishing', product_candidate=current.PRODUCT)
        update=dict(product_candidate=current.PRODUCT, producer_run_id=updater.RUN,
            status='current-candidate-manifest-cryptographically-verified', historical_verdicts_transferred=False)
        checks=producer.acceptance_checks(inputs, signatures, update, current, updater)
        self.assertEqual([row['id'] for row in checks], current.load_plan()['required_acceptance_checks'])
        for bad in (dict(signatures, product_candidate='f'*40), dict(signatures, purpose='qualification')):
            with self.assertRaises(profiles.frozen.PlanError): producer.acceptance_checks(inputs,bad,update,current,updater)
        for bad in (dict(update,producer_run_id=1),dict(update,historical_verdicts_transferred=True)):
            with self.assertRaises(profiles.frozen.PlanError): producer.acceptance_checks(inputs,signatures,bad,current,updater)
        for mutate in (lambda row:row['reviewed_observations'].pop(),
                       lambda row:row['reviewed_observations'][0].update(admitted_as_current_native_pass=True)):
            bad=copy.deepcopy(inputs);mutate(bad)
            with self.assertRaises(profiles.frozen.PlanError): producer.acceptance_checks(bad,signatures,update,current,updater)


if __name__ == '__main__': unittest.main()
