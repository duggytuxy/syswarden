"""Synthetic release profiles for rejection tests, never production registrations."""
import copy
from types import SimpleNamespace
from scripts.ci import release_ivv_common as common

WORKFLOW = '.github/workflows/release-ivv-synthetic.yml'
PRODUCT = '3' * 40
PLAN_SHA256 = '4' * 64
RUN = 456
_roots = [dict(id=name, candidate_commit=letter * 40,
               relation='historical-support-only', object_sha256=letter * 64)
          for name, letter in [('one', 'a'), ('two', 'b'), ('three', 'c')]]
_plan = dict(release='v7.00.0', required_assurance='IVV', product_candidate=PRODUCT,
    originating_transition=dict(commit='5' * 40, prefix='Upgrade', previous_version='v6.00.0'),
    private_input_manifest_sha256='6' * 64, required_input_ids=['one', 'three', 'two'],
    required_acceptance_checks=['native-signatures', 'offline-update', 'native-lifecycle'],
    acceptance_basis={'native-signatures': [], 'offline-update': ['one'], 'native-lifecycle': ['two', 'three']},
    product_release_support=[dict(run_id=RUN, file=dict(path='syswarden-release.tar.gz', size=16, sha256='7' * 64)),
                             dict(run_id=RUN, file=dict(path='syswarden-sbom.spdx.json', size=16, sha256='8' * 64))],
    product_bundle_members=[dict(path='syswarden', size=16, sha256='9' * 64)],
    claim_limits=['Synthetic fixture only.'], post_acceptance_requirements=['Independent publication check.'])
_manifest = dict(roots=_roots, objects=[dict(path='objects/' + r['object_sha256']) for r in _roots])
current = SimpleNamespace(PRODUCT=PRODUCT, PLAN_SHA256=PLAN_SHA256, frozen=common,
    load_plan=lambda: copy.deepcopy(_plan), load_manifest=lambda plan: copy.deepcopy(_manifest))
updater = SimpleNamespace(RUN=789, ARTIFACT=1234, ARCHIVE_SHA256='a' * 64)
