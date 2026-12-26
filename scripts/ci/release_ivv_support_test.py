"""Original product bundle provenance must not follow a later publication build."""
import copy
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock
from scripts.ci import release_ivv_support as support
from scripts.ci import release_ivv_test_fixtures as fixture


class ProductSupportTests(unittest.TestCase):
    def result(self):
        row=fixture.current.load_plan()['product_release_support'][0]['file']
        workflow=support.WORKFLOW;repo=support.REPO
        statement=dict(_type='https://in-toto.io/Statement/v1',
            subject=[dict(name=row['path'],digest=dict(sha256=row['sha256']))],
            predicateType='https://slsa.dev/provenance/v1',predicate=dict(buildDefinition=dict(
                buildType='https://actions.github.io/buildtypes/workflow/v1',
                externalParameters=dict(workflow=dict(path=workflow,ref='refs/heads/main',repository='https://github.com/'+repo)),
                internalParameters=dict(github=dict(event_name='push',repository_id='1153695079',
                    repository_owner_id='61513268',runner_environment='github-hosted')),
                resolvedDependencies=[dict(uri=f'git+https://github.com/{repo}@refs/heads/main',
                    digest=dict(gitCommit=fixture.current.PRODUCT))]),runDetails=dict(
                    builder=dict(id=f'https://github.com/{repo}/{workflow}@refs/heads/main'),
                    metadata=dict(invocationId=f'https://github.com/{repo}/actions/runs/{fixture.RUN}/attempts/1'))))
        return dict(statement=statement,signature=dict(certificate=dict(issuer='https://token.actions.githubusercontent.com',
            subjectAlternativeName=f'https://github.com/{repo}/{workflow}@refs/heads/main')))

    @staticmethod
    def product_tree(rows):
        return ''.join(f'100644 blob {"a" * 40}\t{path}\0' for path in rows)

    def test_original_sbom_uses_the_authenticated_product_tree(self):
        old = sorted(support.release_gate.HISTORICAL_SBOM_APPLICATIONS)
        go = sorted(support.release_gate.GO_SBOM_APPLICATIONS)
        current = sorted(support.release_gate.EXPECTED_SBOM_APPLICATIONS)
        repository = Path('/fixture')
        for rows in (old, go, current):
            with self.subTest(rows=rows), mock.patch.object(
                support.frozen, 'git', return_value=self.product_tree(['LICENSE', *rows])
            ) as git:
                self.assertEqual(support.product_sbom_applications(repository, fixture.PRODUCT), rows)
                git.assert_called_once_with(repository, 'ls-tree', '-r', '-z', fixture.PRODUCT)
        for rows in (old[:-1], old + [support.release_gate.SBOM_FPM_LOCK], current + ['other/go.mod'],
                     current + ['other/Gemfile.lock'], current + [support.release_gate.SBOM_FPM_LOCK]):
            with self.subTest(rows=rows), mock.patch.object(
                support.frozen, 'git', return_value=self.product_tree(rows)
            ), self.assertRaises(support.frozen.PlanError):
                support.product_sbom_applications(repository, fixture.PRODUCT)
        linked = self.product_tree(current).replace('100644', '120000', 1)
        with mock.patch.object(support.frozen, 'git', return_value=linked), self.assertRaises(support.frozen.PlanError):
            support.product_sbom_applications(repository, fixture.PRODUCT)
        with mock.patch.object(support.frozen, 'git') as git, self.assertRaises(support.frozen.PlanError):
            support.product_sbom_applications(repository, 'HEAD')
        git.assert_not_called()

    def test_archived_sbom_requires_exact_authenticated_product_inventory(self):
        old = sorted(support.release_gate.HISTORICAL_SBOM_APPLICATIONS)
        go = old + ['scripts/gosecscan/go.mod']
        current = go + ['scripts/ci/fpm/Gemfile.lock']
        with tempfile.TemporaryDirectory() as directory:
            sbom = Path(directory) / support.release_gate.SBOM_NAME
            for tree in (old, go, current):
                for names in (old, go, current, tree + [tree[-1]]):
                    with self.subTest(tree=tree, report=names), mock.patch.object(
                        support.frozen, 'git', return_value=self.product_tree(tree)
                    ):
                        wire = json.dumps({
                            'spdxVersion': 'SPDX-2.3', 'SPDXID': 'SPDXRef-DOCUMENT',
                            'creationInfo': {'creators': ['Tool: trivy-0.70.0']},
                            'packages': [dict(name=name, primaryPackagePurpose='APPLICATION') for name in names],
                        }).encode()
                        sbom.write_bytes(wire)
                        if names == tree:
                            support.verify_product_sbom(Path('/fixture'), fixture.PRODUCT, sbom)
                        else:
                            with self.assertRaises(support.frozen.PlanError):
                                support.verify_product_sbom(Path('/fixture'), fixture.PRODUCT, sbom)
                        self.assertEqual(sbom.read_bytes(), wire)

    def test_exact_product_provenance_and_rejections(self):
        def check(result):
            support.verify_statement(json.dumps([dict(verificationResult=result)]).encode(), fixture.current)
        check(self.result())
        mutations=[lambda r:r['signature']['certificate'].update(issuer='https://github.com/login/oauth'),
            lambda r:r['signature']['certificate'].update(subjectAlternativeName='https://github.com/other/repo/workflow'),
            lambda r:r['statement']['subject'][0]['digest'].update(sha256='f'*64),
            lambda r:r['statement']['predicate']['buildDefinition']['resolvedDependencies'][0]['digest'].update(gitCommit='f'*40),
            lambda r:r['statement']['predicate']['buildDefinition']['internalParameters']['github'].update(runner_environment='self-hosted'),
            lambda r:r['statement']['predicate']['runDetails']['metadata'].update(invocationId=f'https://github.com/{support.REPO}/actions/runs/{fixture.RUN}/attempts/2')]
        for mutate in mutations:
            result=copy.deepcopy(self.result());mutate(result)
            with self.assertRaises(support.frozen.PlanError):check(result)


if __name__=='__main__':unittest.main()
