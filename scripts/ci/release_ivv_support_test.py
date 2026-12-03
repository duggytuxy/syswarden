"""Original product bundle provenance must not follow a later publication build."""
import copy
import json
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

    def test_original_sbom_uses_the_authenticated_product_tree(self):
        old = sorted(support.release_gate.HISTORICAL_SBOM_APPLICATIONS)
        current = sorted(support.release_gate.EXPECTED_SBOM_APPLICATIONS)
        repository = Path('/fixture')
        for rows, expected in ((old, False), (current, True), (old[:-1], None), (current + ['other/go.mod'], None)):
            with self.subTest(rows=rows), mock.patch.object(
                support.frozen, 'git', return_value='LICENSE\n'+'\n'.join(rows)
            ) as git:
                if expected is None:
                    with self.assertRaises(support.frozen.PlanError):
                        support.product_sbom_includes_gosec(repository, fixture.PRODUCT)
                else:
                    self.assertEqual(support.product_sbom_includes_gosec(repository, fixture.PRODUCT), expected)
                git.assert_called_once_with(repository, 'ls-tree', '-r', '--name-only', fixture.PRODUCT)
        with mock.patch.object(support.frozen, 'git') as git, self.assertRaises(support.frozen.PlanError):
            support.product_sbom_includes_gosec(repository, 'HEAD')
        git.assert_not_called()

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
