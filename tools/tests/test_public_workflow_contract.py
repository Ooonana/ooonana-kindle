#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Offline structural regression of reviewed workflow gates, not GitHub execution."""
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2] / '.github/workflows'
PR_GATES = {
    'team-cloud-check.yml': 'team/cloud-build',
    'eink-reference-policy.yml': 'team/eink-security-review',
    'phase4-rom-check.yml': 'team/phase5-rom-runtime',
}
PR_PREFIX = "github.event_name == 'pull_request' && github.repository_id == '1473245948' && github.event.pull_request.head.repo.id == github.event.repository.id && github.event.pull_request.head.repo.full_name == github.repository && github.event.pull_request.head.ref == "
OWNER = "github.repository_id == '1473245948' && github.actor_id == '155229451' && github.triggering_actor == github.repository_owner"

def job_gate(source):
    gates = re.findall(r'^    if: (.+)$', source, re.M)
    assert len(gates) == 1
    return gates[0]

def check_pr(source, branch):
    assert job_gate(source) == PR_PREFIX + "'" + branch + "'"
    assert '  pull_request:' in source
    assert 'pull_request_target:' not in source and 'workflow_run:' not in source

def reject(fn, *args):
    try:
        fn(*args)
    except AssertionError:
        return
    raise AssertionError('unsafe mutation accepted')

# Explicit accepted stacked-tree inventory; missing checks are failures.
# Future integration into main must reconcile this inventory, not silently
# skip absent gates or import unrelated manual workflows.
EXPECTED = frozenset({
    'cloud-diagnostics.yml', 'eink-reference-policy.yml', 'phase4-rom-check.yml',
    'team-cloud-build.yml', 'team-cloud-check.yml', 'tests.yml',
})
ABSENT = frozenset({
    'phase4-binding-check.yml', 'reference-screen-render.yml', 'standalone-apk.yml',
    'phase4-reference-build.yml', 'reviewed-apk.yml', 'eink-host.yml',
})

def check_inventory(names):
    assert names == EXPECTED
    assert not names.intersection(ABSENT)

def main():
    names = frozenset(p.name for p in ROOT.glob('*.yml'))
    check_inventory(names)
    for name in EXPECTED:
        reject(check_inventory, names - {name})
    for name in ABSENT:
        reject(check_inventory, names | {name})
    for name, branch in PR_GATES.items():
        assert name in EXPECTED
        source = (ROOT / name).read_text()
        check_pr(source, branch)
        for clause in PR_PREFIX.rstrip().split(' && ')[:-1]:
            reject(check_pr, source.replace(clause + ' && ', '', 1), branch)
        reject(check_pr, source.replace("head.ref == '" + branch + "'", "head.ref != '" + branch + "'"), branch)
    # The stacked ROM branch has no manual build lanes. The inventory
    # negatives above explicitly reject bringing them in or dropping any
    # existing gate. Reconcile the main contract at future integration.
    retired = (ROOT / 'team-cloud-build.yml').read_text()
    assert job_gate(retired) == '${{ false }}'
    assert 'permissions: {}' in retired
    assert 'uses:' not in retired and 'run: exit 1' in retired
    assert 'upload-artifact' not in retired and 'download-artifact' not in retired
    diag = job_gate((ROOT / 'cloud-diagnostics.yml').read_text())
    assert "github.ref == 'refs/heads/main'" in diag and OWNER.split(' && ')[0] in diag
    assert "github.event_name == 'workflow_dispatch' && " + ' && '.join(OWNER.split(' && ')[1:]) in diag
    # All currently active stacked workflow definitions retain pinned actions,
    # standard hosted runners and no privileged PR trigger or write grants.
    for path in ROOT.glob('*.yml'):
        source = path.read_text()
        assert not re.search(r'^\s*(?:pull_request_target|workflow_run):', source, re.M), path.name
        assert not re.search(r'^\s*[a-z-]+: write\s*$', source, re.M), path.name
        for use in re.findall(r'^\s*(?:- )?uses: ([^\s]+)', source, re.M):
            assert re.fullmatch(r'[^@]+@[0-9a-f]{40}', use), path.name
        for runner in re.findall(r'^\s*runs-on: (.+)$', source, re.M):
            assert runner == 'ubuntu-24.04', path.name
        assert source.count('uses: actions/checkout@') == source.count('persist-credentials: false'), path.name
    print('PUBLIC_WORKFLOW_CONTRACT_PASS three trusted PR jobs, explicit stacked inventory, no manual build lanes, retired legacy lane and diagnostics')

if __name__ == '__main__':
    main()
