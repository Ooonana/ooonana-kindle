#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Offline structural regression of reviewed workflow gates, not GitHub execution."""
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2] / '.github/workflows'
PR_GATES = {
    'phase4-binding-check.yml': 'team/phase4-build',
    'team-cloud-check.yml': 'team/cloud-build',
    'eink-reference-policy.yml': 'team/eink-security-review',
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

EXPECTED = frozenset({
    'cloud-diagnostics.yml', 'eink-host.yml', 'eink-reference-policy.yml',
    'phase4-binding-check.yml', 'phase4-reference-build.yml', 'phase4-rom-check.yml',
    'phase5-static-intake.yml', 'standalone-apk.yml', 'team-cloud-build.yml',
    'team-cloud-check.yml', 'tests.yml',
})
ABSENT = frozenset({'reference-screen-render.yml', 'reviewed-apk.yml', 'phase5-kernel.yml'})

def check_inventory(names):
    assert names == EXPECTED
    assert not names.intersection(ABSENT)

def main():
    names = frozenset(p.name for p in ROOT.iterdir() if p.suffix in ('.yml', '.yaml'))
    check_inventory(names)
    for name in EXPECTED:
        reject(check_inventory, names - {name})
    for name in ABSENT:
        reject(check_inventory, names | {name})
    static = (ROOT / 'phase5-static-intake.yml').read_text()
    assert job_gate(static) == "github.event_name == 'push' && github.repository_id == '1473245948' && github.ref == 'refs/heads/team/phase5-build'"
    assert 'workflow_dispatch:' not in static
    assert 'branches: [team/phase5-build]' in static
    for name, branch in PR_GATES.items():
        source = (ROOT / name).read_text()
        check_pr(source, branch)
        for clause in PR_PREFIX.rstrip().split(' && ')[:-1]:
            reject(check_pr, source.replace(clause + ' && ', '', 1), branch)
        reject(check_pr, source.replace("head.ref == '" + branch + "'", "head.ref != '" + branch + "'"), branch)
    for name in ('standalone-apk.yml', 'phase4-reference-build.yml'):
        source = (ROOT / name).read_text()
        gate = job_gate(source)
        assert gate.startswith("github.event_name == 'workflow_dispatch' && " + OWNER + " && inputs.confirm_free_quota")
        assert "vars.CLOUD_BUILD_FREE_QUOTA_CONFIRMED == 'true'" in gate
        assert "github.ref == 'refs/heads/main'" in gate
        assert source.index('EXPECTED_SHA:') < source.index('uses: actions/checkout')
    retired = (ROOT / 'team-cloud-build.yml').read_text()
    assert job_gate(retired) == '${{ false }}'
    assert 'permissions: {}' in retired
    assert 'uses:' not in retired and 'run: exit 1' in retired
    assert 'upload-artifact' not in retired and 'download-artifact' not in retired
    diag = job_gate((ROOT / 'cloud-diagnostics.yml').read_text())
    assert "github.ref == 'refs/heads/main'" in diag and OWNER.split(' && ')[0] in diag
    assert "github.event_name == 'workflow_dispatch' && " + ' && '.join(OWNER.split(' && ')[1:]) in diag
    # All currently active main workflow definitions retain pinned actions,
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
    print('PUBLIC_WORKFLOW_CONTRACT_PASS Phase 5 explicit inventory, three inherited PR gates, two main-only lanes, retired legacy lane, static intake and diagnostics')

if __name__ == '__main__':
    main()
