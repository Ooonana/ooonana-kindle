#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
# SPDX-License-Identifier: Apache-2.0
"""Check exact branch and integrated workflow inventories; no network or secrets."""
import re
import runpy
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]
WORKFLOWS = ROOT / '.github/workflows'
BRANCH = {
    'cloud-diagnostics.yml', 'eink-reference-policy.yml',
    'epdc-policy-preflight.yml', 'phase4-rom-check.yml',
    'team-cloud-build.yml', 'team-cloud-check.yml', 'tests.yml',
}
INTEGRATED = BRANCH | {
    'eink-host.yml', 'phase4-binding-check.yml', 'phase4-reference-build.yml',
    'reference-screen-render.yml', 'reviewed-apk.yml', 'standalone-apk.yml',
}


def main():
    names = {p.name for p in WORKFLOWS.iterdir() if p.suffix in ('.yml', '.yaml')}
    assert names in (BRANCH, INTEGRATED), 'unexpected workflow inventory'
    contract = runpy.run_path(str(ROOT / 'tools/tests/test_public_workflow_contract.py'))
    check_pr, reject = contract['check_pr'], contract['reject']
    source = (WORKFLOWS / 'epdc-policy-preflight.yml').read_text()
    branch = 'team/eink-policy-design'
    check_pr(source, branch)
    prefix = contract['PR_PREFIX']
    for clause in prefix.rstrip().split(' && ')[:-1]:
        reject(check_pr, source.replace(clause + ' && ', '', 1), branch)
    reject(check_pr, source.replace("head.ref == '" + branch + "'",
                                    "head.ref != '" + branch + "'"), branch)
    for name in ('eink-reference-policy.yml', 'team-cloud-check.yml'):
        check_pr((WORKFLOWS / name).read_text(), contract['PR_GATES'][name])
    retired = (WORKFLOWS / 'team-cloud-build.yml').read_text()
    assert contract['job_gate'](retired) == '${{ false }}'
    assert 'permissions: {}' in retired and 'uses:' not in retired
    assert 'run: exit 1' in retired
    assert 'upload-artifact' not in retired and 'download-artifact' not in retired
    diag = contract['job_gate']((WORKFLOWS / 'cloud-diagnostics.yml').read_text())
    assert "github.ref == 'refs/heads/main'" in diag
    assert contract['OWNER'].split(' && ')[0] in diag
    assert "github.event_name == 'workflow_dispatch' && " + ' && '.join(
        contract['OWNER'].split(' && ')[1:]) in diag
    for name in sorted(names):
        text = (WORKFLOWS / name).read_text()
        assert not re.search(r'^\s*(?:pull_request_target|workflow_run):', text, re.M)
        assert not re.search(r'^\s*[a-z-]+: write\s*$', text, re.M)
        for use in re.findall(r'^\s*(?:- )?uses: ([^\s]+)', text, re.M):
            assert re.fullmatch(r'[^@]+@[0-9a-f]{40}', use)
        for runner in re.findall(r'^\s*runs-on: (.+)$', text, re.M):
            assert runner == 'ubuntu-24.04'
        assert text.count('uses: actions/checkout@') == text.count('persist-credentials: false')
    if names == INTEGRATED:
        contract['main']()
        reviewed = contract['job_gate']((WORKFLOWS / 'reviewed-apk.yml').read_text())
        assert reviewed.startswith("github.event_name == 'workflow_dispatch' && " + contract['OWNER'])
        assert "github.ref == 'refs/heads/main'" in reviewed
        assert 'inputs.confirm_free_quota' in reviewed
        assert "vars.CLOUD_BUILD_FREE_QUOTA_CONFIRMED == 'true'" in reviewed
        assert "vars.REVIEWED_APK_TRIAL_AUTHORIZED == 'true'" in reviewed
    print('EPDC_WORKFLOW_ADOPTION_PASS ' + ('integrated' if names == INTEGRATED else 'branch'))


if __name__ == '__main__':
    main()
