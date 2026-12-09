#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Offline structural regression of reviewed workflow gates, not GitHub execution."""
import base64
import hashlib
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2] / '.github/workflows'
PR_GATES = {
    'phase4-binding-check.yml': 'team/phase4-build',
    'reference-screen-render.yml': 'team/phase4-render-fix',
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

# Exact job-level predicates; no merely textual occurrence elsewhere may
# satisfy first-attempt enforcement. Preserve diagnostic pushes unchanged.
ATTEMPT = "github.run_attempt == '1'"
MANUAL = "github.event_name == 'workflow_dispatch' && " + ATTEMPT + " && " + OWNER
QUOTA = "inputs.confirm_free_quota && vars.CLOUD_BUILD_FREE_QUOTA_CONFIRMED == 'true'"
MAIN = "github.ref == 'refs/heads/main'"
MANUAL_GATES = {
    'standalone-apk.yml': MANUAL + " && " + QUOTA + " && " + MAIN,
    'phase4-reference-build.yml': MANUAL + " && " + QUOTA + " && " + MAIN
        + " && (inputs.stage == 'control' || inputs.stage == 'alpha-001')",
    'reviewed-apk.yml': MANUAL + " && " + MAIN + " && " + QUOTA
        + " && vars.REVIEWED_APK_TRIAL_AUTHORIZED == 'true'",
    'broker-manual-workflow.yml': MANUAL + " && " + MAIN + " && " + QUOTA
        + " && vars.BROKER_COMPILE_TRIAL_AUTHORIZED == 'true'"
        + " && vars.BROKER_COMPILE_APPROVED_SHA == inputs.expected_sha",
    'alpha002-static.yml': MANUAL + " && " + MAIN + " && " + QUOTA
        + " && vars.ALPHA002_STATIC_BUILD_AUTHORIZED == 'true'"
        + " && vars.ALPHA002_STATIC_APPROVED_SHA == inputs.expected_sha"
        + " && github.sha == inputs.expected_sha"
        + " && vars.ALPHA002_STATIC_APPROVED_STAGE == inputs.stage"
        + " && (inputs.stage == 'preview' || inputs.stage == 'control' || inputs.stage == 'alpha-002') && false",
    'alpha002-minimal.yml': MANUAL + " && " + MAIN + " && " + QUOTA
        + " && vars.ALPHA002_MINIMAL_AUTHORIZED == 'true'"
        + " && vars.ALPHA002_MINIMAL_APPROVED_SHA == inputs.expected_sha"
        + " && github.sha == inputs.expected_sha"
        + " && vars.ALPHA002_MINIMAL_APPROVED_STAGE == inputs.stage"
        + " && (inputs.stage == 'preview' || inputs.stage == 'control' || inputs.stage == 'alpha-002') && false",
}
# Inactive source draft, never an active manual build lane.
INACTIVE_PREVIEW = 'alpha002-guarded-preview.yml'
INACTIVE_PREVIEW_BLOB = '60a1d33a061f569913f3b1ae76a5952b393c8162'
STATIC_WORKFLOW = 'alpha002-static.yml'
STATIC_BLOB = '4b9a545ff995f444cdef7b80f02c8933d8cbbce7'
STATIC_PLATFORM_BLOB = '677b045df38611b33b1a4a13b538c27a53a79fbe'
STATIC_PLATFORM_SHA256 = 'a3da16074af00e5e5a2e4bad57fb538fee7fbcb66056acfd2a2b7ef05070944c'
MINIMAL_WORKFLOW = 'alpha002-minimal.yml'
MINIMAL_BLOB = 'a6527616ed49107c754406676be8986cfb671a26'

DIAGNOSTIC_GATE = ("github.repository_id == '1473245948' && " + MAIN
    + " && (github.event_name == 'push' || (github.event_name == 'workflow_dispatch' && "
    + ATTEMPT + " && " + ' && '.join(OWNER.split(' && ')[1:]) + "))")


def check_manual(source, expected):
    assert job_gate(source) == expected
    assert re.search(r'^  workflow_dispatch:', source, re.M)


def check_attempt_mutations(source, expected):
    check_manual(source, expected)
    # Reject missing, inverted, widened, wrong-attempt and misplaced guards.
    for bad in ("", "github.run_attempt == '2' && ",
                "github.run_attempt != '1' && ",
                "(github.run_attempt == '1' || github.run_attempt == '2') && ",
                "github.run_attempt >= '1' && "):
        reject(check_manual, source.replace(ATTEMPT + " && ", bad, 1), expected)
    reject(check_manual, source.replace(ATTEMPT + " && ", "", 1)
           + "\n# " + ATTEMPT + "\n", expected)


def check_inactive_preview(source):
    # Explicitly require the sole manual trigger and the sole disabled job.
    # The exact reviewed blob also rejects alternate YAML forms (including
    # inline mappings, aliases, duplicate keys or concealed extra jobs).
    header, separator, jobs = source.partition('\njobs:\n')
    assert separator
    triggers, separator, _ = header.partition('\npermissions:\n')
    assert separator
    assert re.findall(r'^  ([a-z_]+):', triggers, re.M) == ['workflow_dispatch']
    assert re.findall(r'^  ([a-zA-Z0-9_-]+):$', jobs, re.M) == ['preview']
    assert job_gate(jobs) == '${{ false }}'
    raw = source.encode('utf-8')
    assert hashlib.sha1(b'blob ' + str(len(raw)).encode('ascii') + b'\0' + raw).hexdigest() == INACTIVE_PREVIEW_BLOB


def check_inactive_preview_mutations(source):
    check_inactive_preview(source)
    gate = '    if: ${{ false }}\n'
    for bad in ('', '    if: ${{ true }}\n',
                '    # if: ${{ false }}\n',
                '    if: ${{ false || inputs.confirm_free_quota }}\n',
                '    if: ${{ github.event_name == \'workflow_dispatch\' }}\n'):
        reject(check_inactive_preview, source.replace(gate, bad, 1))
    for event in ('push', 'pull_request', 'schedule', 'workflow_call'):
        reject(check_inactive_preview,
               source.replace('on:\n', 'on:\n  ' + event + ':\n', 1))
    reject(check_inactive_preview, source.replace('  workflow_dispatch:\n', '  push:\n', 1))
    reject(check_inactive_preview, source.replace('  preview:\n', '  unexpected:\n', 1))
    reject(check_inactive_preview, source + '  unexpected:\n    runs-on: ubuntu-24.04\n'
           '    steps:\n      - run: exit 1\n')
    # A flow-style extra job must not evade the line-based structural check.
    reject(check_inactive_preview, source + '  unexpected: {runs-on: ubuntu-24.04, steps: []}\n')


def check_static(source):
    check_manual(source, MANUAL_GATES[STATIC_WORKFLOW])
    header, sep, jobs = source.partition('\njobs:\n')
    assert sep and re.findall(r'^  ([a-z_]+):', header.split('permissions:', 1)[0], re.M) == ['workflow_dispatch']
    assert re.findall(r'^  ([a-zA-Z0-9_-]+):$', jobs, re.M) == ['static']
    timeout = "    timeout-minutes: " + chr(36) + "{{ inputs.stage == 'preview' && 6 || inputs.stage == 'control' && 12 || 18 }}"
    assert [line for line in jobs.splitlines() if line.strip().startswith('timeout-minutes:')] == [timeout]
    assert 'options: [preview, control, alpha-002]' in header
    assert '    environment: alpha002-static\n' in jobs
    assert '[[ "$EXPECTED_SHA" =~ ^[0-9a-f]{40}$ && "$EXPECTED_SHA" == "$GITHUB_SHA" ]]' in jobs
    # No unverified checkout is executed or imported. The workflow's
    # exact source is itself the reviewed pre-import bootstrap boundary.
    assert jobs.index('EXPECTED_SHA:') < jobs.index('Run static stage')
    assert 'uses:' not in jobs and 'persist-credentials:' not in jobs and 'fetch-depth:' not in jobs
    assert [x.strip() for x in jobs.splitlines() if x.strip().startswith('- name:')] == [
        '- name: Confirm exact reviewed checkout', '- name: Run static stage']
    assert header.split('permissions:\n', 1)[1].split('concurrency:\n', 1)[0] == '  contents: read\n  actions: read\n'
    assert jobs.count('STATIC_API_TOKEN: '+chr(36)+'{{ github.token }}') == 1
    assert 'sudo --preserve-env=GITHUB_RUN_ID,GITHUB_RUN_ATTEMPT,GITHUB_SHA,GITHUB_REPOSITORY,RUNNER_ENVIRONMENT,EXPECTED_SHA,STATIC_STAGE,STATIC_API_TOKEN,' in jobs
    assert " /usr/bin/python3 -I -B - <<'PY'" in jobs
    chunks = re.findall(r"^          STATIC_PLATFORM_([0-9]{2}): '([A-Za-z0-9+/=]+)'$", jobs, re.M)
    assert len(chunks) == 17 and [n for n, _ in chunks] == ['%02d' % i for i in range(17)]
    assert all(0 < len(v) <= 12000 for _, v in chunks)
    payload = base64.b64decode(''.join(v for _, v in chunks), validate=True)
    actual = (ROOT.parents[1]/'tools/cloud/alpha002-static-platform.py').read_bytes()
    assert payload == actual
    assert hashlib.sha256(payload).hexdigest() == STATIC_PLATFORM_SHA256
    assert hashlib.sha1(b'blob '+str(len(payload)).encode('ascii')+b'\0'+payload).hexdigest() == STATIC_PLATFORM_BLOB
    assert 'raw = base64.b64decode("".join(os.environ.pop(name) for name in names), validate=True)' in jobs
    check = 'if len(raw) != '+str(len(payload))+' or hashlib.sha256(raw).hexdigest() != "'+STATIC_PLATFORM_SHA256+'":'
    entry = 'exec(compile(raw, "<reviewed-static-platform>", "exec"), {"__name__": "__main__", "PLATFORM_RAW": raw})'
    assert jobs.count(check) == jobs.count(entry) == 1 and jobs.index(check) < jobs.index(entry)
    assert jobs.count('        run: |') == 2 and 'continue-on-error:' not in jobs
    assert all(x not in source for x in ('upload-artifact', 'download-artifact', 'GH_TOKEN:', 'secrets.', 'continue-on-error:'))
    # Hard-inactive exact source; any later activation or bridge change
    # requires an independently reviewed workflow-contract update.
    raw = source.encode('utf-8')
    assert hashlib.sha1(b'blob ' + str(len(raw)).encode('ascii') + b'\0' + raw).hexdigest() == STATIC_BLOB


def check_static_mutations(source):
    check_static(source)
    for old, new in (
        (" && false\n", "\n"), (" && false\n", " && true\n"),
        (" && vars.ALPHA002_STATIC_BUILD_AUTHORIZED == 'true'", ""),
        (" && vars.ALPHA002_STATIC_APPROVED_SHA == inputs.expected_sha", ""),
        (" && github.sha == inputs.expected_sha", ""),
        (" && vars.ALPHA002_STATIC_APPROVED_STAGE == inputs.stage", ""),
        (" || inputs.stage == 'alpha-002'", " || inputs.stage == 'alpha-001'"),
        ("&& 6 ||", "&& 7 ||"), ("&& 12 ||", "&& 13 ||"), ("|| 18 }}", "|| 19 }}"),
        ("options: [preview, control, alpha-002]", "options: [preview, control, alpha-001]"),
        ("sudo --preserve-env=", "sudo --preserve-env=UNREVIEWED,"),
        ("STATIC_API_TOKEN: "+chr(36)+"{{ github.token }}", "STATIC_API_TOKEN: untrusted"),
        ("    environment: alpha002-static\n", ""),
        (" /usr/bin/python3 -I -B - ", " /usr/bin/python3 -O - "),
        ("hashlib.sha256(raw).hexdigest() != ", "hashlib.sha256(raw).hexdigest() == "),
        ("STATIC_PLATFORM_00:", "STATIC_PLATFORM_99:"),
        ("  workflow_dispatch:\n", "  push:\n"),
    ):
        assert old in source
        reject(check_static, source.replace(old, new, 1))
    reject(check_static, source+'      - uses: actions/upload-artifact@'+'a'*40+'\n')
    # Preserve the old no persisted checkout credentials / no shallow
    # checkout negatives: either checkout is forbidden in this new lane.
    for opts in ('          persist-credentials: true\n', '          fetch-depth: 1\n'):
        reject(check_static, source+'      - uses: actions/checkout@'+'a'*40+'\n        with:\n'+opts)
    reject(check_static, source+'  extra: {runs-on: ubuntu-24.04, steps: []}\n')


def check_minimal(source):
    check_manual(source, MANUAL_GATES[MINIMAL_WORKFLOW])
    header, sep, jobs = source.partition('\njobs:\n')
    assert sep and re.findall(r'^  ([a-z_]+):', header.split('permissions:', 1)[0], re.M) == ['workflow_dispatch']
    assert re.findall(r'^  ([a-zA-Z0-9_-]+):$', jobs, re.M) == ['minimal']
    assert 'options: [preview, control, alpha-002]' in header
    assert header.endswith('\nconcurrency:\n  group: alpha002-minimal\n  cancel-in-progress: false')
    assert '    environment: alpha002-minimal\n' in jobs
    timeout = "    timeout-minutes: " + chr(36) + "{{ inputs.stage == 'preview' && 6 || inputs.stage == 'control' && 12 || 18 }}"
    assert [line for line in jobs.splitlines() if line.strip().startswith('timeout-minutes:')] == [timeout]
    assert header.split('permissions:\n', 1)[1].split('concurrency:\n', 1)[0] == '  contents: read\n  actions: read\n'
    assert jobs.count('uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1') == 1
    assert jobs.count('persist-credentials: false') == 1
    assert jobs.count('fetch-depth: 0') == 1
    assert '[[$EXPECTED_SHA' not in jobs
    assert '[[ "$EXPECTED_SHA" =~ ^[0-9a-f]{40}$ && "$EXPECTED_SHA" == "$GITHUB_SHA" ]]' in jobs
    assert jobs.index('EXPECTED_SHA:') < jobs.index('uses: actions/checkout') < jobs.index('Run minimal private stage')
    assert jobs.count('/usr/bin/python3 -I -B tools/cloud/alpha002-minimal.py --hosted') == 1
    assert all(x not in source for x in ('upload-artifact', 'download-artifact', 'secrets.', 'continue-on-error:'))
    raw = source.encode('utf-8')
    assert hashlib.sha1(b'blob '+str(len(raw)).encode('ascii')+b'\0'+raw).hexdigest() == MINIMAL_BLOB

def check_minimal_mutations(source):
    check_minimal(source)
    for old, new in (
        (" && false\n", "\n"), (" && false\n", " && true\n"),
        (" && vars.ALPHA002_MINIMAL_APPROVED_SHA == inputs.expected_sha", ""),
        (" && vars.ALPHA002_MINIMAL_APPROVED_STAGE == inputs.stage", ""),
        ("  workflow_dispatch:\n", "  push:\n"),
        ("options: [preview, control, alpha-002]", "options: [preview, control, alpha-001]"),
        ("cancel-in-progress: false", "cancel-in-progress: true"),
        ("persist-credentials: false", "persist-credentials: true"),
        ("&& 6 ||", "&& 60 ||"),
        ("    environment: alpha002-minimal\n", ""),
        ("/usr/bin/python3 -I -B", "/usr/bin/python3 -O"),
    ):
        assert old in source
        reject(check_minimal, source.replace(old, new, 1))
    reject(check_minimal, source + '      - uses: actions/upload-artifact@'+'a'*40+'\n')
    reject(check_minimal, source + '  extra: {runs-on: ubuntu-24.04, steps: []}\n')


def main():
    for name, branch in PR_GATES.items():
        source = (ROOT / name).read_text()
        check_pr(source, branch)
        for clause in PR_PREFIX.rstrip().split(' && ')[:-1]:
            reject(check_pr, source.replace(clause + ' && ', '', 1), branch)
        reject(check_pr, source.replace("head.ref == '" + branch + "'", "head.ref != '" + branch + "'"), branch)
    for name, expected in MANUAL_GATES.items():
        source = (ROOT / name).read_text()
        check_attempt_mutations(source, expected)
        for clause in (OWNER.split(' && ') + QUOTA.split(' && ') + [MAIN]):
            reject(check_manual, source.replace(clause + " && ", "", 1)
                   if clause + " && " in source else source.replace(" && " + clause, "", 1), expected)
        if name == STATIC_WORKFLOW:
            assert source.index('EXPECTED_SHA:') < source.index('Run static stage')
        else:
            assert source.index('EXPECTED_SHA:') < source.index('uses: actions/checkout')
    # The Alpha control prerequisite and dedicated reviewed APK authorization
    # remain part of their respective exact job predicates.
    for name, clause in (
        ('phase4-reference-build.yml', " && (inputs.stage == 'control' || inputs.stage == 'alpha-001')"),
        ('reviewed-apk.yml', " && vars.REVIEWED_APK_TRIAL_AUTHORIZED == 'true'"),
        ('broker-manual-workflow.yml', " && vars.BROKER_COMPILE_TRIAL_AUTHORIZED == 'true'"),
        ('broker-manual-workflow.yml', " && vars.BROKER_COMPILE_APPROVED_SHA == inputs.expected_sha"),
    ):
        source = (ROOT / name).read_text()
        reject(check_manual, source.replace(clause, "", 1), MANUAL_GATES[name])
    broker = (ROOT / 'broker-manual-workflow.yml').read_text()
    # The new lane is manual-only, unlike the existing automatic diagnostics.
    assert re.findall(r'^  ([a-z_]+):', broker.split('permissions:', 1)[0], re.M) == ['workflow_dispatch']
    assert broker.index('[[ "$SDK_LOCK" == "$APPROVED_LOCK" ]]') < broker.index('uses: actions/checkout')
    retired = (ROOT / 'team-cloud-build.yml').read_text()
    assert job_gate(retired) == '${{ false }}'
    assert 'permissions: {}' in retired
    assert 'uses:' not in retired and 'run: exit 1' in retired
    assert 'upload-artifact' not in retired and 'download-artifact' not in retired
    diag = (ROOT / 'cloud-diagnostics.yml').read_text()
    check_attempt_mutations(diag, DIAGNOSTIC_GATE)
    assert re.search(r'^  push:', diag, re.M)
    reject(check_manual, diag.replace("github.event_name == 'push' || ", "", 1),
           DIAGNOSTIC_GATE)
    check_inactive_preview_mutations((ROOT / INACTIVE_PREVIEW).read_bytes().decode('utf-8'))
    check_static_mutations((ROOT / STATIC_WORKFLOW).read_bytes().decode('utf-8'))
    check_minimal_mutations((ROOT / MINIMAL_WORKFLOW).read_bytes().decode('utf-8'))
    # Inventory every active, inactive or retired manual entrypoint; fail if a new
    # dispatch lane is added without an explicit reviewed contract.
    dispatch = {p.name for p in ROOT.glob('*.yml')
                if re.search(r'^  workflow_dispatch:', p.read_text(), re.M)}
    assert dispatch == set(MANUAL_GATES) | {'cloud-diagnostics.yml', 'team-cloud-build.yml', INACTIVE_PREVIEW}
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
    print('PUBLIC_WORKFLOW_CONTRACT_PASS four trusted PR jobs, four first-attempt manual build lanes, inactive static Alpha002 lane, retired legacy lane, inactive Alpha 002 preview and first-attempt manual diagnostics')

if __name__ == '__main__':
    main()
