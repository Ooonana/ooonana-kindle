#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Explicit E Ink branch/merged workflow inventory; no network or builds."""
import re
import runpy
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
WF = ROOT / ".github/workflows"
BRANCH = frozenset({
    "cloud-diagnostics.yml", "eink-host.yml", "eink-reference-policy.yml",
    "phase4-binding-check.yml", "phase4-reference-build.yml",
    "phase4-rom-check.yml", "standalone-apk.yml", "team-cloud-build.yml",
    "team-cloud-check.yml", "tests.yml",
})
INTEGRATED = BRANCH | {"reference-screen-render.yml", "reviewed-apk.yml"}
GATE = "github.repository_id == '1473245948' && ((github.event_name == 'push' && github.ref == 'refs/heads/main') || (github.event_name == 'pull_request' && github.event.pull_request.head.repo.id == github.event.repository.id && github.event.pull_request.head.repo.full_name == github.repository))"

def inventory(names):
    assert names in (BRANCH, INTEGRATED), "unexpected workflow inventory"

def main():
    names = frozenset(p.name for p in WF.iterdir() if p.suffix in (".yml", ".yaml"))
    inventory(names)
    c = runpy.run_path(str(ROOT / "tools/tests/test_public_workflow_contract.py"))
    for n in BRANCH:
        c["reject"](inventory, names - {n})
    c["reject"](inventory, names | {"unexpected.yml"})
    for n in ("phase4-binding-check.yml", "team-cloud-check.yml", "eink-reference-policy.yml"):
        source = (WF / n).read_text()
        c["check_pr"](source, c["PR_GATES"][n])
    for n in ("standalone-apk.yml", "phase4-reference-build.yml"):
        source = (WF / n).read_text()
        assert c["job_gate"](source).startswith("github.event_name == 'workflow_dispatch' && " + c["OWNER"] + " && inputs.confirm_free_quota")
        assert "vars.CLOUD_BUILD_FREE_QUOTA_CONFIRMED == 'true'" in source
        assert "github.ref == 'refs/heads/main'" in source
        assert source.index("EXPECTED_SHA:") < source.index("uses: actions/checkout")
    retired = (WF / "team-cloud-build.yml").read_text()
    assert c["job_gate"](retired) == chr(36) + "{{ false }}"
    assert "permissions: {}" in retired and "uses:" not in retired
    assert "run: exit 1" in retired
    assert "upload-artifact" not in retired and "download-artifact" not in retired
    diag = c["job_gate"]((WF / "cloud-diagnostics.yml").read_text())
    assert "github.ref == 'refs/heads/main'" in diag
    assert c["OWNER"].split(" && ")[0] in diag
    assert "github.event_name == 'workflow_dispatch' && " + " && ".join(c["OWNER"].split(" && ")[1:]) in diag
    host = (WF / "eink-host.yml").read_text()
    assert c["job_gate"](host) == GATE
    assert "bash apps/eink-center/tests/run-host.sh" in host
    assert "python3 tools/cloud/eink-workflow-adoption.py" in host
    assert "python3 tools/tests/test_every_test_runs.py" in host
    for n in names:
        source = (WF / n).read_text()
        assert not re.search(r"^\s*(?:pull_request_target|workflow_run):", source, re.M)
        assert not re.search(r"^\s*[a-z-]+: write\s*$", source, re.M)
        for use in re.findall(r"^\s*(?:- )?uses: ([^\s]+)", source, re.M):
            assert re.fullmatch(r"[^@]+@[0-9a-f]{40}", use)
        for runner in re.findall(r"^\s*runs-on: (.+)$", source, re.M):
            assert runner == "ubuntu-24.04"
        assert source.count("uses: actions/checkout@") == source.count("persist-credentials: false")
    if names == INTEGRATED:
        c["main"]()
        reviewed = c["job_gate"]((WF / "reviewed-apk.yml").read_text())
        assert reviewed.startswith("github.event_name == 'workflow_dispatch' && " + c["OWNER"])
        assert "github.ref == 'refs/heads/main'" in reviewed
        assert "inputs.confirm_free_quota" in reviewed
        assert "vars.CLOUD_BUILD_FREE_QUOTA_CONFIRMED == 'true'" in reviewed
        assert "vars.REVIEWED_APK_TRIAL_AUTHORIZED == 'true'" in reviewed
    print("EINK_WORKFLOW_ADOPTION_PASS " + ("integrated" if names == INTEGRATED else "branch"))

if __name__ == "__main__":
    main()
