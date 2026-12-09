#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
# SPDX-License-Identifier: Apache-2.0
"""Offline structural regression: no network, fonts, compilation or evaluation of arbitrary code."""
import ast
import json
from pathlib import Path
import re
import subprocess

ROOT=Path(__file__).resolve().parents[2]

def field(node,key):
    if not isinstance(node,ast.Dict):
        raise ValueError("expected dictionary")
    matches=[v for k,v in zip(node.keys,node.values) if isinstance(k,ast.Constant) and k.value==key]
    if len(matches)!=1 or len(node.keys)!=1 and key in ("files","system"):
        raise ValueError("unexpected fixture shape: "+key)
    return matches[0]

def positive_product(node):
    # Only explicit positive integers and multiplication, with bounded depth/size.
    def read(n,depth=0):
        if depth>4: raise ValueError("fixture multiplication too deep")
        if isinstance(n,ast.Constant) and type(n.value) is int:
            value=n.value
        elif isinstance(n,ast.BinOp) and isinstance(n.op,ast.Mult):
            value=read(n.left,depth+1)*read(n.right,depth+1)
        else: raise ValueError("unsupported fixture expression")
        if not 0<value<=1<<32: raise ValueError("fixture size out of bounds")
        return value
    return read(node)

def legacy_fixture(source):
    tree=ast.parse(source)
    nodes=[n.value for n in tree.body if isinstance(n,ast.Assign)
           and any(isinstance(x,ast.Name) and x.id=="SCREEN_PAYLOAD" for x in n.targets)]
    if len(nodes)!=1: raise ValueError("expected one SCREEN_PAYLOAD")
    system=field(field(nodes[0],"files"),"system")
    if len(system.keys)!=2: raise ValueError("unexpected system fields")
    size=positive_product(field(system,"bytes"))
    name=field(system,"name")
    if not isinstance(name,ast.Constant) or not isinstance(name.value,str) or not re.fullmatch(r"readom-system-[A-Za-z0-9._-]+\.img\.zst",name.value):
        raise ValueError("invalid legacy filename")
    return {"files":{"system":{"bytes":size,"name":name.value}}}

def launcher_calls():
    # Scan all tracked Python sources; docstrings/import paths are not CLI calls.
    expected={"boot/build_entry.py":True,"tools/cloud/reference-repack.py":True,
              "boot/handoff/tests/run_client_test.py":False,"tools/cloud/alpha002-static.py":True,
              "tools/cloud/alpha002-minimal.py":True}
    actual={}
    for path in subprocess.check_output(["git","ls-files","*.py"],cwd=ROOT,text=True).splitlines():
        source=(ROOT/path).read_text()
        if "build_launcher.py" not in source: continue
        tree=ast.parse(source)
        for node in ast.walk(tree):
            if not isinstance(node,(ast.List,ast.Tuple)): continue
            if not any(isinstance(x,ast.Constant) and isinstance(x.value,str) and x.value.endswith("build_launcher.py")
                       for elt in node.elts for x in ast.walk(elt)): continue
            # A launcher argv has sys.executable as first member.
            if not node.elts or ast.unparse(node.elts[0])!="sys.executable": continue
            flags={x.value for x in node.elts if isinstance(x,ast.Constant) and isinstance(x.value,str)}
            installer="--installer" in flags
            if installer:
                assert {"--screens","--system-image","--ca-bundle","--zstd-archive"}<=flags,path
            else:
                assert not ({"--screens","--system-image","--ca-bundle","--zstd-archive","--release-url"}&flags),path
            assert path not in actual,path
            actual[path]=installer
    assert actual==expected,actual
    launcher=ast.parse((ROOT/"boot/build_launcher.py").read_text())
    guards=[n for n in ast.walk(launcher) if isinstance(n,ast.IfExp)
            and isinstance(n.body,ast.Call) and isinstance(n.body.func,ast.Name)
            and n.body.func.id=="installer_inputs"]
    assert len(guards)==1 and ast.unparse(guards[0].test)=="a.installer"
    print("LAUNCHER_CALLER_CONTRACT_PASS "+json.dumps(actual,sort_keys=True))

def timeout_contract(workflow):
    # Exact executable expressions, not prose. No dispatch input can set a timeout.
    expected_job="    timeout-minutes: @{{ inputs.stage == 'alpha-001' && 20 || 16 }}".replace("@{{",chr(36)+"{{")
    assert [l for l in workflow.splitlines() if l.strip().startswith("timeout-minutes:")]==[expected_job]
    assert "&& (inputs.stage == 'control' || inputs.stage == 'alpha-001')" in workflow
    assert "&& inputs.confirm_free_quota && vars.CLOUD_BUILD_FREE_QUOTA_CONFIRMED == 'true' && github.ref == 'refs/heads/main'" in workflow
    expected_run="""        run: |
          case "$PHASE4_STAGE" in
            control) limit=13m ;;
            alpha-001) limit=17m ;;
            *) exit 1 ;;
          esac
          bash tools/cloud/measure.sh reference timeout "$limit" bash tools/cloud/phase4-hosted.sh"""
    assert workflow.count(expected_run)==1
    assert workflow.count("phase4-hosted.sh")==1
    assert "options: [control, alpha-001]" in workflow
    assert "PHASE4_STAGE: "+chr(36)+"{{ inputs.stage }}" in workflow
    assert '[[ "$EXPECTED_SHA" =~ ^[0-9a-f]{40}$ && "$EXPECTED_SHA" == "$GITHUB_SHA" ]]' in workflow
    assert 'assert r["head_sha"]==os.environ["GITHUB_SHA"] and r["head_repository"]["full_name"]==os.environ["GITHUB_REPOSITORY"]' in workflow
    assert 'assert r["event"]=="workflow_dispatch" and r["conclusion"]=="success"' in workflow
    assert 'assert r["path"].split("@")[0]==".github/workflows/phase4-reference-build.yml"' in workflow
    assert 'assert len(jobs)==1 and jobs[0]["name"]=="Reference control" and jobs[0]["conclusion"]=="success"' in workflow
    assert 'assert any(s["name"]=="Rebuild and verify installer" and s["conclusion"]=="success" for s in jobs[0]["steps"])' in workflow
    assert "if: inputs.stage == 'alpha-001'" in workflow
    assert "uses: actions/upload-artifact" not in workflow and "continue-on-error:" not in workflow
    # Guard must precede the one rebuild invocation.
    assert workflow.index("Require verified control on same commit before Alpha")<workflow.index("      - name: Rebuild and verify installer")

def main():
    source=(ROOT/"tools/run-tests.py").read_text()
    assert legacy_fixture(source)=={"files":{"system":{"bytes":196000000,"name":"readom-system-v999.img.zst"}}}
    for expr in ("f()","1+2","True","-1","1<<20","0","99999999999"):
        try: positive_product(ast.parse(expr,mode="eval").body)
        except ValueError: pass
        else: raise AssertionError("unsafe fixture expression accepted: "+expr)
    launcher_calls()
    workflow=(ROOT/".github/workflows/phase4-reference-build.yml").read_text()
    timeout_contract(workflow)
    mutations=[("&& 20 || 16","&& 20 || 20"),("limit=13m","limit=17m"),("limit=17m","limit=18m"),
               ("*) exit 1 ;;","*) limit=99m ;;"),('r["head_sha"]==os.environ["GITHUB_SHA"]','True'),
               ("&& (inputs.stage == 'control' || inputs.stage == 'alpha-001')",""),
               ('timeout "$limit"','timeout 99m'),("      # HQ explicitly","      - uses: actions/upload-artifact@v4\n      # HQ explicitly")]
    for a,b in mutations:
        assert a in workflow,a
        try: timeout_contract(workflow.replace(a,b,1))
        except AssertionError: pass
        else: raise AssertionError("unsafe workflow accepted: "+a)
    print("REFERENCE_STATIC_CONTRACT_PASS fixture_bytes=196000000 expression_negatives=7 timeout_negatives=8 control=16m/13m alpha=20m/17m")

if __name__=="__main__": main()
