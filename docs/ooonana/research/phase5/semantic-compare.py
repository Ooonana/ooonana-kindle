#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
# SPDX-License-Identifier: Apache-2.0
"""Compare exact released ramdisk binary and direct-source preflight binaries.
Read-only, no target policy load. Selected system policy/context is a separate gate.
"""
import hashlib
import importlib.util
import json
from pathlib import Path
import stat
import subprocess
import sys
import setools

HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[3]
RAM="718be3c42ab1b00bbc9279604d8367465a732b97a169ad87116e116cfff71491"
PINS={"sepolicy":"d27243701eefe6da4c590760ed83226c46944e3d104de9f199606d73adfa1324",
      "plat_property_contexts":"6fe55670c5373b992d4186baaaa3a7a8868663b99b730c3ea776fdc6986690eb",
      "nonplat_property_contexts":"8c466882a89fcc4ca9cb43dbb0d51d9ad8e01c547a29297792312d828a8a0389"}
D="ooonana_epdc_service"
P="ooonana_epdc_prop"
READ={"getattr","open","read","map","ioctl","lock"}
def need(ok,why):
    if not ok:raise ValueError(why)
def sha(b):return hashlib.sha256(b).hexdigest()
def module(name,path):
    spec=importlib.util.spec_from_file_location(name,path)
    m=importlib.util.module_from_spec(spec);sys.modules[name]=m;spec.loader.exec_module(m)
    return m

def release(ramdisk,work):
    need(ramdisk.is_file() and not ramdisk.is_symlink() and ramdisk.stat().st_size==1450298,"ramdisk input")
    data=ramdisk.read_bytes();need(sha(data)==RAM,"ramdisk hash")
    pack=module("semantic_pack",ROOT/"tools/preinit-pack/pack.py")
    entries={e.name:e for e in pack.read_ramdisk_bytes(data)}
    for name,digest in PINS.items():
        e=entries.get(name)
        need(e is not None and stat.S_ISREG(e.mode) and sha(e.data)==digest,"released member "+name)
        (work/name).write_bytes(e.data)
    g=module("guarded_contexts",HERE/"guarded-contexts.py")
    original=g.read_rows([work/"plat_property_contexts",work/"nonplat_property_contexts"])
    added=g.generate(original); count=g.verify(original,added)
    print("EPDC_RELEASE_CONTEXT_GUARDS "+json.dumps({"ramdisk_sha256":RAM,"context_hashes":PINS,
        "legacy_root_context_present":"property_contexts" in entries,"original_rows":len(original),
        "new_rows":len(added),"suffix_guards":count,"system_context_selection_verified":False}))
    # Legacy root override invalidates the premise that these two files are used.
    need("property_contexts" not in entries,"legacy root context requires separate audit")
    return work/"sepolicy"

def diff(a,b,stats=False):
    p=subprocess.run(["sediff",*(["--stats"] if stats else []),str(a),str(b)],
                     capture_output=True,text=True,timeout=100)
    need(p.returncode==0 and not p.stderr.strip(),"sediff failure: "+p.stderr[-2000:])
    return p.stdout.strip()

def types(p):return {str(t) for t in p.types()}
def av_projection(p,old):
    """Expanded ordinary AV rules restricted to preexisting concrete types.
    No conditionals expected in exact user release; fail closed otherwise.
    Full sediff separately covers transitions, MLS, xperms and labels.
    """
    need(not list(p.bools()),"conditional policy requires separate review")
    out={}
    for rule in p.terules():
        kind=str(rule.ruletype)
        if kind not in ("allow","auditallow","dontaudit"):continue
        src={str(x) for x in rule.source.expand()} & old
        dst={str(x) for x in rule.target.expand()} & old
        perms=set(rule.perms)
        for s in src:
            for t in dst:
                out.setdefault((kind,s,t,str(rule.tclass)),set()).update(perms)
    return out

def readers(p,target,old):
    out={}
    for rule in p.terules():
        if str(rule.ruletype)!="allow" or str(rule.tclass)!="file":continue
        if target not in {str(x) for x in rule.target.expand()}:continue
        perms=set(rule.perms)&READ
        if perms:
            for s in rule.source.expand():
                if str(s) in old:out.setdefault(str(s),set()).update(perms)
    return out

def compare(released,base,candidate):
    a,b,c=[setools.SELinuxPolicy(str(p)) for p in (released,base,candidate)]
    original_types=types(a)
    # Complete supported semantic categories, not byte equality. Compiled
    # neverallow assertions cannot be recovered; source compilation is separate.
    baseline=diff(released,base)
    print("EPDC_RELEASE_BASELINE_SEDIFF "+json.dumps({"sha256":sha(baseline.encode()),
        "empty":not baseline,"details":baseline[:20000],"truncated":len(baseline)>20000}))
    stats=diff(base,candidate,True)
    print("EPDC_CANDIDATE_SEDIFF_STATS "+json.dumps(stats))
    full=diff(base,candidate)
    print("EPDC_CANDIDATE_SEDIFF_FULL "+json.dumps({"sha256":sha(full.encode()),
        "details":full[:40000],"truncated":len(full)>40000}))
    old=av_projection(a,original_types);new=av_projection(c,original_types)
    removed=[(k,sorted(v-new.get(k,set()))) for k,v in old.items() if v-new.get(k,set())]
    added=[(k,sorted(v-old.get(k,set()))) for k,v in new.items() if v-old.get(k,set())]
    before=readers(a,"debug_prop",original_types);after=readers(c,P,original_types)
    missing={s:sorted(v-after.get(s,set())) for s,v in before.items() if v-after.get(s,set())}
    extra={s:sorted(v-before.get(s,set())) for s,v in after.items() if v-before.get(s,set())}
    report={"released_types":len(original_types),"candidate_new_types":sorted(types(c)-original_types),
        "baseline_semantic_diff_empty":not baseline,"original_av_keys":len(old),
        "removed_original_av":len(removed),"added_original_av":len(added),
        "removed_examples":removed[:30],"added_examples":added[:30],
        "original_reader_types":len(before),"candidate_reader_types":len(after),
        "missing_reader_permissions":missing,"extra_reader_permissions":extra,
        "runtime_verified":False,"selected_policy_verified":False}
    print("EPDC_RELEASE_SEMANTIC_COMPARISON "+json.dumps(report,sort_keys=True))
    need(not baseline,"released baseline semantic differences require review")
    need(not removed and not added,"original-type AV rules changed")
    need(not missing and not extra,"reader permission delta")
    print("EPDC_RELEASE_SEMANTIC_PREFLIGHT_PASS (binary categories supported by SETools; no runtime or release approval)")
