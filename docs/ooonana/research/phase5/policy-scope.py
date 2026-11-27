#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
# SPDX-License-Identifier: Apache-2.0
"""Research-only policy query contract; NOT a compiler or deployment tool.

Checks a future compiled policy. Full source neverallows, policy/metadata diff,
cert mapping, context resolution and runtime authorization are separate gates.
"""
import argparse
import json
from pathlib import Path
import re
import subprocess

DOMAIN = "ooonana_epdc_service"
PROP = "ooonana_epdc_prop"
FIELDS = ("fast", "a2", "dither", "direct_percent", "page_percent",
          "move_percent", "clean", "contrast", "exact", "full_every", "settle_ms")
KEYS = tuple("debug.pw3.epdc."+x for x in FIELDS)
# In Oreo property_lookup() uses longest prefix (strncmp), not an exact match.
# Eleven full-name prefixes still match suffix-appended names. A typed endpoint
# must reject all other names; exact enforcement against a compromised writer
# needs an additional property-service deny gate, not an invented 'exact' syntax.
def label(key, rows):
    candidates = [x for x in rows if x[0] == "*" or key.startswith(x[0])]
    if not candidates:
        raise ValueError("missing property context")
    length = max(len(p) if p!="*" else -1 for p,_ in candidates)
    types = {t for p,t in candidates if (len(p) if p!="*" else -1)==length}
    if len(types)!=1:
        raise ValueError("ambiguous property context")
    return types.pop()

def require(ok, reason):
    if not ok:
        raise ValueError(reason)

def run(*args):
    p = subprocess.run([str(x) for x in args], capture_output=True, text=True,
                       check=True, timeout=20)
    require(not p.stderr.strip(), "policy tool diagnostic")
    return p.stdout.strip()

def query(policy, *args):
    lines = [s.strip() for s in run("sesearch","--allow",*args,policy).splitlines() if s.strip()]
    require(all(s.startswith("allow ") and s.endswith(";") for s in lines),
            "unexpected/conditional rule output")
    return lines

def verify(policy):
    require(policy.is_file() and not policy.is_symlink() and
            0 < policy.stat().st_size <= 16*1024*1024, "policy input")
    with policy.open("rb") as p:
        require(p.read(4)==bytes.fromhex("8cff7cf9"), "SELinux binary required")
    allowed = "allow "+DOMAIN+" "+PROP+":property_service set;"
    writer = query(policy,"-s",DOMAIN,"-c","property_service","-p","set")
    # Fail closed on extra concrete or attribute-based grants. Any different
    # compiler representation needs reviewed expanded analysis, not bypass.
    require(set(writer)=={allowed}, "writer has other grants or wrong scope: "+str(writer))
    others = query(policy,"-t",PROP,"-c","property_service","-p","set")
    require(set(others)=={allowed,"allow init property_type:property_service set;"},
            "unexpected additional EPDC writer: "+str(others))
    read = query(policy,"-s","surfaceflinger","-t",PROP,"-c","file","-p","read")
    require(bool(read), "SurfaceFlinger lacks property read")
    require(bool(query(policy,"-s",DOMAIN,"-t","init","-c","unix_stream_socket","-p","connectto")),
            "missing property service connection")
    require(bool(query(policy,"-s",DOMAIN,"-t","property_socket","-c","sock_file","-p","write")),
            "missing property socket write")
    permissive = run("seinfo",policy,"--permissive")
    require(re.search(r"Permissive Types:\s*0\s*$",permissive) is not None,
            "permissive domains or unrecognized output")
    print("EPDC_CANDIDATE_SCOPE_PASS "+json.dumps({"writer_set_rules":writer,
          "epdc_set_rules":others,"surfaceflinger_read_rules":read,
          "policy_contexts_verified":False,"exact_name_guard_verified":False,
          "full_diff_verified":False,"runtime_verified":False}))

def self_test():
    rows = [("debug.","debug_prop"),("*","default_prop")]+[(k,PROP) for k in KEYS]
    require(len(KEYS)==11 and len(set(KEYS))==11,"allowlist")
    require(all(label(k,rows)==PROP for k in KEYS),"intended labels")
    require(label("debug.pw3.epdc.fast_extra",rows)==PROP,
            "Oreo prefix limitation must not be hidden")
    require(label("debug.pw3.epdc.unknown",rows)=="debug_prop","unlisted namespace")
    require(label("debug.other",rows)=="debug_prop","unrelated debug property")
    require("debug.pw3.epdc.fast_extra" not in KEYS,"typed endpoint rejects suffix")
    try:
        label(KEYS[0],rows+[(KEYS[0],"other_prop")])
    except ValueError:
        print("EPDC_PREFIX_FIXTURES_PASS (exact-name limitation demonstrated)")
        return
    raise AssertionError("ambiguous context accepted")

if __name__ == "__main__":
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument("policy",type=Path,nargs="?")
    ap.add_argument("--self-test",action="store_true")
    a=ap.parse_args()
    if a.self_test:self_test()
    if a.policy:verify(a.policy)
    require(a.self_test or a.policy,"policy required")
