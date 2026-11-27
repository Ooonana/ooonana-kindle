#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
# SPDX-License-Identifier: Apache-2.0
"""Exact legal-name isolation using Oreo's finite alphabet and longest prefixes.

Research only. Generate append-only context rows from complete reviewed original
context inputs. No image/policy writes, init change or deployment authorization.
"""
import argparse
from pathlib import Path
import re
import string

ALPHABET=string.ascii_letters+string.digits+".-@:_"
KEYS=tuple("debug.pw3.epdc."+k for k in (
    "fast","a2","dither","direct_percent","page_percent","move_percent",
    "clean","contrast","exact","full_every","settle_ms"))
NEW="u:object_r:ooonana_epdc_prop:s0"
OLD="u:object_r:debug_prop:s0"

def need(ok,why):
    if not ok:raise ValueError(why)

def legal(s):
    return bool(s) and not s.startswith(".") and not s.endswith(".") and ".." not in s and all(c in ALPHABET for c in s)

def read_rows(files):
    rows={}
    for f in files:
        for line in Path(f).read_text(encoding="ascii").splitlines():
            words=line.split("#",1)[0].split()
            if not words:continue
            need(len(words)==2,"unsupported Oreo row")
            p,c=words
            need(p=="*" or all(x in ALPHABET for x in p),"invalid prefix")
            need(re.fullmatch(r"u:object_r:[a-zA-Z0-9_]+:s0",c),"invalid context")
            need(p not in rows,"duplicate original prefix: "+p)
            rows[p]=c
    need(rows.get("debug.")==OLD and "*" in rows,"incomplete original contexts")
    need(NEW not in rows.values(),"candidate type already present")
    return rows

def lookup(s,rows):
    # Equivalent to Oreo's descending-length prefix lookup for unique rows.
    for n in range(len(s),0,-1):
        if s[:n] in rows:
            return rows[s[:n]]
    need("*" in rows,"missing context")
    return rows["*"]

def generate(original):
    need(len(ALPHABET)==67 and len(set(ALPHABET))==67,"alphabet")
    need(len(KEYS)==11 and not any(a!=b and a.startswith(b) for a in KEYS for b in KEYS),
         "overlapping approved names")
    added={}
    for k in KEYS:
        need(k not in original and lookup(k,original)==OLD,"existing explicit key or unexpected label")
        added[k]=NEW
        for c in ALPHABET:
            shadow=k+c
            # Preserve a pre-existing exact shadow (including its old type).
            # Otherwise restore the original longest-prefix result there.
            if shadow not in original:
                added[shadow]=lookup(shadow,original)
    need(not original.keys() & added.keys(),"would overwrite original row")
    return added

def verify(original,added):
    candidate={**original,**added}
    need(all(candidate[p]==c for p,c in original.items()),"original rows changed")
    need({p for p,c in candidate.items() if c==NEW}==set(KEYS),"unexpected writer prefix")
    count=0
    for k in KEYS:
        need(legal(k) and lookup(k,candidate)==NEW,"approved key")
        for code in range(256):
            c=chr(code)
            if c not in ALPHABET:
                need(not legal(k+c+"x"),"illegal suffix admitted")
                continue
            # Every longer legal name begins with one of these 67 prefixes.
            # A longer original prefix still wins, since no original row
            # is removed and no deeper candidate row is introduced.
            shadow=k+c
            need(lookup(shadow,candidate)==lookup(shadow,original)!=NEW,"shadow mismatch")
            for tail in ("x","xyz","0","_more",".part",":x","@x"):
                s=shadow+tail
                if legal(s):
                    need(lookup(s,candidate)==lookup(s,original)!=NEW,"extended-name mismatch")
            count+=1
    # Check all original prefixes too, including longer overrides.
    for p in original:
        if p!="*" and p not in KEYS:
            need(lookup(p,candidate)==lookup(p,original),"original prefix changed")
    return count

def self_test():
    orig={"*":"u:object_r:default_prop:s0","debug.":OLD,
          "debug.pw3.epdc.fast_x":"u:object_r:other_prop:s0",
          "debug.pw3.epdc.a2x":"u:object_r:other_prop:s0"}
    rows=generate(orig)
    need(verify(orig,rows)==737,"shadow coverage")
    for key in KEYS:
        for c in ALPHABET:
            # Removing an added shadow must invalidate proof.
            p=key+c
            if p not in rows:continue
            bad=dict(rows);del bad[p]
            need(lookup(p,{**orig,**bad})==NEW,"missing shadow did not expose writer: "+p)
    # Exercise the full verifier's refusal separately, rather than performing
    # hundreds of redundant full-suite scans on the bounded runner.
    bad=dict(rows);del bad[KEYS[0]+"z"]
    try:verify(orig,bad)
    except ValueError:pass
    else:raise AssertionError("full verifier accepted incomplete guards")
    print("EPDC_GUARDED_CONTEXT_FIXTURES_PASS (existing exact/deeper overrides preserved; missing guards rejected)")

if __name__=="__main__":
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument("contexts",nargs="*",type=Path)
    ap.add_argument("--self-test",action="store_true")
    a=ap.parse_args()
    if a.self_test:self_test()
    if a.contexts:
        original=read_rows(a.contexts)
        rows=generate(original)
        count=verify(original,rows)
        # Output only the proposed rows; no active contexts are modified.
        print("EPDC_GUARDED_CONTEXTS_PASS original_rows=%d new_rows=%d legal_suffix_prefixes=%d"%
              (len(original),len(rows),count))
    need(a.self_test or a.contexts,"context files required")
