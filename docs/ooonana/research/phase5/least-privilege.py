#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
# SPDX-License-Identifier: Apache-2.0
"""Audit accepted compiled candidate's inherited domain rules; no device/policy load."""
from collections import Counter, defaultdict
import hashlib
import json
import setools

BASE="8c3b42bc03ad320f5efa965d5ff897c52758f9f2482ba6c2ebe625c8b4781e03"
CAND="5feacdb6b8ccf3a3c11d3dfb4b4f42ae4affce50bd43c73dc12abb06f008339b"
D="ooonana_epdc_service"
P="ooonana_epdc_prop"
T=D+"_tmpfs"
U="untrusted_app"
def need(ok,msg):
    if not ok:raise ValueError(msg)
def names(xs):return {str(x) for x in xs}
def emit(name,value):
    print(name+" "+json.dumps(value,sort_keys=True))
def av(policy):
    out=defaultdict(set)
    for rule in policy.terules():
        k=str(rule.ruletype)
        if k not in ("allow","allowxperm","auditallow","auditallowxperm","dontaudit","dontauditxperm"):continue
        op=getattr(rule,"xperm_type","")
        perms={str(x) if not op else format(int(x),"04x") for x in rule.perms}
        for s in rule.source.expand():
            for t in rule.target.expand():
                out[(k,str(s),str(t),str(rule.tclass),op)].update(perms)
    return out
def projection(av,domain):
    # Normalize own domain and own ashmem/tmpfs type, retain real external types.
    def norm(t):
        return "@self" if t==domain else "@tmpfs" if t==domain+"_tmpfs" else t
    return {(k,norm(t),cls,op):p for (k,s,t,cls,op),p in av.items() if s==domain and k in ("allow","allowxperm")}
def groups(rows):
    g=defaultdict(lambda:{"pairs":0,"permission_count":0,"targets":set()})
    for (kind,s,t,cls,op),p in rows.items():
        a=g[(kind,cls,op)];a["pairs"]+=1;a["permission_count"]+=len(p);a["targets"].add(t)
    return [{"kind":k[0],"class":k[1],"operation":k[2],"pairs":v["pairs"],
             "permission_count":v["permission_count"],"distinct_targets":len(v["targets"])}
            for k,v in sorted(g.items())]
def audit(base,candidate):
    need(hashlib.sha256(base.read_bytes()).hexdigest()==BASE,"accepted baseline binary changed")
    need(hashlib.sha256(candidate.read_bytes()).hexdigest()==CAND,"accepted candidate binary changed")
    a,b=[setools.SELinuxPolicy(str(x)) for x in (base,candidate)]
    old=names(a.types());new=names(b.types())-old
    need(new=={D,P,T},"unexpected new types")
    attrs_a={str(x):names(x.expand()) for x in a.typeattributes()}
    attrs_b={str(x):names(x.expand()) for x in b.typeattributes()}
    roles_a={str(x):names(x.types()) for x in a.roles()}
    roles_b={str(x):names(x.types()) for x in b.roles()}
    def delta(a,b):
        need(a.keys()==b.keys(),"symbol set changed")
        return {k:{"added":sorted(b[k]-v),"removed":sorted(v-b[k])} for k,v in a.items() if v!=b[k]}
    attrs=delta(attrs_a,attrs_b);roles=delta(roles_a,roles_b)
    need(attrs=={"appdomain":{"added":[D],"removed":[]},"domain":{"added":[D],"removed":[]},"file_type":{"added":[T],"removed":[]},"property_type":{"added":[P],"removed":[]}},"attribute scope")
    need(len(roles)==1 and all(x=={"added":[D],"removed":[]} for x in roles.values()),"role scope")
    emit("EPDC_ROLE_ATTRIBUTE_DELTA",{"roles":roles,"attributes":attrs})
    x,y=av(a),av(b)
    old_projection={k:v for k,v in y.items() if k[1] in old and k[2] in old}
    need(x==old_projection,"old-type AV/xperm changes")
    incoming={k:v for k,v in y.items() if k[1] in old and k[2] in new}
    outgoing={k:v for k,v in y.items() if k[1] in new}
    emit("EPDC_EXPANDED_AV_GROUPS",{"old_keys":len(x),"incoming":groups(incoming),"outgoing":groups(outgoing)})
    expected=projection(x,U);actual=projection(y,D)
    extra={k:sorted(v-expected.get(k,set())) for k,v in actual.items() if v-expected.get(k,set())}
    missing={k:sorted(v-actual.get(k,set())) for k,v in expected.items() if v-actual.get(k,set())}
    # Log complete unique extra rows incl extended ioctl numbers, not all large
    # inherited sets; per-class summary of ordinary untrusted privileges absent.
    emit("EPDC_WRITER_VS_UNTRUSTED",{"extra":[[list(k),v] for k,v in sorted(extra.items())],
      "missing_groups":dict(Counter(k[2] for k in missing)),
      "extra_keys":len(extra),"missing_keys":len(missing)})
    # Minimum mandatory hard stops. These do not establish full confinement:
    # AOSP appdomain alone inherits app interactions, and other untrusted_app
    # restrictions are not inherited by this dedicated domain.
    forbidden=[]
    for (k,t,c,op),v in actual.items():
        if k!="allow":continue
        if (c in ("capability","capability2") or
            c=="security" and v & {"load_policy","setenforce","setbool","setsecparam"} or
            c=="blk_file" and v & {"open","read","write"} or
            c=="property_service" and t!=P and "set" in v or
            t=="selinuxfs" and c=="file" and v & {"write","append"}):
            forbidden.append([t,c,sorted(v)])
    need(not forbidden,"critical writer grant "+str(forbidden))
    need(not any(t.ispermissive for t in b.types()),"permissive")
    emit("EPDC_LEAST_PRIVILEGE_REVIEW",{"critical_checks_pass":True,"original_av_xperm_preserved":True,
          "new_domain_extras_require_review":len(extra),"approved":False,"runtime_verified":False})
