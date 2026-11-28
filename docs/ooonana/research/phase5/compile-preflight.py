#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
# SPDX-License-Identifier: Apache-2.0
"""Isolated source-policy preflight, not a production build or device deploy.
Run on GitHub hosted runner. No image downloads or policy loads.
"""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import setools

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]
PIN = "35d0550022a1a3ea3e077b3292065688c90bf98c"
D = "ooonana_epdc_service"
P = "ooonana_epdc_prop"
PATTERNS = ("security_classes","initial_sids","access_vectors","global_macros",
            "neverallow_macros","mls_macros","mls_decl","mls","policy_capabilities",
            "te_macros","attributes","ioctl_defines","ioctl_macros","*.te",
            "roles_decl","roles","users","initial_sid_contexts","fs_use",
            "genfs_contexts","port_contexts")

def need(ok, why):
    if not ok:
        raise ValueError(why)

def cmd(*args, timeout=45, reject=False):
    p = subprocess.run([str(x) for x in args], capture_output=True, timeout=timeout)
    if reject:
        need(p.returncode != 0 and b"neverallow" in p.stderr.lower(),
             "expected actual neverallow compiler failure")
        return
    if p.returncode:
        sys.stderr.write(p.stderr.decode(errors="replace")[-6000:])
        raise RuntimeError("command failed: " + str(args[0]))
    return p.stdout

def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

def writes(policy):
    p=setools.SELinuxPolicy(str(policy))
    pairs=set()
    for rule in p.terules():
        if str(rule.ruletype)!="allow" or str(rule.tclass)!="property_service" or "set" not in rule.perms:
            continue
        pairs.update((str(s),str(t)) for s in rule.source.expand() for t in rule.target.expand())
    return pairs

def check_scope(base, candidate):
    a,b=writes(base),writes(candidate)
    # All original effective property-service set grants must survive. Only
    # two newly introduced concrete pairs are allowed (init and narrow writer).
    need(a<=b, "existing property-service grants removed")
    need(b-a=={("init",P),(D,P)}, "unexpected property-service delta: "+str(sorted(b-a)))
    need({t for s,t in b if s==D}=={P}, "writer scope")
    need({s for s,t in b if t==P}=={"init",D}, "unexpected EPDC writer")
    p=setools.SELinuxPolicy(str(candidate))
    need(not any(t.ispermissive for t in p.types()), "permissive domain")
    for s,t,cls,perm in [(D,"init","unix_stream_socket","connectto"),
                         (D,"property_socket","sock_file","write"),
                         ("surfaceflinger",P,"file","read")]:
        q=setools.TERuleQuery(p,ruletype=["allow"],source=s,target=t,tclass=[cls],perms=[perm])
        need(any(q.results()), "missing transport/reader allow: "+s+" "+cls)
    print("EPDC_PROPERTY_DELTA_PASS "+json.dumps({"existing_pairs":len(a),"new_pairs":sorted(b-a),
          "all_other_property_set_pairs_preserved":True,"runtime_verified":False}))

def compile_cil(source, out, reject=False):
    cmd("secilc","-M","true","-G","-c","30",source,"-o",out,"-f","/dev/null",reject=reject)

def fixture(work):
    # Explicit miniature policy: real compiler and real policy queries, not
    # Android production policy. Preserve a shell/system_app debug grant.
    common="""(class property_service (set))
(class file (read open))
(class sock_file (write))
(class unix_stream_socket (connectto))
(classorder (property_service file sock_file unix_stream_socket))
(sid kernel)
(sidorder (kernel))
(mls true)
(sensitivity s0)
(sensitivityorder (s0))
(level low (s0))
(levelrange lr (low low))
(type init)
(type shell)
(type system_app)
(type untrusted_app)
(type surfaceflinger)
(type property_socket)
(type debug_prop)
(typeattribute property_type)
(typeattributeset property_type (debug_prop))
(role system_r)
(roletype system_r init)
(user system_u)
(userrole system_u system_r)
(userlevel system_u low)
(userrange system_u lr)
(sidcontext kernel (system_u system_r init lr))
(allow init property_type (property_service (set)))
(allow shell debug_prop (property_service (set)))
(allow system_app debug_prop (property_service (set)))
"""
    delta="""(type ooonana_epdc_service)
(type ooonana_epdc_prop)
(typeattributeset property_type (ooonana_epdc_prop))
(allow ooonana_epdc_service ooonana_epdc_prop (property_service (set)))
(allow ooonana_epdc_service init (unix_stream_socket (connectto)))
(allow ooonana_epdc_service property_socket (sock_file (write)))
(allow surfaceflinger ooonana_epdc_prop (file (read open)))
(typeattribute forbidden_writer_targets)
(typeattributeset forbidden_writer_targets (and (property_type) (not (ooonana_epdc_prop))))
(typeattribute forbidden_epdc_writers)
(typeattributeset forbidden_epdc_writers (shell system_app untrusted_app surfaceflinger))
(neverallow ooonana_epdc_service forbidden_writer_targets (property_service (set)))
(neverallow forbidden_epdc_writers ooonana_epdc_prop (property_service (set)))
"""
    baseline=work/"fixture-base.cil"; baseline.write_text(common)
    candidate=work/"fixture-new.cil"; candidate.write_text(common+delta)
    a,b=work/"fixture-base.bin",work/"fixture-new.bin"
    compile_cil(baseline,a); compile_cil(candidate,b)
    check_scope(a,b)
    for i, bad in enumerate([
        "(allow ooonana_epdc_service debug_prop (property_service (set)))",
        "(allow untrusted_app ooonana_epdc_prop (property_service (set)))",
        "(allow shell ooonana_epdc_prop (property_service (set)))",
        "(allow system_app ooonana_epdc_prop (property_service (set)))",
    ]):
        f=work/("fixture-denied"+str(i)+".cil")
        f.write_text(common+delta+bad+"\n")
        compile_cil(f,work/"rejected.bin",reject=True)
    print("EPDC_COMPILED_FIXTURES_PASS 2 binaries / 4 compiler neverallow rejections")

def source_preflight(repo,work,ramdisk=None):
    # Direct combined source preflight; NOT the exact Android.mk versioned
    # platform/nonplatform build graph, and not a reconstructed release policy.
    need(cmd("git","-C",repo,"rev-parse","HEAD").decode().strip()==PIN,"AOSP revision")
    dirs=[repo/"public",repo/"private",ROOT/"device/amazon/pw3/sepolicy-private",
          repo/"vendor",ROOT/"device/amazon/pw3/sepolicy"]
    files=[f for pattern in PATTERNS for d in dirs for f in sorted(d.glob(pattern)) if f.is_file()]
    need(len(files)>200 and len(set(files))==len(files),"source graph")
    hashes={str(f):sha(f) for f in files}
    print("EPDC_SOURCE_INPUTS "+json.dumps({"count":len(files),"aosp":PIN,"device_files":
          {str(f.relative_to(ROOT)):sha(f) for f in files if ROOT in f.parents}},sort_keys=True))
    flags=["-D","mls_num_sens=1","-D","mls_num_cats=1024",
           "-D","target_build_variant=user","-D","target_with_dexpreopt=true",
           "-D","target_arch=arm","-D","target_with_asan=false","-D","target_full_treble=false","-s"]
    frag=HERE/"writer-proposal.te"
    # Add proposal to the *.te group (before role/user declarations).
    idx=max(i for i,f in enumerate(files) if f.suffix==".te")+1
    for name,inputs in [("base",files),("candidate",files[:idx]+[frag]+files[idx:])]:
        conf=work/(name+".conf"); cil=work/(name+".cil"); binary=work/(name+".bin")
        conf.write_bytes(cmd("m4",*flags,*inputs))
        cmd("checkpolicy","-M","-C","-c","30","-o",cil,conf)
        with cil.open("ab") as stream:
            stream.write(b"\n"+(repo/"private/technical_debt.cil").read_bytes())
        compile_cil(cil,binary)
        print("EPDC_SOURCE_PREFLIGHT_BINARY "+json.dumps({"stage":name,"bytes":binary.stat().st_size,"sha256":sha(binary)}))
    need(all(sha(Path(f))==h for f,h in hashes.items()),"original source mutated")
    check_scope(work/"base.bin",work/"candidate.bin")
    print("EPDC_SOURCE_PREFLIGHT_PASS (direct combined source only; release equivalence not established)")
    import importlib.util
    spec=importlib.util.spec_from_file_location("least_privilege",HERE/"least-privilege.py")
    least=importlib.util.module_from_spec(spec);spec.loader.exec_module(least)
    least.audit(work/"base.bin",work/"candidate.bin")
    if ramdisk is not None:
        import importlib.util
        spec=importlib.util.spec_from_file_location("semantic_compare",HERE/"semantic-compare.py")
        audit=importlib.util.module_from_spec(spec);spec.loader.exec_module(audit)
        audit.compare(audit.release(ramdisk,work),work/"base.bin",work/"candidate.bin")

if __name__=="__main__":
    need(os.environ.get("GITHUB_ACTIONS")=="true" and
         os.environ.get("RUNNER_ENVIRONMENT")=="github-hosted" and os.geteuid()!=0,
         "isolated hosted CI only")
    need(len(sys.argv) in (2,3),"pinned AOSP policy checkout and optional exact release ramdisk")
    with tempfile.TemporaryDirectory(prefix="epdc-source-") as tmp:
        work=Path(tmp)
        fixture(work)
        source_preflight(Path(sys.argv[1]).resolve(),work,Path(sys.argv[2]).resolve() if len(sys.argv)==3 else None)
