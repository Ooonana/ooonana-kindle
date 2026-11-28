#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Compile separately reviewed source snapshots; never authorize deployment."""
import argparse
import importlib.util
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import sys
import xml.etree.ElementTree as ET

SPEC=importlib.util.spec_from_file_location("standalone",Path(__file__).with_name("standalone-apk.py"))
apk=importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(apk)

# Immutable HQ-accepted source revisions, not moving PR branch heads.
# The backend uses only the reviewed compile-only contract, no privileged APK.
TARGETS={
    "launcher":("436a3badce91cc360ba31697096fd9afc779a6a7","apps/launcher",
                "org.ooonana.launcher",".HomeActivity","apps/launcher/tests/test_launcher.py"),
    "reader-hub":("4385997291d79468986a396321b8f6a0c9c6cd0f","apps/reader-hub",
                  "org.ooonana.readerhub",".MainActivity","apps/reader-hub/tests/run-host.sh"),
    "performance-endpoint":("d94a9919bd48fc266bf8011beff4ce98fd2dab1b","tools/performance/offline-endpoint",
                            "org.ooonana.performance.endpoint",".EndpointActivity","tools/performance/test_diagnostics.py"),
    "eink-backend-compile-only":("337511b88007a8a8639318af2843a91f04cfebb2","apps/eink-center",
                                 None,None,"apps/eink-center/tests/run-host.sh"),
}
# Exact canonical shared v2 Git blob identities, independently matched against
# Team3 0e717d67 and Team5 337511b. Include executable test closure.
BACKEND_BLOBS={
    "platform-contract/src/org/ooonana/platform/epdc/wire/BrokerWire.java":"510269db69a26bb45dfe2d41f5aa4e4b3da9dd1b",
    "platform-contract/src/org/ooonana/platform/epdc/wire/AndroidParcelWire.java":"d981ab7b519193e05e278e897fb8c66513ff89e1",
    "platform-contract/tests/BrokerWireTest.java":"e37548dc22ff06cae355ace37d679ef577bb4337",
    "platform-contract/run-host.sh":"99307df187b04d2408584d50a75b7f5c5f88e6f5",
    "service-candidate/check-api27.sh":"bdde2298f9c1032db38fdd42964d4a1e917f7fee",
    "tests/run-host.sh":"85c15fd7c57e7c4fa1631608c69d916b9f38331d",
}
MAIN="android.intent.action.MAIN"
CAT="android.intent.category."
FILTERS={
    "launcher":{(MAIN,frozenset((CAT+"HOME",CAT+"DEFAULT"))),(MAIN,frozenset((CAT+"LAUNCHER",)))},
    "reader-hub":{(MAIN,frozenset((CAT+"LAUNCHER",))),
                  ("org.ooonana.readerhub.action.SHOW_RECENTS",frozenset((CAT+"DEFAULT",)))},
    "performance-endpoint":{(MAIN,frozenset((CAT+"LAUNCHER",)))},
}

def need(ok,message):
    apk.need(ok,message)

def git(root,*args):
    return subprocess.check_output(["git","-C",str(root),*args],text=True,timeout=30).strip()

def exact_checkout(root,app):
    sha,relative,*_=TARGETS[app]
    need(root.is_dir() and root.resolve()==root,"review checkout must be an absolute non-symlink directory")
    need(Path(git(root,"rev-parse","--show-toplevel"))==root,"unexpected review checkout root")
    need(git(root,"rev-parse","HEAD")==sha,"review source commit mismatch")
    need(not git(root,"status","--porcelain","--untracked-files=all"),"review source checkout is dirty")
    source=root/relative
    need(source.is_dir() and source.resolve()==source,"missing review source")
    for p in source.rglob("*"):
        need(not p.is_symlink(),"review source symlink")
    return source

def git_blob(path):
    need(path.is_file() and path.resolve()==path,"missing or symlinked canonical input")
    data=path.read_bytes()
    return hashlib.sha1(b"blob "+str(len(data)).encode()+b"\0"+data).hexdigest()

def verify_backend_closure(source):
    for relative,digest in BACKEND_BLOBS.items():
        need(git_blob(source/relative)==digest,"canonical backend source/test blob mismatch")
    actual={p.relative_to(source).as_posix() for p in (source/"platform-contract/src").rglob("*.java")}
    expected={p for p in BACKEND_BLOBS if p.startswith("platform-contract/src/")}
    need(actual==expected,"unexpected shared wire Java source closure")
    return dict(BACKEND_BLOBS)

def host_command(root,app):
    path=root/TARGETS[app][4]
    need(path.is_file() and path.resolve()==path,"missing mandatory host adapter input")
    # Launcher uses its existing unittest, including its Java model test.
    # Endpoint uses Team8's existing evidence/diagnostics host suite.
    return (["bash",path] if path.suffix==".sh" else [sys.executable,path])

def ordinary_manifest(path,app):
    _,relative,package,activity,_=TARGETS[app]
    need(app in FILTERS,"not an ordinary reviewed APK")
    apk.APPS[app]=(relative,package)
    apk.PERMISSIONS[app]=frozenset()
    apk.manifest(path,app)
    m=ET.parse(path).getroot()
    a=m.find("application")
    need([x.tag for x in a]==["activity"],"unexpected application component")
    act=a.find("activity")
    need(act.get(apk.NS+"name")==activity and act.get(apk.NS+"exported")=="true","activity identity")
    need(not any(x.tag!="intent-filter" for x in act),"unexpected activity child")
    filters=[]
    for f in act:
        need(not f.attrib and all(x.tag in ("action","category") and set(x.attrib)=={apk.NS+"name"}
                                  and not len(x) for x in f),"unexpected filter attributes or data")
        actions=[x.get(apk.NS+"name") for x in f.findall("action")]
        categories=[x.get(apk.NS+"name") for x in f.findall("category")]
        need(len(actions)==1 and len(categories)==len(set(categories)),"ambiguous activity filter")
        filters.append((actions[0],frozenset(categories)))
    need(len(filters)==len(set(filters)) and set(filters)==FILTERS[app],"activity filter contract")

def compile_pinned_backend(source,sdk,jdk,actual):
    # The immutable Team5 adapter is still hash-verified; mirror its exact
    # source groups, but use the shared locked compiler instead of its old
    # android.jar-only javac commands. No packaging or persistent output.
    shared_names=("Policy","PropertyTransaction","RecoveryEpoch","CandidateIdentity","OwnerSession",
                  "RollbackBudget","AsyncOperation","RuntimeEvidence","RecoveryRecord","SessionFence",
                  "PlatformEvidence","BootEvidence","FocusFence","ReadingWatch","StateCodec",
                  "EpdcProtocol","ForegroundPlanner","ForegroundCoordinator","CompositorRefreshBridge",
                  "RefreshCompletion")
    client=sorted((source/"src").rglob("*.java"))
    wire=sorted((source/"platform-contract/src").rglob("*.java"))
    backend=sorted((source/"service-candidate/src").rglob("*.java"))
    shared=[source/"src/org/ooonana/eink"/(n+".java") for n in shared_names]
    need(bool(client) and bool(backend) and len(wire)==2 and
         all(p.is_file() and p.resolve()==p for p in client+wire+backend+shared),"backend compile closure")
    with tempfile.TemporaryDirectory(prefix="reviewed-backend-compile-") as tmp:
        w=Path(tmp)
        boot,empty,stubs,compiler=apk.prepare_java8(sdk,jdk,actual,w/"compiler")
        for name,inputs in (("client",client),("backend",shared+wire+backend)):
            out=w/name; out.mkdir()
            classes=apk.compile_java8(jdk,boot,empty,out,inputs,stubs)
            compiler[name]={"sources":{p.relative_to(source).as_posix():apk.sha(p) for p in inputs},
                            "classes":classes}
    return compiler

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--app",choices=TARGETS,required=True)
    p.add_argument("--review-root",type=Path,required=True)
    p.add_argument("--sdk",type=Path,required=True)
    p.add_argument("--jdk",type=Path,required=True)
    p.add_argument("--lock",required=True)
    p.add_argument("--output",type=Path,required=True)
    a=p.parse_args()
    need(os.environ.get("GITHUB_ACTIONS")=="true" and os.environ.get("RUNNER_ENVIRONMENT")=="github-hosted",
         "GitHub hosted runner only")
    source=exact_checkout(a.review_root,a.app)
    host=host_command(a.review_root,a.app)
    actual=apk.inventory(a.sdk,a.jdk)
    need(re.fullmatch("[0-9a-f]{64}",a.lock) and apk.digest(actual)==a.lock,"SDK/JDK lock mismatch")
    sha=TARGETS[a.app][0]
    if a.app=="eink-backend-compile-only":
        # No packaging, signing, privileged installation or activation.
        closure=verify_backend_closure(source)
        need(not a.output.exists(),"compile-only output path must not exist")
        script=source/"service-candidate/check-api27.sh"
        need(script.is_file(),"missing reviewed backend compile contract")
        env=dict(os.environ,JAVA_HOME=str(a.jdk),PATH=str(a.jdk/"bin")+":"+os.environ["PATH"],
                 ANDROID_SDK_ROOT=str(a.sdk),APPROVED_ANDROID_JAR_SHA256=actual["android_jar_sha256"])
        apk.run(*host,env=env)
        compiler=compile_pinned_backend(source,a.sdk,a.jdk,actual)
        need(verify_backend_closure(source)==closure and not a.output.exists(),"compile-only source/output changed")
        print("REVIEWED_BACKEND_COMPILE_ONLY_PASS "+json.dumps({
              "source_commit":sha,"build_driver_commit":os.environ["GITHUB_SHA"],
              "sdk_lock_sha256":a.lock,"android_jar_sha256":actual["android_jar_sha256"],
              "canonical_backend_blobs":closure,"compiler":compiler,"apk_created":False,"hardware_verified":False,
              "production_authorized":False},sort_keys=True))
        return
    ordinary_manifest(source/"AndroidManifest.xml",a.app)
    apk.compile_apk(a.app,a.sdk,a.jdk,a.lock,a.output,source,host,sha,
                    allow_no_resources=a.app=="performance-endpoint")

if __name__=="__main__": main()
