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
    "launcher":("0957744d32eb3c039d2f28c3bd8c705fda0f1771","apps/launcher",
                "org.ooonana.launcher",".HomeActivity","apps/launcher/tests/test_launcher.py"),
    "reader-hub":("4385997291d79468986a396321b8f6a0c9c6cd0f","apps/reader-hub",
                  "org.ooonana.readerhub",".MainActivity","apps/reader-hub/tests/run-host.sh"),
    "performance-endpoint":("d94a9919bd48fc266bf8011beff4ce98fd2dab1b","tools/performance/offline-endpoint",
                            "org.ooonana.performance.endpoint",".EndpointActivity","tools/performance/test_diagnostics.py"),
    "eink-backend-compile-only":("337511b88007a8a8639318af2843a91f04cfebb2","apps/eink-center",
                                 None,None,"apps/eink-center/tests/run-host.sh"),
}
# The mandatory Reader Hub host suite executes this repository-relative file.
# It must come from the same immutable source checkout, never the driver.
READER_INSPECTOR="docs/ooonana/apps/inspect_apk.py"
READER_INSPECTOR_BLOB="858d96d630a7ed50a7110ac1a17ab1227b7a89fa"

# The mandatory backend Python suite reads this external integration contract.
BACKEND_INTEGRATION="docs/ooonana/eink/integration.json"
BACKEND_INTEGRATION_BLOB="23123e9095d930a1175651044027b8c636d90683"
BACKEND_APP_FILE_COUNT=60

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
BACKEND_JAVA_BLOBS={
    "platform-contract/src/org/ooonana/platform/epdc/wire/AndroidParcelWire.java":"d981ab7b519193e05e278e897fb8c66513ff89e1",
    "platform-contract/src/org/ooonana/platform/epdc/wire/BrokerWire.java":"510269db69a26bb45dfe2d41f5aa4e4b3da9dd1b",
    "service-candidate/src/org/ooonana/eink/backend/BootReceiptProvider.java":"b77d099cf6392332f01b784a321e4e573c0eaf08",
    "service-candidate/src/org/ooonana/eink/backend/EpdcService.java":"e08d3b9b40b688e906928bb642339587fc50040b",
    "service-candidate/src/org/ooonana/eink/backend/LocalRuntimeEvidence.java":"507b154973cfc572dabd3b3fc18a09fbad6d1631",
    "service-candidate/src/org/ooonana/eink/backend/OwnerControlActivity.java":"2a3844f4b61a441f200bb13f45d4ffaf05317ef8",
    "service-candidate/src/org/ooonana/eink/backend/PlatformBinderPort.java":"15405450ac4743f3a99528eaec7b887a683e67bb",
    "service-candidate/src/org/ooonana/eink/backend/PlatformBinderReceiver.java":"6cdb1a2976c7746176fca01e4d1dd65a186c809f",
    "service-candidate/src/org/ooonana/eink/backend/PlatformEvents.java":"e70e7263b11aef1f7a33ad165f4521e0ec5aba93",
    "service-candidate/src/org/ooonana/eink/backend/PlatformPort.java":"b13d742a68c511336a049994e44ced908ace87c4",
    "service-candidate/src/org/ooonana/eink/backend/PlatformRuntime.java":"14b0dc2b0acef00dcb28049405d5088b928ebd74",
    "src/org/ooonana/eink/AsyncOperation.java":"a6a97a0f2a2d12c5917420f2da404384697201de",
    "src/org/ooonana/eink/BootEvidence.java":"9bc845c45a895ee3dcf941da02057041fa62d3f8",
    "src/org/ooonana/eink/BrightnessTransaction.java":"766fcef337ad7dec403278059a5a2260fc4b0483",
    "src/org/ooonana/eink/CandidateIdentity.java":"844eba3ccd368fa11b8811dfcc82e336309a0605",
    "src/org/ooonana/eink/CenterTile.java":"b6bfcc8947a98bc735255be24c97e198a8134940",
    "src/org/ooonana/eink/CompositorRefreshBridge.java":"9c830909f8f8dccf31f1c28a9ae8bf3e38ad611c",
    "src/org/ooonana/eink/DisplayBackend.java":"fbc2a465e15b48efcc54ff0c33a6cf26df970e60",
    "src/org/ooonana/eink/EpdcProtocol.java":"7c5ebd32d481a2efae254d2a4d7e973f65749200",
    "src/org/ooonana/eink/FocusFence.java":"7f1bb98a64310c4c431303a877a1748adf8e3376",
    "src/org/ooonana/eink/ForegroundCoordinator.java":"51670edcaed2932f553a5315be16e22a64c2b8f5",
    "src/org/ooonana/eink/ForegroundPlanner.java":"e951e6a6dd27b64d9e00c8d01f50e785f2557621",
    "src/org/ooonana/eink/GlobalBrightness.java":"b6f4920685d7954ae31ecc628fbd9506c577daba",
    "src/org/ooonana/eink/MainActivity.java":"f5560f900ccbc1203727eddfc1b45568d2d2ff38",
    "src/org/ooonana/eink/OwnerSession.java":"0dcbeba37d9efaa264f604202a87066d0fdb6b2d",
    "src/org/ooonana/eink/PlatformEvidence.java":"40245e9af81e11987663022e25ad1e469deb79ab",
    "src/org/ooonana/eink/Policy.java":"019a17543576dbb11e83f31cb8e13a0231260e2f",
    "src/org/ooonana/eink/PolicyStore.java":"2879fd0683a076e8836bf2de60f7b1dc72c0c377",
    "src/org/ooonana/eink/PropertyTransaction.java":"4827d8778c9696c2aec98fa22fde29b1c11ba7e6",
    "src/org/ooonana/eink/ReadingWatch.java":"c29e788f82db72185f21ce6693a2ee821659d5eb",
    "src/org/ooonana/eink/RecoveryEpoch.java":"cf177252c92a63edeb585bc7decf46220f76ad1a",
    "src/org/ooonana/eink/RecoveryRecord.java":"a94ac5ed8290159e36421f989e5fa5e1dc5ff685",
    "src/org/ooonana/eink/RefreshCompletion.java":"19b4fdcf968b17803a673d61f5fe9fb911976b32",
    "src/org/ooonana/eink/RollbackBudget.java":"9abc59dd0dc4b89d8b0058ba8c15f1420acf4bb5",
    "src/org/ooonana/eink/RuntimeEvidence.java":"f2994820ff55d179ad57ec8e325c52ce2f4c765a",
    "src/org/ooonana/eink/ServiceBackend.java":"18d451fb0a41fdbb167a444a53b27f13153c7ff3",
    "src/org/ooonana/eink/SessionFence.java":"064760c965b9f9837099e0e119371b40e1978fb4",
    "src/org/ooonana/eink/StateCodec.java":"911ff6c1cbff6930752499a664227dc9688b8883",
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
    if app=="reader-hub":
        verify_reader_closure(root,source)
    elif app=="eink-backend-compile-only":
        verify_backend_checkout(root,source)
    return source

def git_blob(path):
    need(path.is_file() and path.resolve()==path,"missing or symlinked canonical input")
    data=path.read_bytes()
    return hashlib.sha1(b"blob "+str(len(data)).encode()+b"\0"+data).hexdigest()

def verify_reader_closure(root,source):
    # Check materialized bytes, not just status: sparse/index flags can hide
    # missing files, and ignored files are not reported by ordinary status.
    inspector=root/READER_INSPECTOR
    for path in (inspector,*inspector.parents):
        if path==root:
            break
        need(not path.is_symlink(),"Reader Hub inspector symlink")
    need(git_blob(inspector)==READER_INSPECTOR_BLOB,"Reader Hub inspector blob mismatch")
    # The script directory participates in Python import resolution. Reject
    # every adjacent input, even ignored files, directories or dangling links.
    need(set(inspector.parent.iterdir())=={inspector},"Reader Hub inspector directory mismatch")
    relative=source.relative_to(root).as_posix()
    expected={}
    for row in git(root,"ls-tree","-r","HEAD","--",relative).splitlines():
        metadata,path=row.split("\t",1)
        mode,kind,digest=metadata.split()
        need(kind=="blob" and mode in ("100644","100755") and
             path.startswith(relative+"/"),"unexpected Reader Hub tree entry")
        expected[path]=digest
    actual={}
    for path in source.rglob("*"):
        need(not path.is_symlink(),"Reader Hub source symlink")
        if not path.is_dir():
            actual[path.relative_to(root).as_posix()]=git_blob(path)
    need(bool(expected) and actual==expected,"Reader Hub source closure mismatch")

def verify_backend_checkout(root,source):
    # Only the pinned app and integration JSON may be materialized. Git status
    # alone misses ignored inputs and paths hidden by sparse/index flags.
    relative=source.relative_to(root).as_posix()
    expected={}
    for row in git(root,"ls-tree","-r","HEAD","--",relative,BACKEND_INTEGRATION).splitlines():
        metadata,path=row.split("\t",1)
        mode,kind,digest=metadata.split()
        need(kind=="blob" and mode in ("100644","100755") and
             (path.startswith(relative+"/") or path==BACKEND_INTEGRATION),
             "unexpected backend tree entry")
        expected[path]=(mode,digest)
    need(len(expected)==BACKEND_APP_FILE_COUNT+1 and
         expected.get(BACKEND_INTEGRATION)==("100644",BACKEND_INTEGRATION_BLOB),
         "backend pinned input inventory mismatch")
    files={root/path:(mode,digest) for path,(mode,digest) in expected.items()}
    directories={parent for path in files for parent in path.parents
                 if parent!=root and root in parent.parents}
    seen=set()
    pending=[root]
    while pending:
        directory=pending.pop()
        for path in directory.iterdir():
            if path==root/".git":
                continue
            need(not path.is_symlink(),"backend checkout symlink")
            if path in directories:
                need(path.is_dir(),"backend checkout directory mismatch")
                pending.append(path)
            else:
                need(path in files and path.is_file(),"unexpected backend checkout input")
                mode,digest=files[path]
                need(git_blob(path)==digest and
                     bool(path.stat().st_mode & 0o111)==(mode=="100755"),
                     "backend checkout blob or executable mode mismatch")
                seen.add(path)
    need(seen==set(files),"backend checkout input missing")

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

def checked_reader_host(root):
    exact_checkout(root,"reader-hub")
    apk.run(*host_command(root,"reader-hub"))
    exact_checkout(root,"reader-hub")

def compiler_host_command(a,host):
    # Keep the shared compiler's existing argv interface and host gate. Only
    # Reader Hub re-enters this reviewed driver to check the pinned closure.
    if a.app!="reader-hub":
        return host
    return [sys.executable,Path(__file__).resolve(),"--reader-host-only",
            "--app",a.app,"--review-root",a.review_root,"--sdk",a.sdk,
            "--jdk",a.jdk,"--lock",a.lock,"--output",a.output]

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

def backend_source_groups(source):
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
    script=(source/"service-candidate/check-api27.sh").read_text()
    expected=re.findall(r"^for n in (.+); do$",script,re.M)
    need(len(expected)==1 and tuple(expected[0].split())==shared_names,"pinned script shared source order")
    groups={"client":client,"backend":shared+wire+backend}
    need((len(client),len(shared),len(wire),len(backend))==(27,20,2,9),"pinned source group counts")
    actual={p.relative_to(source).as_posix():git_blob(p) for p in client+wire+backend}
    need(actual==BACKEND_JAVA_BLOBS,"pinned complete Java source inventory mismatch")
    return groups

def compile_pinned_backend(source,sdk,jdk,actual):
    groups=backend_source_groups(source)
    with tempfile.TemporaryDirectory(prefix="reviewed-backend-compile-") as tmp:
        w=Path(tmp)
        boot,empty,stubs,compiler=apk.prepare_java8(sdk,jdk,actual,w/"compiler")
        for name,inputs in groups.items():
            out=w/name; out.mkdir()
            classes=apk.compile_java8(jdk,boot,empty,out,inputs,stubs)
            compiler[name]={"sources":{p.relative_to(source).as_posix():apk.sha(p) for p in inputs},
                            "classes":classes}
    need(backend_source_groups(source)==groups,"backend source groups changed")
    return compiler

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--app",choices=TARGETS,required=True)
    p.add_argument("--review-root",type=Path,required=True)
    p.add_argument("--sdk",type=Path,required=True)
    p.add_argument("--jdk",type=Path,required=True)
    p.add_argument("--lock",required=True)
    p.add_argument("--output",type=Path,required=True)
    p.add_argument("--reader-host-only",action="store_true",help=argparse.SUPPRESS)
    a=p.parse_args()
    need(not a.reader_host_only or a.app=="reader-hub","Reader Hub host wrapper only")
    need(os.environ.get("GITHUB_ACTIONS")=="true" and os.environ.get("RUNNER_ENVIRONMENT")=="github-hosted",
         "GitHub hosted runner only")
    source=exact_checkout(a.review_root,a.app)
    host=host_command(a.review_root,a.app)
    actual=apk.inventory(a.sdk,a.jdk)
    need(re.fullmatch("[0-9a-f]{64}",a.lock) and apk.digest(actual)==a.lock,"SDK/JDK lock mismatch")
    if a.reader_host_only:
        # Also validate the SDK lock on re-entry before the mandatory runner.
        # This path never compiles, packages, signs or emits a receipt.
        checked_reader_host(a.review_root)
        return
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
        need(exact_checkout(a.review_root,a.app)==source,"backend source root changed")
        compiler=compile_pinned_backend(source,a.sdk,a.jdk,actual)
        need(exact_checkout(a.review_root,a.app)==source and
             verify_backend_closure(source)==closure and not a.output.exists(),
             "compile-only source/output changed")
        print("REVIEWED_BACKEND_COMPILE_ONLY_PASS "+json.dumps({
              "source_commit":sha,"build_driver_commit":os.environ["GITHUB_SHA"],
              "sdk_lock_sha256":a.lock,"android_jar_sha256":actual["android_jar_sha256"],
              "canonical_backend_blobs":closure,"compiler":compiler,"apk_created":False,"hardware_verified":False,
              "production_authorized":False},sort_keys=True))
        return
    ordinary_manifest(source/"AndroidManifest.xml",a.app)
    apk.compile_apk(a.app,a.sdk,a.jdk,a.lock,a.output,source,compiler_host_command(a,host),sha,
                    allow_no_resources=a.app=="performance-endpoint")

if __name__=="__main__": main()
