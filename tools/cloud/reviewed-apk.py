#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Compile separately reviewed source snapshots; never authorize deployment."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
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
    "eink-backend-compile-only":("5cd3ac7af60d55d60df31d21a37c634642a02a6b","apps/eink-center",
                                 None,None,"apps/eink-center/tests/run-host.sh"),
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
        script=source/"service-candidate/check-api27.sh"
        need(script.is_file(),"missing reviewed backend compile contract")
        env=dict(os.environ,JAVA_HOME=str(a.jdk),PATH=str(a.jdk/"bin")+":"+os.environ["PATH"],
                 ANDROID_SDK_ROOT=str(a.sdk),APPROVED_ANDROID_JAR_SHA256=actual["android_jar_sha256"])
        apk.run(*host,env=env)
        apk.run("bash",script,env=env)
        print("REVIEWED_BACKEND_COMPILE_ONLY_PASS "+json.dumps({
              "source_commit":sha,"build_driver_commit":os.environ["GITHUB_SHA"],
              "sdk_lock_sha256":a.lock,"apk_created":False,"hardware_verified":False,
              "production_authorized":False},sort_keys=True))
        return
    ordinary_manifest(source/"AndroidManifest.xml",a.app)
    apk.compile_apk(a.app,a.sdk,a.jdk,a.lock,a.output,source,host,sha,
                    allow_no_resources=a.app=="performance-endpoint")

if __name__=="__main__": main()
