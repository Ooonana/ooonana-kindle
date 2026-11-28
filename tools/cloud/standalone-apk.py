#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
# SPDX-License-Identifier: Apache-2.0
"""Public SDK-only standalone Java APK lane. No AOSP, Gradle, signing keys or uploads."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import xml.etree.ElementTree as ET
import zipfile

ROOT=Path(__file__).resolve().parents[2]
NS="{http://schemas.android.com/apk/res/android}"
APPS={"eink-center":("apps/eink-center","org.ooonana.eink"),
      "english-keyboard":("apps/english-keyboard","org.ooonana.inputmethod.english")}
PERMISSIONS={"eink-center":frozenset(("android.permission.WRITE_SETTINGS",
                                      "org.ooonana.eink.backend.CONTROL_EPDC")),
             "english-keyboard":frozenset()}
PLATFORM="android-27"
BUILD_TOOLS="34.0.0"

def need(ok,msg):
    if not ok: raise ValueError(msg)

def sha(p):
    with p.open("rb") as f: return hashlib.file_digest(f,"sha256").hexdigest()

def canonical(x):
    return json.dumps(x,sort_keys=True,separators=(",",":")).encode()

def digest(x): return hashlib.sha256(canonical(x)).hexdigest()

def run(*args,**kw):
    return subprocess.run([str(x) for x in args],check=True,timeout=120,**kw)

def output(*args):
    return subprocess.check_output([str(x) for x in args],text=True,stderr=subprocess.STDOUT,timeout=30).strip()

def exact_permissions(names,app,where):
    need(len(names)==len(set(names)),where+": duplicate requested permission")
    need(set(names)==PERMISSIONS[app],where+": requested permissions mismatch: "+repr(sorted(names)))
    return sorted(names)

def source_permissions(m,app):
    names=[]
    for x in m:
        if x.tag.startswith("uses-permission"):
            need(x.tag=="uses-permission" and set(x.attrib)=={NS+"name"} and not len(x),
                 "unsupported conditional/qualified permission declaration")
            names.append(x.attrib[NS+"name"])
        else:
            need(x.tag not in ("permission","permission-tree","permission-group","instrumentation"),
                 "permission declaration or instrumentation requires separate review")
    return exact_permissions(names,app,"source manifest")

def compiled_permissions(badging,app):
    """Parse complete aapt2 badging permission lines; reject unknown variants.
    No substring-based acceptance, maxSdk filters, duplicates or implied grants.
    """
    names=[]
    for line in badging.splitlines():
        line=line.strip()
        if line.startswith(("uses-permission","uses-implied-permission","permission:","permission-group:","permission-tree:")):
            match=re.fullmatch(r"uses-permission: name='([^']+)'",line)
            need(match is not None,"unexpected compiled permission record: "+line)
            names.append(match.group(1))
    return exact_permissions(names,app,"compiled APK")

def validate_badging(badging,app):
    package=APPS[app][1]
    lines=badging.splitlines()
    package_lines=[line for line in lines if line.startswith("package:")]
    need(len(package_lines)==1 and re.match(r"^package: name='"+re.escape(package)+r"'(?: |$)",package_lines[0]),
         "compiled APK package")
    for field in ("sdkVersion","targetSdkVersion"):
        need([line for line in lines if line.startswith(field+":")]==[field+":'27'"],"compiled APK "+field)
    return compiled_permissions(badging,app)

def manifest(path,app):
    m=ET.parse(path).getroot()
    need(m.tag=="manifest" and m.attrib.get("package")==APPS[app][1],"independent package ID")
    need(NS+"sharedUserId" not in m.attrib,"shared UID forbidden")
    uses=m.findall("uses-sdk")
    need(len(uses)==1 and uses[0].get(NS+"minSdkVersion")=="27" and uses[0].get(NS+"targetSdkVersion")=="27","API 27 manifest")
    source_permissions(m,app)
    application=m.findall("application")
    need(len(application)==1 and application[0].get(NS+"debuggable","false")=="false" and
         application[0].get(NS+"allowBackup")=="false" and application[0].get(NS+"persistent","false")=="false","application safety")
    for service in application[0].findall("service"):
        exported=service.get(NS+"exported")
        need(exported in ("true","false"),"service must declare exported explicitly")
        if exported=="true":
            need(service.get(NS+"permission")==("android.permission.BIND_QUICK_SETTINGS_TILE" if app=="eink-center" else "android.permission.BIND_INPUT_METHOD"),"exported service permission")
    need(not any(application[0].findall(tag) for tag in ("provider","receiver","uses-library","uses-native-library")),"provider/receiver or external library needs separate review")
    return m.attrib["package"]

def tree_hash(root):
    need(root.is_dir(),"SDK directory missing: "+str(root))
    items={}
    for p in sorted(root.rglob("*")):
        if p.is_symlink():
            need(p.resolve().is_relative_to(root.resolve()),"SDK external symlink")
            items[str(p.relative_to(root))]={"link":os.readlink(p),"sha256":sha(p) if p.is_file() else None}
        elif p.is_file():
            items[str(p.relative_to(root))]=sha(p)
    need(bool(items),"empty SDK directory")
    return digest(items)

def inventory(sdk,jdk):
    platform=sdk/"platforms"/PLATFORM
    bt=sdk/"build-tools"/BUILD_TOOLS
    for p in (platform/"android.jar",bt/"aapt2",bt/"d8",bt/"zipalign",bt/"apksigner",jdk/"bin/javac",jdk/"bin/java",jdk/"lib/modules"):
        need(p.is_file(),"missing SDK/JDK input "+str(p))
    javac=output(jdk/"bin/javac","-version")
    need(re.match(r"javac 17(?:\.|$)",javac),"JDK 17 required")
    props=(bt/"source.properties").read_text()
    need(re.search(r"^Pkg.Revision\s*=\s*34\.0\.0\s*$",props,re.M),"build tools version")
    return {"schema":1,"compile_sdk":27,"build_tools":BUILD_TOOLS,"platform_properties":(platform/"source.properties").read_text(),
            "platform_tree_sha256":tree_hash(platform),"build_tools_tree_sha256":tree_hash(bt),
            "android_jar_sha256":sha(platform/"android.jar"),"javac_version":javac,"java_version":output(jdk/"bin/java","-version"),
            "javac_sha256":sha(jdk/"bin/javac"),"java_sha256":sha(jdk/"bin/java"),"jdk_modules_sha256":sha(jdk/"lib/modules")}

def source_dir(app):
    source=ROOT/APPS[app][0]
    need(source.is_dir() and source.resolve()==source,"app missing or symlink: "+APPS[app][0])
    for p in source.rglob("*"):
        need(not p.is_symlink(),"app symlink")
    manifest(source/"AndroidManifest.xml",app)
    return source

def validate_sources():
    for app in APPS:
        path=source_dir(app)/"AndroidManifest.xml"
        print("INTEGRATED_APK_SOURCE_PASS "+json.dumps({"app":app,"package":APPS[app][1],
            "source_path":APPS[app][0],"manifest_sha256":sha(path),"permissions":sorted(PERMISSIONS[app])},sort_keys=True))

def build(app,sdk,jdk,lock,out):
    validate_sources()
    source=source_dir(app)
    return compile_apk(app,sdk,jdk,lock,out,source,
                       ["bash",source/"tests/run-host.sh"],os.environ["GITHUB_SHA"])

def compile_apk(app,sdk,jdk,lock,out,source,host_command,source_commit,allow_no_resources=False):
    # The caller must first validate the exact reviewed source directory and
    # mandatory host-test adapter. Ordinary builds retain their original gate.
    need(re.fullmatch(r"[0-9a-f]{40}",source_commit),"exact source commit required")
    need(bool(host_command),"mandatory host tests")
    actual=inventory(sdk,jdk)
    need(re.fullmatch("[0-9a-f]{64}",lock or "") and digest(actual)==lock,"SDK/JDK lock mismatch; review inventory first")
    package=manifest(source/"AndroidManifest.xml",app)
    java=sorted((source/"src").rglob("*.java"))
    need(bool(java) and all(p.is_file() and not p.is_symlink() and p.resolve().is_relative_to(source) for p in java),"source files")
    bt=sdk/"build-tools"/BUILD_TOOLS
    jar=sdk/"platforms"/PLATFORM/"android.jar"
    out.mkdir(parents=True,exist_ok=False)
    with tempfile.TemporaryDirectory(prefix="apk-compile-") as tmp:
        w=Path(tmp)
        (w/"classes").mkdir(); (w/"dex").mkdir(); (w/"gen").mkdir()
        run(*host_command,env=dict(os.environ,JAVA_HOME=str(jdk),PATH=str(jdk/"bin")+":"+os.environ["PATH"]))
        resources=[]
        if (source/"res").is_dir():
            need(not allow_no_resources,"unexpected resources in resource-free endpoint")
            run(bt/"aapt2","compile","--dir",source/"res","-o",w/"resources.zip")
            resources=[w/"resources.zip"]
        else:
            need(allow_no_resources,"missing app resources")
        run(bt/"aapt2","link","-I",jar,"--manifest",source/"AndroidManifest.xml","--java",w/"gen","-o",w/"resources.apk",*resources)
        generated=sorted((w/"gen").rglob("*.java"))
        run(jdk/"bin/javac","-encoding","UTF-8","-source","8","-target","8","-bootclasspath",jar,"-d",w/"classes",*java,*generated)
        with zipfile.ZipFile(w/"classes.jar","x") as z:
            for p in sorted((w/"classes").rglob("*.class")):
                z.writestr(zipfile.ZipInfo(p.relative_to(w/"classes").as_posix(),(1980,1,1,0,0,0)),p.read_bytes())
        run(bt/"d8","--min-api","27","--lib",jar,"--output",w/"dex",w/"classes.jar",env=dict(os.environ,JAVA_HOME=str(jdk),PATH=str(jdk/"bin")+":"+os.environ["PATH"]))
        dex=list((w/"dex").glob("*.dex"))
        need([p.name for p in dex]==["classes.dex"],"single dex expected")
        with zipfile.ZipFile(w/"resources.apk","a") as z:
            z.writestr(zipfile.ZipInfo("classes.dex",(1980,1,1,0,0,0)),dex[0].read_bytes())
        apk=out/(app+"-unsigned.apk")
        run(bt/"zipalign","-f","4",w/"resources.apk",apk)
        run(bt/"zipalign","-c","4",apk)
        badging=output(bt/"aapt2","dump","badging",apk)
        requested=validate_badging(badging,app)
        print("COMPILED_APK_PERMISSIONS_PASS "+json.dumps({"app":app,"permissions":requested},sort_keys=True))
        with zipfile.ZipFile(apk) as z:
            names=z.namelist()
            need(len(names)==len(set(names)) and "classes.dex" in names and "AndroidManifest.xml" in names and z.testzip() is None,"APK ZIP")
            need(not any(n.startswith(("lib/","META-INF/")) for n in names),"unexpected native/signature files")
        # An ephemeral signing smoke test verifies Android 8.1 signature compatibility,
        # not a distribution identity. Key and signed APK remain in temporary storage.
        key=w/"smoke.p12"; signed=w/"smoke.apk"
        run(jdk/"bin/keytool","-genkeypair","-alias","smoke","-keystore",key,"-storetype","PKCS12",
            "-storepass","temporary-only","-keypass","temporary-only","-dname","CN=Ephemeral CI only",
            "-keyalg","RSA","-keysize","2048","-validity","2")
        run(bt/"apksigner","sign","--ks",key,"--ks-pass","pass:temporary-only","--key-pass","pass:temporary-only",
            "--min-sdk-version","27","--out",signed,apk,env=dict(os.environ,JAVA_HOME=str(jdk),PATH=str(jdk/"bin")+":"+os.environ["PATH"]))
        signer=output(bt/"apksigner","verify","--min-sdk-version","27","--verbose","--print-certs",signed)
        need("Verifies" in signer and "Verified using v2 scheme (APK Signature Scheme v2): true" in signer,"API27 signing smoke")
        print(signer)
        need(validate_badging(output(bt/"aapt2","dump","badging",signed),app)==requested,"signed APK permissions changed")
    record={"schema":1,"kind":"unsigned-standalone-apk","app":app,"package":package,"source_commit":source_commit,
            "source_path":APPS[app][0],"requested_permissions":requested,"source_manifest_sha256":sha(source/"AndroidManifest.xml"),"toolchain_lock_sha256":lock,"toolchain":actual,"bytes":apk.stat().st_size,"sha256":sha(apk),
            "ephemeral_signing_smoke_pass":True,"distribution_signed":False,"hardware_verified":False}
    if source_commit != os.environ["GITHUB_SHA"]:
        record["build_driver_commit"]=os.environ["GITHUB_SHA"]
    (out/"receipt.json").write_text(json.dumps(record,indent=2,sort_keys=True)+"\n")
    print("STANDALONE_APK_PASS "+json.dumps(record,sort_keys=True))

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("stage",choices=["inventory","build","check-source","check-sources"])
    p.add_argument("--app",choices=APPS,default="eink-center")
    p.add_argument("--sdk",type=Path)
    p.add_argument("--jdk",type=Path)
    p.add_argument("--lock",default="")
    p.add_argument("--output",type=Path)
    a=p.parse_args()
    need(os.environ.get("GITHUB_ACTIONS")=="true" and os.environ.get("RUNNER_ENVIRONMENT")=="github-hosted","GitHub hosted runner only")
    if a.stage=="check-sources":
        validate_sources()
        return
    if a.stage=="check-source":
        print("APK_SOURCE_PASS "+str(source_dir(a.app).relative_to(ROOT))+" "+APPS[a.app][1])
        return
    need(a.sdk is not None and a.jdk is not None,"SDK and JDK required")
    if a.stage=="inventory":
        validate_sources()
        actual=inventory(a.sdk,a.jdk)
        print("SDK_INVENTORY "+json.dumps(actual,sort_keys=True))
        print("SDK_LOCK_SHA256 "+digest(actual))
    else:
        need(a.output is not None,"output required")
        build(a.app,a.sdk,a.jdk,a.lock,a.output)

if __name__=="__main__": main()
