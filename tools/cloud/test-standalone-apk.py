#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
# SPDX-License-Identifier: Apache-2.0
"""No SDK downloads: source-manifest and compiled badging parser contract tests.
Real manifests are mandatory, with a pinned Team 5 checkout until integration.
"""
import argparse
import importlib.util
from pathlib import Path
import tempfile
import xml.etree.ElementTree as ET

spec=importlib.util.spec_from_file_location("apk",Path(__file__).with_name("standalone-apk.py"))
a=importlib.util.module_from_spec(spec);spec.loader.exec_module(a)
p=argparse.ArgumentParser()
p.add_argument("--eink-manifest",type=Path,help="Actual reviewed Team 5 manifest, if not yet merged")
args=p.parse_args()
a.need(a.APPS["english-keyboard"]==("apps/english-keyboard","org.ooonana.inputmethod.english"),"canonical keyboard path")
actual={}
for app,(relative,package) in a.APPS.items():
    path=a.ROOT/relative/"AndroidManifest.xml"
    if app=="eink-center" and not path.is_file():
        a.need(args.eink_manifest is not None,"actual Team 5 manifest required before merge")
        path=args.eink_manifest
    else:
        a.need(a.source_dir(app)==a.ROOT/relative,"actual integrated source path")
    a.need(path.is_file() and not path.is_symlink(),"missing actual manifest")
    a.need(a.manifest(path,app)==package,"actual manifest contract")
    actual[app]=path.read_text()
    print("ACTUAL_APK_MANIFEST_PASS "+app+" "+package+" sha256="+a.sha(path)+" permissions="+repr(sorted(a.PERMISSIONS[app])))

source_negatives=0
badging_negatives=0
with tempfile.TemporaryDirectory() as d:
    path=Path(d)/"AndroidManifest.xml"
    def reject_source(app,xml,label):
        global source_negatives
        path.write_text(xml)
        try: a.manifest(path,app)
        except ValueError: source_negatives+=1
        else: raise AssertionError("accepted unsafe source: "+label)

    def mutated(app,change):
        root=ET.fromstring(actual[app]);change(root)
        return ET.tostring(root,encoding="unicode")

    def add_perm(root,name,tag="uses-permission",extra=None):
        ET.SubElement(root,tag,{a.NS+"name":name,**(extra or {})})

    def remove_perm(root,name):
        root.remove(next(x for x in root.findall("uses-permission") if x.get(a.NS+"name")==name))

    for app in a.APPS:
        reject_source(app,mutated(app,lambda r:r.set("package","com.android.inputmethod.pinyin")),"package")
        reject_source(app,mutated(app,lambda r:r.set(a.NS+"sharedUserId","android.uid.system")),"shared UID")
        reject_source(app,mutated(app,lambda r:r.find("uses-sdk").set(a.NS+"minSdkVersion","28")),"API")
        reject_source(app,mutated(app,lambda r:r.find("application").set(a.NS+"allowBackup","true")),"backup")
        reject_source(app,mutated(app,lambda r:r.find("application/service").attrib.pop(a.NS+"permission")),"exported service permission")
        reject_source(app,mutated(app,lambda r:r.find("application/service").attrib.pop(a.NS+"exported")),"implicit export")
        reject_source(app,mutated(app,lambda r:ET.SubElement(r.find("application"),"provider")),"provider")
        reject_source(app,mutated(app,lambda r:ET.SubElement(r.find("application"),"uses-library",{a.NS+"name":"private.lib"})),"private library")
        reject_source(app,mutated(app,lambda r:add_perm(r,"android.permission.INTERNET")),"network")
        reject_source(app,mutated(app,lambda r:add_perm(r,"android.permission.WRITE_SECURE_SETTINGS")),"secure settings")
        reject_source(app,mutated(app,lambda r:ET.SubElement(r,"permission",{a.NS+"name":"org.ooonana.unapproved"})),"declared permission")
    for name in sorted(a.PERMISSIONS["eink-center"]):
        reject_source("eink-center",mutated("eink-center",lambda r:remove_perm(r,name)),"missing "+name)
        reject_source("eink-center",mutated("eink-center",lambda r:add_perm(r,name)),"duplicate "+name)
        reject_source("eink-center",mutated("eink-center",lambda r:(remove_perm(r,name),add_perm(r,name,"uses-permission-sdk-23"))),"conditional "+name)
        reject_source("eink-center",mutated("eink-center",lambda r:(remove_perm(r,name),add_perm(r,name,extra={a.NS+"maxSdkVersion":"27"}))),"maxSDK "+name)
        reject_source("english-keyboard",mutated("english-keyboard",lambda r:add_perm(r,name)),"IME extra "+name)
    reject_source("english-keyboard",mutated("english-keyboard",lambda r:r.set("package","org.ooonana.keyboard")),"obsolete identity")
    reject_source("english-keyboard",mutated("english-keyboard",lambda r:r.find("application/service").set(a.NS+"permission","android.permission.BIND_QUICK_SETTINGS_TILE")),"wrong service permission")
    a.need(a.digest({"b":1,"a":2})==a.digest({"a":2,"b":1}),"canonical hash")
    a.need(a.digest({"a":1})!=a.digest({"a":2}),"lock mutation")

def badging(app,permissions):
    return "package: name='"+a.APPS[app][1]+"' versionCode='1' versionName='0.1.0-alpha'\nsdkVersion:'27'\ntargetSdkVersion:'27'\n"+"\n".join(permissions)

def perm(name): return "uses-permission: name='"+name+"'"

def reject_badging(app,text,label):
    global badging_negatives
    try: a.validate_badging(text,app)
    except ValueError: badging_negatives+=1
    else: raise AssertionError("accepted unsafe compiled badging: "+label)

for app in a.APPS:
    expected=sorted(a.PERMISSIONS[app])
    lines=[perm(x) for x in expected]
    valid=badging(app,lines)
    a.need(a.validate_badging(valid,app)==expected,"compiled positive fixture")
    for extra in ("android.permission.INTERNET","android.permission.WRITE_SECURE_SETTINGS","android.permission.READ_CONTACTS"):
        reject_badging(app,badging(app,lines+[perm(extra)]),"extra "+extra)
    reject_badging(app,badging(app,lines+["uses-implied-permission: name='android.permission.INTERNET' reason='implicit'"]),"implicit grant")
    reject_badging(app,badging(app,lines+["permission: name='org.ooonana.unapproved'"]),"declared permission")
    reject_badging(app,valid.replace("sdkVersion:'27'","sdkVersion:'28'"),"min sdk")
    reject_badging(app,valid.replace("targetSdkVersion:'27'","targetSdkVersion:'28'"),"target sdk")
    reject_badging(app,valid.replace(a.APPS[app][1],"com.android.inputmethod.pinyin"),"package")
    for name in expected:
        rest=[perm(x) for x in expected if x!=name]
        reject_badging(app,badging(app,rest),"missing "+name)
        reject_badging(app,badging(app,lines+[perm(name)]),"duplicate "+name)
        reject_badging(app,badging(app,rest+["uses-permission-sdk-23: name='"+name+"'"]),"conditional "+name)
        reject_badging(app,badging(app,rest+[perm(name)+" maxSdkVersion='27'"]),"maxSDK "+name)
    if app=="english-keyboard":
        for name in a.PERMISSIONS["eink-center"]:
            reject_badging(app,badging(app,[perm(name)]),"IME extra "+name)
    else:
        a.need(a.validate_badging(badging(app,list(reversed(lines))),app)==expected,"permission order independent")
print("STANDALONE_APK_FIXTURES_PASS source_negatives="+str(source_negatives)+" compiled_badging_negatives="+str(badging_negatives)+" actual_manifests=2; SDK not downloaded")
