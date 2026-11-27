#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
"""Separate candidate compatibility and asset/APK intake; never installs anything."""
import argparse
import json
import os
from pathlib import Path
import re
import shutil
import struct
import tempfile
import zipfile
import xml.etree.ElementTree as ET
import edit_image as rom

ALPHA = "f84d8ad1a369e2e2478cefd4e84ad75db17cb88ccfc96fe87681c44dc8eab227"
BOOT = "1cdfe692c99f8ce09b21668a71f2d97e9d70404829015b5e8710494b3775afbb"
SLEEP = "/usr/share/pw3/sleep-en.pgm"
PGM = b"P5\n1072 1448\n255\n"
APPS = {"org.ooonana.inputmethod.english": "android.permission.BIND_INPUT_METHOD",
        "org.ooonana.eink": "android.permission.BIND_QUICK_SETTINGS_TILE"}
ROOT = rom.ROOT
SOURCE_PATH = {"org.ooonana.inputmethod.english": "apps/english-keyboard/AndroidManifest.xml",
               "org.ooonana.eink": "apps/eink-center/AndroidManifest.xml"}
REQUESTED = {"org.ooonana.inputmethod.english": frozenset(),
             "org.ooonana.eink": frozenset(("android.permission.WRITE_SETTINGS",
                                           "org.ooonana.eink.backend.CONTROL_EPDC"))}
NS = "{http://schemas.android.com/apk/res/android}"

def permission_set(package, names):
    rom.need(package in REQUESTED and len(names)==len(set(names)) and set(names)==REQUESTED[package],
             "exact requested permission contract")

def source_manifest(package, data):
    root=ET.fromstring(data)
    rom.need(root.tag=="manifest" and root.get("package")==package, "source package")
    nodes=[e for e in root if e.tag.startswith("uses-permission")]
    rom.need(all(e.tag=="uses-permission" and set(e.attrib)=={NS+"name"} and not len(e) for e in nodes),
             "permission variant/attributes")
    permission_set(package,[e.get(NS+"name") for e in nodes])
    sdk=root.findall("uses-sdk")
    rom.need(len(sdk)==1 and sdk[0].get(NS+"minSdkVersion")==sdk[0].get(NS+"targetSdkVersion")=="27","source API27")
    rom.need(not any(root.get(NS+k) is not None for k in ("sharedUserId","sharedUserLabel")),"source shared UID")
    app=root.findall("application")
    rom.need(len(app)==1 and not any(app[0].get(NS+k) is not None for k in ("persistent","debuggable","testOnly","permission")),"source app privileges")
    rom.need(not any(e.tag in ("permission","permission-tree","permission-group","instrumentation","overlay","uses-library","provider","receiver") for e in root.iter()),"source forbidden component")
    services=app[0].findall("service")
    rom.need(len(services)==1 and services[0].get(NS+"exported")=="true" and services[0].get(NS+"permission")==APPS[package],"source service")
    return True

def xml_nodes(xml):
    """Extract each aapt xmltree element's own attribute lines, not descendants."""
    nodes=[]
    for line in xml.splitlines():
        m=re.match(r"^\s*E: ([^\s(]+)",line)
        if m: nodes.append((m[1],[]))
        elif nodes and re.match(r"^\s*A: ",line): nodes[-1][1].append(line.strip())
    return nodes

def string_attribute(lines,key):
    found=[]
    for line in lines:
        m=re.fullmatch(r'A: android:'+re.escape(key)+r'(?:\([^)]+\))?="([^"]+)"(?: \(Raw: "[^"]*"\))?',line)
        if m: found.append(m[1])
    rom.need(len(found)==1,"missing or duplicate attribute "+key)
    return found[0]

def compiled_permissions(package,badging,xml):
    names=[]
    for line in badging.splitlines():
        if line.startswith(("uses-permission","uses-implied-permission","permission:","permission-group:","permission-tree:")):
            m=re.fullmatch(r"uses-permission: name='([^']+)'",line)
            rom.need(m is not None,"unexpected permission badging variant")
            names.append(m[1])
    permission_set(package,names)
    nodes=xml_nodes(xml)
    requested=[]
    for tag,attrs in nodes:
        if tag.startswith("uses-permission"):
            rom.need(tag=="uses-permission" and len(attrs)==1,"permission variant/attributes")
            requested.append(string_attribute(attrs,"name"))
        else:
            rom.need(tag not in ("permission","permission-tree","permission-group","uses-library","provider","receiver","instrumentation","overlay"),"forbidden component")
    permission_set(package,requested)
    services=[attrs for tag,attrs in nodes if tag=="service"]
    rom.need(len(services)==1,"expected exactly one service")
    rom.need(string_attribute(services[0],"permission")==APPS[package],"service binding permission")
    exported=[s for s in services[0] if re.fullmatch(r"A: android:exported(?:\([^)]+\))?=\(type 0x12\)0xffffffff",s)]
    rom.need(len(exported)==1,"service must explicitly export true")
    rom.need(sum("android:permission" in s for _,attrs in nodes for s in attrs)==1,"unexpected component permission")
    return sorted(names)


def require_review(lane,manifest):
    # Reviewed in-tree exact input approval, not caller-provided assertion.
    # Empty lists intentionally block actual writes until HQ reviews final bytes.
    approvals=rom.read_manifest(ROOT/"tools/rom/manifests/integration-approvals.json")
    rom.need(set(approvals)=={"schema","system_apks","sleep_assets"} and approvals["schema"]==1,"approval schema")
    rom.need(lane in ("system_apks","sleep_assets") and isinstance(approvals[lane],list) and
             manifest in approvals[lane],"no exact reviewed integration approval")

def require_ancestor(commit):
    rom.need(isinstance(commit, str) and re.fullmatch("[0-9a-f]{40}", commit), "exact commit required")
    rom.command("git", "-C", str(ROOT), "merge-base", "--is-ancestor", commit, "HEAD")

def props(data):
    result = {}
    for line in data.decode("utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = map(str.strip, line.split("=", 1))
        rom.need(k not in result or result[k] == v, "conflicting property: " + k)
        result.setdefault(k, v)
    return result

def compare_properties(before, after):
    a, b = props(before), props(after)
    rom.need(set(a) == set(b), "property key set changed")
    rom.need({k:(a[k],b[k]) for k in a if a[k]!=b[k]} ==
        {"ro.product.locale":("zh-CN","en-US"),
         "ro.build.version.incremental":(rom.ORIGINAL_INCREMENTAL,rom.ALPHA_INCREMENTAL)}, "unexpected property change")
    # AOSP 8.1 Build.deriveFingerprint uses explicit fingerprint if present.
    # Fallback would include incremental, hence refuse to claim unchanged identity.
    rom.need(a.get("ro.build.fingerprint") and a["ro.build.fingerprint"] == b["ro.build.fingerprint"],
             "explicit fingerprint missing or changed")
    sampler = (ROOT / "device/amazon/pw3/initcheck/BootReport.cpp").read_text()
    limit = int(re.search(r'Clean\(android::base::GetProperty\(name, "unset"\), (\d+)\)',sampler).group(1))
    rom.need(re.fullmatch(r"[\x21-\x7e]{1,%d}" % limit,rom.ALPHA_INCREMENTAL), "sampler truncates identity")
    install = (ROOT / "installer/install/install.c").read_text()
    rom.need("!strcmp(rep.build, rel->build_incremental)" in install and
        "rep.completed && ours && rep.boot > s->compiling_after" in install, "boot report gate changed")
    return {"fingerprint":a["ro.build.fingerprint"],"incremental":rom.ALPHA_INCREMENTAL,
        "sampler_limit":limit,"fingerprint_unchanged":True,"runtime_boot_verified":False}

def art_hash(image, scratch):
    scratch.mkdir()
    rom.need(re.fullmatch(r"[/A-Za-z0-9_.-]+",str(scratch)), "scratch path")
    rom.debug(image,"rdump /framework/arm "+str(scratch))
    files=sorted((scratch/"arm").glob("boot*"))
    rom.need(files and all(p.is_file() and not p.is_symlink() for p in files), "ART boot files")
    return rom.digest("".join(f"{p.name} {rom.sha(p)}\n" for p in files).encode())

def check_alpha(raw,candidate):
    m=rom.read_manifest(ROOT/"tools/rom/manifests/alpha-001.json")
    receipt=rom.verify_existing(raw,m,candidate,rom.RAW_SHA,rom.SYSTEM)
    rom.need(receipt["raw_sha256"]==ALPHA,"Alpha 001 hash")
    with tempfile.TemporaryDirectory(prefix="compat-") as d:
        work=Path(d)
        result=compare_properties(rom.read_file(raw,work),rom.read_file(candidate,work))
        rom.need(art_hash(raw,work/"before")==art_hash(candidate,work/"after")==BOOT,"ART hash")
    import sys
    sys.path.insert(0,str(ROOT/"boot"))
    import build_launcher
    rom.need(build_launcher.build_incremental(raw,rom.RAW_SHA)==rom.ORIGINAL_INCREMENTAL and
             build_launcher.build_incremental(candidate,ALPHA)==rom.ALPHA_INCREMENTAL,"launcher incremental")
    return {**result,"art_boot_sha256":BOOT,"raw_sha256":ALPHA,"installer_bound":False}

def pgm(data):
    rom.need(data.startswith(PGM) and len(data)==len(PGM)+1072*1448,"exact PW3 P5 geometry")

def read_target(image,work):
    dest=work/"sleep.pgm"
    rom.need(not dest.exists() and re.fullmatch(r"[/A-Za-z0-9_.-]+",str(dest)),"scratch path")
    rom.debug(image,"dump "+SLEEP+" "+str(dest))
    rom.need(dest.is_file() and not dest.is_symlink(),"missing asset")
    data=dest.read_bytes()
    dest.unlink()
    return data

def asset_layout(image,data):
    with image.open("rb") as f: header=f.read(2048)
    rom.ext4_header(header,image.stat().st_size)
    bs=1024<<struct.unpack_from("<I",header,1048)[0]
    stat=rom.debug(image,"stat "+SLEEP)
    attrs=rom.debug(image,"ea_list "+SLEEP)
    rom.need(re.search(r"Type:\s+regular\b",stat) and re.search(r"Links:\s+1\b",stat),"regular single link")
    rom.need(re.search(r"Mode:\s+0?(?:600|644)\b",stat) and re.search(r"User:\s+0\b",stat) and re.search(r"Group:\s+0\b",stat),"asset ownership/mode")
    flags=re.search(r"Flags:\s+0x([0-9a-fA-F]+)",stat)
    rom.need(flags and int(flags.group(1),16) in (0x80000,0x80080),"asset flags")
    rom.need(re.search(r"\bSize:\s+"+str(len(data))+r"\b",stat),"asset size")
    rom.need(re.fullmatch(r'Extended attributes:\s+security\.selinux\s+\(\d+\)\s*=\s*"u:object_r:system_file:s0(?:\\000)?"\s*',attrs),"asset xattrs")
    offsets=[]
    for i in range((len(data)+bs-1)//bs):
        s=rom.debug(image,f"bmap {SLEEP} {i}").strip()
        rom.need(re.fullmatch("[1-9][0-9]*",s),"hole or unsupported mapping")
        offsets.append(int(s)*bs)
    rom.need(len(set(offsets))==len(offsets) and all(bs<=n<=image.stat().st_size-bs for n in offsets),"asset block bounds")
    with image.open("rb") as f:
        parts=[]
        for n in offsets:
            f.seek(n); parts.append(f.read(bs))
    rom.need(b"".join(parts)[:len(data)]==data,"physical/logical mismatch")
    return bs,offsets,stat,attrs

def asset_manifest(m,before,after,base,size):
    rom.need(set(m)=={"schema","kind","base_raw_sha256","raw_bytes","target","before_sha256","after_sha256","asset_commit"},"asset manifest")
    rom.need(type(m["schema"]) is int and m["schema"]==1 and m["kind"]=="equal-size-runtime-asset","asset schema")
    rom.need(m["base_raw_sha256"]==base and m["raw_bytes"]==size and m["target"]==SLEEP,"asset base/target")
    rom.need(re.fullmatch("[0-9a-f]{40}",m["asset_commit"]),"asset provenance")
    pgm(before);pgm(after)
    rom.need(before!=after and len(before)==len(after) and rom.digest(before)==m["before_sha256"] and rom.digest(after)==m["after_sha256"],"asset digest/size")

def _replace_asset(image,asset,m,output,base,size):
    # Internal fixture seam. Public CLI fixes base to exact Alpha 001 and verifies ancestry.
    rom.checked(image,size,base)
    rom.need(asset.is_file() and not asset.is_symlink() and asset.stat().st_size==len(PGM)+1072*1448,"asset input")
    rom.need(not output.exists() and not output.is_symlink() and shutil.disk_usage(output.parent).free>=size+(64<<20),"output/scratch")
    rom.fsck(image)
    with tempfile.TemporaryDirectory(dir=output.parent,prefix="asset-") as d:
        work=Path(d);before=read_target(image,work);after=asset.read_bytes()
        asset_manifest(m,before,after,base,size)
        bs,blocks,stat,attrs=asset_layout(image,before)
        ranges=[(off,after[i*bs:(i+1)*bs]) for i,off in enumerate(blocks)]
        candidate=work/"candidate.raw";shutil.copyfile(image,candidate)
        with candidate.open("r+b") as f:
            for off,data in ranges: f.seek(off);f.write(data)
            f.flush();os.fsync(f.fileno())
        rom.exact_diff(image,candidate,ranges)
        rom.need(read_target(candidate,work)==after and asset_layout(candidate,after)==(bs,blocks,stat,attrs),"asset readback/metadata")
        rom.fsck(candidate);rom.checked(image,size,base)
        receipt={"kind":"runtime-asset-experiment","base_raw_sha256":base,"raw_sha256":rom.sha(candidate),
            "target":SLEEP,"after_sha256":rom.digest(after),"metadata_unchanged":True,
            "apk_bytes_unchanged":True,"installer_bound":False,"installable":False,
            "incremental_change_required":True,"hardware_verified":False}
        os.link(candidate,output)
        return receipt

def apk_metadata(badging,xml,certs,members,m):
    rom.need(set(m)=={"schema","package","bytes","sha256","certificate_sha256","source_commit","version_code"},"APK manifest")
    package=m["package"]
    rom.need(type(m["schema"]) is int and m["schema"]==1 and package in APPS,"APK allowlist")
    rom.need(re.fullmatch("[0-9a-f]{40}",m["source_commit"]),"source commit")
    info=re.search(r"^package: name='([^']+)' versionCode='([0-9]+)'",badging,re.M)
    rom.need(info and info.group(1)==package and info.group(2)==str(m["version_code"]),"package/version")
    rom.need(re.findall(r"^sdkVersion:'([^']+)'",badging,re.M)==["27"] and re.findall(r"^targetSdkVersion:'([^']+)'",badging,re.M)==["27"],"API27")
    requested=compiled_permissions(package,badging,xml)
    rom.need(not re.search(r"android:(?:sharedUserId|sharedUserLabel|persistent|debuggable|testOnly)\b",xml),"shared UID or privileged/debug app")
    digests=re.findall(r"(?mi)^Signer #\d+ certificate SHA-256 digest:\s*([0-9a-f]{64})\s*$",certs)
    rom.need(digests==[m["certificate_sha256"]] and re.fullmatch("[0-9a-f]{64}",m["certificate_sha256"]),"APK signer")
    rom.need(len(members)==len(set(members)) and "AndroidManifest.xml" in members and "classes.dex" in members,"APK members")
    rom.need(all(not n.startswith(("/","lib/")) and "\\" not in n and ".." not in n.split("/") and not n.endswith((".so",".odex",".vdex",".oat")) for n in members),"native/optimized/unsafe file")
    return {"package":package,"certificate_sha256":digests[0],"version_code":int(info.group(2)),
        "requested_permissions":requested,"placement":"separate ordinary data APK; not preinstalled","system_image_changed":False}

def inspect_apk(apk,m,aapt,apksigner):
    rom.need(type(m["bytes"]) is int and 0<m["bytes"]<=16*(1<<20),"APK size")
    rom.checked(apk,m["bytes"],m["sha256"]);require_ancestor(m["source_commit"])
    rom.need(m["package"] in SOURCE_PATH,"unknown app source")
    source=rom.command("git","-C",str(ROOT),"show",m["source_commit"]+":"+SOURCE_PATH[m["package"]])
    source_manifest(m["package"],source)
    with zipfile.ZipFile(apk) as z:
        infos=z.infolist()
        rom.need(sum(x.file_size for x in infos)<=64*(1<<20) and len(infos)<=1024 and all(not x.flag_bits&1 for x in infos),"APK expansion")
        members=[x.filename for x in infos]
    certs=rom.command(str(apksigner),"verify","--min-sdk-version","27","--max-sdk-version","27","--print-certs",str(apk))
    badging=rom.command(str(aapt),"dump","badging",str(apk))
    xml=rom.command(str(aapt),"dump","xmltree",str(apk),"AndroidManifest.xml")
    result=apk_metadata(badging,xml,certs,members,m)
    return {**result,"apk_sha256":m["sha256"],"source_commit":m["source_commit"],
        "certificate_verified_api27":True,"system_package_inventory_review_required":True,
        "existing_data_collision_checked":False,"installation_authorized":False}

def main():
    p=argparse.ArgumentParser(description=__doc__)
    sub=p.add_subparsers(dest="operation",required=True)
    c=sub.add_parser("alpha-compat")
    for n in ("raw","candidate"): c.add_argument(n,type=Path)
    a=sub.add_parser("sleep-experiment")
    for n in ("raw","asset","manifest","output"): a.add_argument(n,type=Path)
    k=sub.add_parser("apk-intake")
    for n in ("apk","manifest","aapt","apksigner"): k.add_argument(n,type=Path)
    v=p.parse_args()
    if v.operation=="alpha-compat": result=check_alpha(v.raw,v.candidate)
    elif v.operation=="sleep-experiment":
        m=rom.read_manifest(v.manifest);require_review("sleep_assets",m);require_ancestor(m["asset_commit"])
        rom.need(m["before_sha256"]=="d705a0bb0a95936f8177b55c9e11489550266cbbfbabd8252e9e9b0411ce8627","original sleep asset digest")
        result=_replace_asset(v.raw,v.asset,m,v.output,ALPHA,rom.SYSTEM)
    else: result=inspect_apk(v.apk,rom.read_manifest(v.manifest),v.aapt,v.apksigner)
    print(json.dumps(result,sort_keys=True))

if __name__=="__main__":main()
