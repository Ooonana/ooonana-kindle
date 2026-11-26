#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
"""Verified nonprivileged /system/app lane; no privileged replacement or device actions."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import tempfile
import zipfile
import xml.etree.ElementTree as ET
import candidate_intake as intake
import edit_image as rom

APPS={"org.ooonana.inputmethod.english":"OoonanaEnglishIME","org.ooonana.eink":"OoonanaEInkCenter"}
LABEL=b"u:object_r:system_file:s0"
RESERVE=8<<20
ROOT=rom.ROOT

def snapshot(image,h):
    rom.need(os.environ.get("GITHUB_ACTIONS")=="true","GitHub runner only")
    return json.loads(rom.command("sudo","-n","env","GITHUB_ACTIONS=true","python3",
        str(ROOT/"tools/rom/image_snapshot.py"),str(image),h))

def capacity(image):
    text=rom.command("dumpe2fs","-h",str(image))
    def field(name):
        m=re.search(r"^"+re.escape(name)+r":\s+(\d+)\s*$",text,re.M)
        rom.need(m,"missing geometry "+name)
        return int(m.group(1))
    bs=field("Block size");free=field("Free blocks");reserved=field("Reserved block count")
    rom.need(bs in (1024,2048,4096) and free>=reserved,"geometry/reserve")
    return {"block_size":bs,"free_blocks":free,"reserved_blocks":reserved,
        "free_inodes":field("Free inodes"),"available_bytes":(free-reserved)*bs}

def capacity_gate(info,size):
    rom.need(type(size) is int and 0<size<=16*(1<<20),"APK size")
    needed=((size+info["block_size"]-1)//info["block_size"])*info["block_size"]+8*info["block_size"]
    rom.need(info["available_bytes"]>=needed+RESERVE and info["free_inodes"]>=18,"insufficient capacity/reserve")
    return needed

def dump(image,path,dest,expected):
    rom.need(re.fullmatch(r"/[A-Za-z0-9_./+-]+",path) and ".." not in path.split("/") and re.fullmatch(r"[/A-Za-z0-9_.-]+",str(dest)),"unsafe extraction path")
    rom.need(not dest.exists(),"destination exists")
    rom.debug(image,f"dump {path} {dest}")
    rom.checked(dest,expected["bytes"],expected["sha256"])

def certs(apksigner,path):
    out=rom.command(str(apksigner),"verify","--min-sdk-version","27","--max-sdk-version","27","--print-certs",str(path))
    found=re.findall(r"(?mi)^Signer #\d+ certificate SHA-256 digest:\s*([0-9a-f]{64})\s*$",out)
    rom.need(found and len(set(found))==len(found),"no verified certificate")
    return found

def package(aapt,path):
    b=rom.command(str(aapt),"dump","badging",str(path))
    m=re.search(r"^package: name='([^']+)' versionCode='([^']*)'",b,re.M)
    rom.need(m and re.fullmatch(r"[A-Za-z0-9_.]+",m.group(1)),"package metadata")
    return m.group(1),m.group(2),b

def inventory(image,h,aapt,apksigner,work,entries=None):
    entries=snapshot(image,h) if entries is None else entries
    records=[];policy_signers=set();art=[]
    for path,e in sorted(entries.items()):
        if stat.S_ISREG(e["mode"]) and path.endswith((".odex",".vdex",".oat",".art")):
            art.append({"path":path,"sha256":e["sha256"],"bytes":e["bytes"]})
        if not stat.S_ISREG(e["mode"]):continue
        if path.endswith("mac_permissions.xml"):
            dest=work/"policy.xml";dump(image,path,dest,e)
            for element in ET.parse(dest).iter("signer"):
                der=element.get("signature","")
                rom.need(re.fullmatch("[0-9a-fA-F]+",der) and len(der)%2==0,"unknown MAC signer")
                policy_signers.add(hashlib.sha256(bytes.fromhex(der)).hexdigest())
            dest.unlink()
        if not path.lower().endswith(".apk"):continue
        dest=work/"entry.apk";dump(image,path,dest,e)
        try:
            pkg,version,badging=package(aapt,dest)
            signer=certs(apksigner,dest)
            xml=rom.command(str(aapt),"dump","xmltree",str(dest),"AndroidManifest.xml")
            with zipfile.ZipFile(dest) as z:
                names=z.namelist()
                dex=sorted(x for x in names if re.fullmatch(r"classes(?:[0-9]+)?\.dex",x))
                native=sorted(set(x.split("/")[1] for x in names if x.startswith("lib/") and len(x.split("/"))>=3 and x.endswith(".so")))
                workspaces=[x for x in names if x.startswith("res/xml/") and "workspace" in x and x.endswith(".xml")]
            refs=[]
            if "launcher" in pkg.lower():
                for x in workspaces:
                    tree=rom.command(str(aapt),"dump","xmltree",str(dest),x)
                    if "org.readom.wereadinstaller" in tree:refs.append(x)
            rec={"path":path,"package":pkg,"version_code":version,"sha256":e["sha256"],"bytes":e["bytes"],
                "certificate_sha256":signer,"dex":dex,"native_abis":native,
                "shared_uid":re.findall(r'android:sharedUserId(?:\([^)]+\))?="([^"]+)"',xml),
                "permissions":re.findall(r"(?m)^uses-permission(?:-sdk-23)?: name='([^']+)'",badging),
                "weread_workspace_refs":refs,"mode":oct(e["mode"]),"uid":e["uid"],"gid":e["gid"],"xattrs":e["xattrs"]}
            records.append(rec)
        finally:dest.unlink()
    rom.need(records and policy_signers,"APK/policy inventory incomplete")
    for rec in records:
        parent=rec["path"].rsplit("/",1)[0]+"/oat/"
        stem=Path(rec["path"]).stem
        rec["associated_art"]=[x for x in art if x["path"].startswith(parent) and Path(x["path"]).stem==stem]
    return {"raw_sha256":h,"entries":len(entries),"capacity":capacity(image),"apks":records,"art":art,
        "policy_cert_sha256":sorted(policy_signers),"complete":True,"runtime_verified":False}

def collision_gate(inv,pkg,cert):
    rom.need(inv["complete"] is True and inv["apks"] and inv["policy_cert_sha256"],"incomplete APK inventory")
    rom.need(not any(x["package"]==pkg for x in inv["apks"]),"package collision")
    rom.need(cert not in inv["policy_cert_sha256"] and not any(cert in x["certificate_sha256"] for x in inv["apks"]),"not independent signer")

def new_paths(pkg):
    rom.need(pkg in APPS,"unknown package")
    directory="/app/"+APPS[pkg]
    return directory,directory+"/"+APPS[pkg]+".apk"

def label_ok(entry):
    return entry["xattrs"] in ({"security.selinux":LABEL.hex()},{"security.selinux":(LABEL+b"\0").hex()})

def verify_added(before,after,pkg,apksha,size):
    directory,path=new_paths(pkg)
    rom.need(set(after)-set(before)=={directory,path} and not set(before)-set(after),"unexpected path change")
    for p,e in before.items():
        new=after[p]
        if p=="/app":
            rom.need(new["links"]==e["links"]+1 and new["bytes"]>=e["bytes"] and new["blocks"]>=e["blocks"],"parent directory geometry")
            # Directory insertion may change only size/block count/link count and change times.
            skip={"links","bytes","blocks","ctime","mtime"}
            rom.need({k:v for k,v in e.items() if k not in skip}=={k:v for k,v in new.items() if k not in skip},"parent metadata")
        else:rom.need(new==e,"unexpected original inode/content change: "+p)
    for p,mode,links in [(directory,stat.S_IFDIR|0o755,2),(path,stat.S_IFREG|0o644,1)]:
        e=after[p]
        rom.need(e["mode"]==mode and e["uid"]==e["gid"]==0 and e["links"]==links and label_ok(e),"new inode metadata: "+p)
    rom.need(after[path]["sha256"]==apksha and after[path]["bytes"]==size,"new APK bytes")

def _allocate(image,apk,pkg,output,h,size,before=None):
    # Internal filesystem fixture seam; public entry always performs signed APK checks.
    rom.checked(image,size,h)
    rom.need(apk.is_file() and not apk.is_symlink() and not output.exists() and not output.is_symlink(),"inputs/output")
    info=capacity(image);capacity_gate(info,apk.stat().st_size)
    before=snapshot(image,h) if before is None else before
    directory,path=new_paths(pkg)
    rom.need("/app" in before and stat.S_ISDIR(before["/app"]["mode"]) and label_ok(before["/app"]),"existing /app parent")
    rom.need(directory not in before and path not in before,"path collision")
    rom.need(shutil.disk_usage(output.parent).free>=size+(64<<20),"scratch capacity")
    rom.fsck(image)
    with tempfile.TemporaryDirectory(prefix="apk-alloc-",dir=output.parent) as d:
        w=Path(d);candidate=w/"candidate.raw";source=w/"input.apk"
        shutil.copyfile(image,candidate);shutil.copyfile(apk,source)
        rom.need(re.fullmatch(r"[/A-Za-z0-9_.-]+",str(source)),"scratch path")
        # One offline debugfs transaction; no raw privileged package changes.
        cmds=[f"mkdir {directory}",f"write {source} {path}"]
        for p,mode in [(directory,"040755"),(path,"0100644")]:
            cmds.extend([f"set_inode_field {p} uid 0",f"set_inode_field {p} gid 0",
                         f"set_inode_field {p} mode {mode}",f"ea_set {p} security.selinux u:object_r:system_file:s0"])
        script=w/"commands";script.write_text("\n".join(cmds)+"\n")
        # Fixed timestamp for offline edits; actual reproducibility is independently tested.
        rom.command("env","E2FSPROGS_FAKE_TIME=1795737600","debugfs","-w","-f",str(script),str(candidate))
        rom.fsck(candidate)
        ch=rom.sha(candidate);after=snapshot(candidate,ch)
        verify_added(before,after,pkg,rom.sha(apk),apk.stat().st_size)
        post=capacity(candidate);rom.need(post["available_bytes"]>=RESERVE and post["free_inodes"]>=16,"post-allocation reserve")
        rom.checked(image,size,h)
        os.link(candidate,output)
        return {"kind":"nonprivileged-system-apk-experiment","base_raw_sha256":h,"raw_sha256":ch,
            "package":pkg,"path":path,"apk_sha256":rom.sha(apk),"capacity_before":info,"capacity_after":post,
            "original_entries_preserved":True,"installer_bound":False,"installable":False,"hardware_verified":False,
            "new_incremental_required":True,"first_boot_ime_selection_verified":False}

def inspect_and_add(image,apk,m,output,aapt,apksigner):
    rom.checked(image,rom.SYSTEM,intake.ALPHA)
    intake.require_review("system_apks",m)
    signed=intake.inspect_apk(apk,m,aapt,apksigner)
    with tempfile.TemporaryDirectory(prefix="apk-inventory-") as d:
        before=snapshot(image,intake.ALPHA)
        inv=inventory(image,intake.ALPHA,aapt,apksigner,Path(d),before)
        collision_gate(inv,m["package"],signed["certificate_sha256"])
        return {**_allocate(image,apk,m["package"],output,intake.ALPHA,rom.SYSTEM,before),
                "signing":signed,"system_collision_checked":True,"existing_data_collision_checked":False}

def main():
    p=argparse.ArgumentParser(description=__doc__)
    sub=p.add_subparsers(dest="operation",required=True)
    inv=sub.add_parser("inventory")
    for n in ("image","aapt","apksigner"):inv.add_argument(n,type=Path)
    add=sub.add_parser("add")
    for n in ("image","apk","manifest","output","aapt","apksigner"):add.add_argument(n,type=Path)
    a=p.parse_args()
    if a.operation=="inventory":
        rom.checked(a.image,rom.SYSTEM,intake.ALPHA);rom.fsck(a.image)
        with tempfile.TemporaryDirectory(prefix="apk-inventory-") as d:
            result=inventory(a.image,intake.ALPHA,a.aapt,a.apksigner,Path(d))
        rom.checked(a.image,rom.SYSTEM,intake.ALPHA)
    else:result=inspect_and_add(a.image,a.apk,rom.read_manifest(a.manifest),a.output,a.aapt,a.apksigner)
    print(json.dumps(result,sort_keys=True))

if __name__=="__main__":main()
