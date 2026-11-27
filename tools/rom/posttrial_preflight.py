#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
"""Post-trial binary handoff preflight. Read-only; no signing, downloads or image writes."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import stat
import zipfile
import candidate_intake as intake
import edit_image as rom

ROOT=rom.ROOT
FROZEN="0f38b4678ad21669dafe2efdd16a80b1dcb8a8ba"
REVIEW=ROOT/"tools/rom/manifests/posttrial-review.json"
MAX=16<<20

def sha_bytes(b):
    return hashlib.sha256(b).hexdigest()

def canonical(obj):
    return sha_bytes(json.dumps(obj,sort_keys=True,separators=(",",":")).encode())

def approved(lane,obj):
    a=rom.read_manifest(REVIEW)
    rom.need(set(a)=={"schema","signed_apks","sleep_assets"} and a["schema"]==1,"review schema")
    rom.need(lane in ("signed_apks","sleep_assets") and isinstance(a[lane],list) and obj in a[lane],
             "exact post-trial review absent")

def payload(path,signed):
    rom.need(path.is_file() and not path.is_symlink() and 0<path.stat().st_size<=MAX,"APK file")
    entries={}
    with zipfile.ZipFile(path) as z:
        members=z.infolist()
        rom.need(0<len(members)<=1024 and sum(x.file_size for x in members)<=64<<20,"APK expansion bound")
        names=set()
        for i in members:
            n=i.filename
            rom.need(n not in names and not n.startswith("/") and "\\" not in n and
                all(x not in ("",".","..") for x in n.rstrip("/").split("/")) and not i.flag_bits&1,
                "unsafe/duplicate APK member")
            names.add(n)
            typ=stat.S_IFMT(i.external_attr>>16)
            rom.need(typ in (0,stat.S_IFREG,stat.S_IFDIR) and (typ!=stat.S_IFDIR or i.is_dir()),"special APK member")
            # V2 signing block is outside ZIP entries. Allow only ordinary V1
            # signer material to differ, and only in the signed archive.
            is_sig=re.fullmatch(r"META-INF/(?:MANIFEST\.MF|[A-Za-z0-9_-]+\.(?:SF|RSA|DSA|EC))",n)
            if is_sig:
                rom.need(signed and not i.is_dir(),"unsigned input contains signer material")
                continue
            if not i.is_dir():entries[n]={"sha256":sha_bytes(z.read(i)),"bytes":i.file_size}
    rom.need({"AndroidManifest.xml","classes.dex","resources.arsc"}<=set(entries),"missing compiled APK payload")
    return entries

def same_payload(unsigned,signed):
    u=payload(unsigned,False);s=payload(signed,True)
    rom.need(u==s,"non-signature APK payload changed")
    return canonical(u)

def build_contract(receipt,manifest):
    pkg=manifest["package"]
    expected={"org.ooonana.eink":"eink-center","org.ooonana.inputmethod.english":"english-keyboard"}
    rom.need(pkg in expected and receipt["schema"]==1 and receipt["kind"]=="unsigned-standalone-apk" and
             receipt["source_commit"]==manifest["source_commit"]==FROZEN and receipt["app"]==expected[pkg] and
             receipt["package"]==pkg and receipt["source_path"]==str(Path(intake.SOURCE_PATH[pkg]).parent),
             "wrong build identity")
    rom.need(receipt["ephemeral_signing_smoke_pass"] is True and receipt["distribution_signed"] is False and
             receipt["hardware_verified"] is False,"receipt must be unsigned trial evidence")
    intake.permission_set(pkg,receipt["requested_permissions"])
    rom.need(re.fullmatch("[0-9a-f]{64}",receipt["toolchain_lock_sha256"]) and
             canonical(receipt["toolchain"])==receipt["toolchain_lock_sha256"],"SDK lock")
    return pkg

def apk_preflight(unsigned,signed,receipt,m,aapt,apksigner):
    pkg=build_contract(receipt,m)
    # HQ must review exact genuine Actions receipt, SDK lock and permanent signer.
    # Approval is in Git history, not a caller assertion or a smoke certificate.
    review={"build_receipt_sha256":canonical(receipt),"signed_manifest":m}
    approved("signed_apks",review)
    intake.require_review("system_apks",m)
    intake.require_ancestor(receipt["source_commit"])
    # Git show bytes, not subprocess text newline conversion.
    import subprocess
    data=subprocess.check_output(["git","-C",str(ROOT),"show",
        FROZEN+":"+intake.SOURCE_PATH[pkg]])
    rom.need(sha_bytes(data)==receipt["source_manifest_sha256"],"build manifest hash")
    intake.source_manifest(pkg,data)
    rom.checked(unsigned,receipt["bytes"],receipt["sha256"])
    rom.checked(signed,m["bytes"],m["sha256"])
    shared=same_payload(unsigned,signed)
    result=intake.inspect_apk(signed,m,aapt,apksigner)
    rom.checked(unsigned,receipt["bytes"],receipt["sha256"])
    rom.checked(signed,m["bytes"],m["sha256"])
    return {"kind":"signed-apk-read-only-preflight","package":pkg,"unsigned_sha256":receipt["sha256"],
            "signed_sha256":m["sha256"],"payload_inventory_sha256":shared,"source_commit":FROZEN,
            "certificate_sha256":result["certificate_sha256"],"api27_signature_verified":True,
            "system_collision_recheck_required":True,"image_written":False,"installable":False}

def sleep_preflight(asset,m):
    handoff=rom.read_manifest(ROOT/"docs/ooonana/rom/sleep-render-handoff.json")
    rom.need(m==handoff["proposed_manifest"] and handoff["same_worker_repeat_verified"] is True,
             "not exact reviewed render candidate")
    approved("sleep_assets",{"manifest":m,"render_handoff_sha256":canonical(handoff)})
    intake.require_review("sleep_assets",m)
    intake.require_ancestor(m["asset_commit"])
    rom.checked(asset,handoff["render"]["bytes"],m["after_sha256"])
    data=asset.read_bytes();intake.pgm(data)
    pixels=data[len(intake.PGM):]
    rom.need(min(pixels)<=32 and max(pixels)==255 and pixels.count(255)>=len(pixels)//2 and
             all(p==255 for p in pixels[:1072*100]),"sleep contrast/status line")
    return {"kind":"sleep-render-read-only-preflight","sha256":m["after_sha256"],
            "target":m["target"],"image_written":False,"installable":False}

def main():
    p=argparse.ArgumentParser(description=__doc__)
    s=p.add_subparsers(dest="op",required=True)
    a=s.add_parser("apk")
    for n in ("unsigned","signed","receipt","manifest","aapt","apksigner"):a.add_argument(n,type=Path)
    a=s.add_parser("sleep")
    for n in ("asset","manifest"):a.add_argument(n,type=Path)
    a=p.parse_args()
    if a.op=="apk":
        v=apk_preflight(a.unsigned,a.signed,rom.read_manifest(a.receipt),rom.read_manifest(a.manifest),a.aapt,a.apksigner)
    else:v=sleep_preflight(a.asset,rom.read_manifest(a.manifest))
    print(json.dumps(v,sort_keys=True))
if __name__=="__main__":main()
