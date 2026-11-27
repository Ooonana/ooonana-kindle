#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
"""Read-only policy selection and WeRead dependency audit of existing verified inputs.
Run once inside the approved control job; no downloads, compilation, mutation or device access.
"""
import argparse
import importlib.util
import json
from pathlib import Path
import re
import stat
import sys
import tempfile
import edit_image as rom
import system_apk as sysapk

RAM_SHA="718be3c42ab1b00bbc9279604d8367465a732b97a169ad87116e116cfff71491"
RAM_SIZE=1450298
POLICY_SHA="d27243701eefe6da4c590760ed83226c46944e3d104de9f199606d73adfa1324"
CONTEXTS={"plat_property_contexts":"6fe55670c5373b992d4186baaaa3a7a8868663b99b730c3ea776fdc6986690eb",
          "nonplat_property_contexts":"8c466882a89fcc4ca9cb43dbb0d51d9ad8e01c547a29297792312d828a8a0389"}
SELECTOR="/etc/selinux/plat_sepolicy.cil"
VENDOR="/vendor/etc/selinux/"
PLAT_HASH="/etc/selinux/plat_and_mapping_sepolicy.cil.sha256"
VEND_HASH=VENDOR+"precompiled_sepolicy.plat_and_mapping.sha256"
PRECOMPILED=VENDOR+"precompiled_sepolicy"
WEREAD="/etc/permissions/privapp-permissions-wereadinstaller.xml"
ROOT=rom.ROOT

def regular(entries,path):
    # Do not infer absence through a symlink or inaccessible directory.
    for parent in Path(path).parents:
        name=str(parent)
        if name in entries:
            rom.need(stat.S_ISDIR(entries[name]["mode"]),"non-directory ancestor: "+name)
    if path not in entries:return False
    e=entries[path]
    rom.need(stat.S_ISREG(e["mode"]) and e["uid"]==0 and not e["mode"]&0o022 and e["bytes"]>0 and
             re.fullmatch("[0-9a-f]{64}",e["sha256"]),"unsafe policy/permission input: "+path)
    return True

def selection(entries,read):
    # This is init.cpp at exact system/core pin: access(plat_policy_cil_file,R_OK)
    # chooses split; matching first lines choose precompiled vendor policy.
    if not regular(entries,SELECTOR):
        return "monolithic-ramdisk-by-static-file-selection"
    if all(regular(entries,p) for p in (PRECOMPILED,PLAT_HASH,VEND_HASH)):
        def first(p):
            raw=read(p)
            line=raw.splitlines()[0].decode("ascii") if raw.splitlines() else ""
            rom.need(re.fullmatch("[0-9a-fA-F]{64}",line),"malformed split policy hash line")
            return line
        if first(PLAT_HASH)==first(VEND_HASH):
            return "split-precompiled-by-static-hash-selection"
    return "split-runtime-compilation-required"

def ramdisk_evidence(path):
    rom.checked(path,RAM_SIZE,RAM_SHA)
    spec=importlib.util.spec_from_file_location("rom_policy_pack",ROOT/"tools/preinit-pack/pack.py")
    pack=importlib.util.module_from_spec(spec);sys.modules[spec.name]=pack;spec.loader.exec_module(pack)
    entries={e.name:e for e in pack.read_ramdisk_bytes(path.read_bytes())}
    result={}
    for name,digest in {"sepolicy":POLICY_SHA,**CONTEXTS}.items():
        e=entries.get(name)
        rom.need(e is not None and stat.S_ISREG(e.mode) and rom.digest(e.data)==digest,"ramdisk member "+name)
        result[name]={"sha256":digest,"bytes":len(e.data),"mode":oct(e.mode)}
    return result

def audit(image,ramdisk):
    rom.checked(image,rom.SYSTEM,rom.RAW_SHA)
    rom.fsck(image);entries=sysapk.snapshot(image,rom.RAW_SHA)
    ram=ramdisk_evidence(ramdisk)
    with tempfile.TemporaryDirectory(prefix="policy-audit-") as d:
        tmp=Path(d)
        def read(p):
            dest=tmp/"member";sysapk.dump(image,p,dest,entries[p])
            data=dest.read_bytes();dest.unlink();return data
        mode=selection(entries,read)
        from candidate_intake import props
        propset=props(rom.read_file(image,tmp))
        keys=("ro.build.type","ro.debuggable","ro.secure","ro.adb.secure","ro.build.fingerprint","ro.treble.enabled")
        propset={k:propset.get(k) for k in keys}
        policy_paths={p:e for p,e in entries.items() if p.startswith(("/etc/selinux/",VENDOR)) or p in ("/sepolicy","/plat_property_contexts","/nonplat_property_contexts")}
        removal={p:e for p,e in entries.items() if p==WEREAD or p.startswith("/priv-app/WeReadInstaller/") or p=="/priv-app/WeReadInstaller"}
        rom.need(regular(entries,WEREAD),"WeRead permission file missing")
        allow=read(WEREAD).decode("utf-8")
        rom.need("org.readom.wereadinstaller" in allow,"unexpected allowlist")
        refs={}
        for p,e in entries.items():
            if not stat.S_ISREG(e["mode"]) or not p.startswith(("/etc/permissions/","/etc/sysconfig/")) or not p.endswith(".xml"):continue
            if b"org.readom.wereadinstaller" in read(p):refs[p]=e["sha256"]
    rom.checked(image,rom.SYSTEM,rom.RAW_SHA);rom.checked(ramdisk,RAM_SIZE,RAM_SHA)
    return {"kind":"actual-reference-policy-and-removal-inventory","raw_sha256":rom.RAW_SHA,"ramdisk_sha256":RAM_SHA,
            "selection_static":mode,"split_selector_present":SELECTOR in entries,"policy_files":policy_paths,
            "ramdisk_policy":ram,"system_security_properties":propset,"weread_paths":removal,
            "weread_xml_references":refs,"runtime_loaded_policy_verified":False,"removal_authorized":False}

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("raw",type=Path);p.add_argument("public_initramfs",type=Path)
    a=p.parse_args()
    print("ROM_POLICY_REMOVAL_INVENTORY "+json.dumps(audit(a.raw,a.public_initramfs),sort_keys=True))

if __name__=="__main__":main()
