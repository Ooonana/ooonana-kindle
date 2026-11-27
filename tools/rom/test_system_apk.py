#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
import json
from pathlib import Path
import tempfile
import subprocess
import edit_image as rom
import system_apk as s

def reject(f):
    try:f()
    except (ValueError,TypeError,OSError,subprocess.SubprocessError):return
    raise ValueError("negative accepted")

def main(work):
    info={"available_bytes":16<<20,"block_size":4096,"free_inodes":64}
    s.capacity_gate(info,1024)
    reject(lambda:s.capacity_gate(dict(info,available_bytes=1),1024))
    reject(lambda:s.capacity_gate(dict(info,free_inodes=1),1024))
    reject(lambda:s.capacity_gate(info,17<<20))
    pkg="org.ooonana.inputmethod.english"
    inv={"complete":True,"apks":[{"package":"com.example.original","certificate_sha256":["a"*64]}],"policy_cert_sha256":["b"*64]}
    s.collision_gate(inv,pkg,"c"*64)
    reject(lambda:s.collision_gate(inv,"com.example.original","c"*64))
    reject(lambda:s.collision_gate(inv,pkg,"a"*64))
    reject(lambda:s.collision_gate(inv,pkg,"b"*64))
    reject(lambda:s.collision_gate(dict(inv,complete=False),pkg,"c"*64))
    reject(lambda:s.new_paths("com.android.settings"))
    reject(lambda:s.intake.require_review("system_apks",{"package":pkg}))
    reject(lambda:s.intake.require_review("sleep_assets",{"target":s.intake.SLEEP}))
    root=work/"root";(root/"app/Original").mkdir(parents=True)
    (root/"app/Original/Original.apk").write_bytes(b"original fixture")
    raw=work/"fixture.raw"
    with raw.open("xb") as f:f.truncate(32<<20)
    rom.command("mke2fs","-q","-F","-t","ext4","-b","4096","-d",str(root),str(raw))
    for req in ["set_inode_field /app uid 0","set_inode_field /app gid 0","ea_set /app security.selinux u:object_r:system_file:s0"]:
        rom.command("debugfs","-w","-R",req,str(raw))
    rom.fsck(raw);h=rom.sha(raw);size=raw.stat().st_size
    # Not an APK: deliberately a byte-allocation fixture, never a certificate claim.
    fake=work/"fixture.apk";fake.write_bytes(b"allocation fixture"*512)
    a=work/"a.raw";b=work/"b.raw"
    x=s._allocate(raw,fake,pkg,a,h,size);y=s._allocate(raw,fake,pkg,b,h,size)
    rom.need(x==y and rom.sha(a)==rom.sha(b),"allocation not byte-reproducible")
    reject(lambda:s._allocate(raw,fake,pkg,a,h,size))
    before=s.snapshot(raw,h);after=s.snapshot(a,rom.sha(a))
    bad=dict(after);bad["/app/Original/Original.apk"]=dict(after["/app/Original/Original.apk"],uid=42)
    reject(lambda:s.verify_added(before,bad,pkg,rom.sha(fake),fake.stat().st_size))
    print("SYSTEM APK ALLOCATION FIXTURES PASS",json.dumps(x,sort_keys=True),flush=True)

if __name__=="__main__":
    with tempfile.TemporaryDirectory(prefix="system-apk-") as d:main(Path(d))
