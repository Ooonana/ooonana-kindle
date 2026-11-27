#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
from pathlib import Path
import tempfile
import zipfile
import posttrial_preflight as p
import subprocess

def reject(fn):
    try:fn()
    except (ValueError, OSError, zipfile.BadZipFile):return
    raise ValueError("negative accepted")

def main(w):
    def archive(name,items):
        f=w/name
        with zipfile.ZipFile(f,"w") as z:
            for n,b in items:z.writestr(n,b)
        return f
    payload=[("AndroidManifest.xml",b"fixture"),("classes.dex",b"fixture dex"),("resources.arsc",b"fixture resources")]
    u=archive("unsigned.apk",payload)
    # These are not APKs, not signatures and never approval inputs.
    s=archive("signed.apk",payload+[("META-INF/CERT.SF",b"fixture"),("META-INF/CERT.RSA",b"fixture")])
    p.same_payload(u,s)
    for name,items in [("changed.apk",[(n,b+b"x") if n=="classes.dex" else (n,b) for n,b in payload]),
                       ("extra.apk",payload+[("assets/extra",b"x")]),
                       ("nested.apk",payload+[("META-INF/../classes.dex",b"x")]),
                       ("unknown-meta.apk",payload+[("META-INF/other",b"x")]),
                       ("missing.apk",payload[:2])]:
        f=archive(name,items);reject(lambda:p.same_payload(u,f))
    reject(lambda:p.payload(s,False))
    reject(lambda:p.approved("signed_apks",{}))
    reject(lambda:p.approved("sleep_assets",{}))
    pkg="org.ooonana.eink";m={"package":pkg,"source_commit":p.FROZEN}
    toolchain={"fixture":True}
    receipt={"schema":1,"kind":"unsigned-standalone-apk","source_commit":p.FROZEN,"app":"eink-center",
             "package":pkg,"source_path":"apps/eink-center","ephemeral_signing_smoke_pass":True,
             "distribution_signed":False,"hardware_verified":False,
             "requested_permissions":sorted(p.intake.REQUESTED[pkg]),
             "toolchain":toolchain,"toolchain_lock_sha256":p.canonical(toolchain)}
    p.build_contract(receipt,m)
    reject(lambda:p.build_contract(dict(receipt,source_commit="0"*40),m))
    reject(lambda:p.build_contract(dict(receipt,distribution_signed=True),m))
    reject(lambda:p.build_contract(dict(receipt,toolchain_lock_sha256="0"*64),m))
    reject(lambda:p.build_contract(dict(receipt,requested_permissions=[]),m))
    src=p.ROOT/"tools/rom/refresh_ticket_test.cpp"
    exe=w/"refresh-ticket"
    subprocess.run(["c++","-std=c++14","-Wall","-Wextra","-Werror",str(src),"-o",str(exe)],check=True)
    subprocess.run([str(exe)],check=True)
    print("POSTTRIAL FIXTURES PASS: 12 rejection cases; C++ ticket lifecycle; no actual signed APK or actuator")

if __name__=="__main__":
    with tempfile.TemporaryDirectory(prefix="posttrial-") as d:main(Path(d))
