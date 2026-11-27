#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
import argparse
from pathlib import Path
import subprocess
import tempfile
import json
import edit_image as rom
import candidate_intake as c

def reject(fn):
    try: fn()
    except (ValueError,TypeError,OSError,subprocess.SubprocessError): return
    raise ValueError("negative fixture accepted")

def fixture(work):
    old=(b"ro.product.locale=zh-CN\nro.build.version.incremental="+rom.ORIGINAL_INCREMENTAL.encode()+
         b"\nro.build.fingerprint=Readom/pw3/pw3:8.1.0/example:user/release-keys\n")
    new=old.replace(b"zh-CN",b"en-US").replace(rom.ORIGINAL_INCREMENTAL.encode(),rom.ALPHA_INCREMENTAL.encode())
    c.compare_properties(old,new)
    reject(lambda:c.compare_properties(old,new.replace(b"release-keys",b"test-keys")))
    reject(lambda:c.compare_properties(old,old))
    reject(lambda:c.compare_properties(old.split(b"ro.build.fingerprint")[0],new.split(b"ro.build.fingerprint")[0]))
    p="org.ooonana.inputmethod.english";signer="a"*64
    m={"schema":1,"package":p,"bytes":100,"sha256":"b"*64,"certificate_sha256":signer,"source_commit":"c"*40,"version_code":1}
    badging=f"package: name='{p}' versionCode='1'\nsdkVersion:'27'\ntargetSdkVersion:'27'\n"
    xml='E: manifest\n E: application\n  E: service\n   A: android:permission(0x01010006)="android.permission.BIND_INPUT_METHOD"\n   A: android:exported(0x01010010)=(type 0x12)0xffffffff\n'
    cert="Signer #1 certificate SHA-256 digest: "+signer+"\n";members=["AndroidManifest.xml","classes.dex"]
    c.apk_metadata(badging,xml,cert,members,m)
    for args in [(badging+"uses-permission: name='android.permission.INTERNET'\n",xml,cert,members,m),
                 (badging,xml+' A: android:sharedUserId="android.uid.system"\n',cert,members,m),
                 (badging,xml,cert.replace(signer,"d"*64),members,m),
                 (badging,xml,cert,members+["lib/armeabi-v7a/libx.so"],m),
                 (badging,xml,cert,members+["classes.dex"],m),
                 (badging.replace("sdkVersion:'27'","sdkVersion:'28'"),xml,cert,members,m),
                 (badging,xml.replace("BIND_INPUT_METHOD","WRITE_SECURE_SETTINGS"),cert,members,m)]:
        reject(lambda:c.apk_metadata(*args))
    # Parsed metadata only; never an APK or integration approval.
    e="org.ooonana.eink"
    em=dict(m,package=e)
    eb=badging.replace(p,e)
    names=sorted(c.REQUESTED[e])
    eb+="".join("uses-permission: name='"+n+"'\n" for n in names)
    ex=xml.replace("BIND_INPUT_METHOD","BIND_QUICK_SETTINGS_TILE")
    ex+="".join(' E: uses-permission (line=1)\n  A: android:name(0x01010003)="'+n+'" (Raw: "'+n+'")\n' for n in names)
    rom.need(c.apk_metadata(eb,ex,cert,members,em)["requested_permissions"]==names,"E Ink exact permissions")
    for b,x in [(eb.replace("uses-permission: name='"+names[0]+"'\n",""),ex),
                (eb+"uses-permission: name='android.permission.INTERNET'\n",ex),
                (eb+"uses-implied-permission: name='android.permission.INTERNET' reason='fixture'\n",ex),
                (eb+"permission: name='org.ooonana.unapproved'\n",ex),
                (eb+"uses-permission: name='"+names[0]+"'\n",ex),
                (eb,ex.replace("E: uses-permission","E: uses-permission-sdk-23",1)),
                (eb,ex+'  A: android:maxSdkVersion(0x01010271)=(type 0x10)0x1b\n'),
                (eb,ex.replace("0xffffffff","0x0")),
                (eb,ex+' E: provider\n'),
                (eb,ex.replace("BIND_QUICK_SETTINGS_TILE","WRITE_SECURE_SETTINGS")),
                (eb,ex.replace(names[0],"android.permission.INTERNET"))]:
        reject(lambda:c.apk_metadata(b,x,cert,members,em))
    from xml.etree import ElementTree as ET
    src=(c.ROOT/"apps/english-keyboard/AndroidManifest.xml").read_text()
    c.source_manifest(p,src)
    # E Ink source fixture uses the exact Team 5 manifest contract; actual commit checked at intake.
    ns='xmlns:android="http://schemas.android.com/apk/res/android"'
    es=f'<manifest {ns} package="{e}"><uses-sdk android:minSdkVersion="27" android:targetSdkVersion="27"/>'
    es+="".join(f'<uses-permission android:name="{n}"/>' for n in names)
    es+='<application><service android:exported="true" android:permission="android.permission.BIND_QUICK_SETTINGS_TILE"/></application></manifest>'
    c.source_manifest(e,es)
    reject(lambda:c.source_manifest(e,es.replace(names[0],"android.permission.INTERNET")))
    reject(lambda:c.source_manifest(e,es.replace("uses-permission","uses-permission-sdk-23")))
    permission_node=f'<uses-permission android:name="{names[0]}"/>'
    nested=f'<uses-permission android:name="{names[0]}"><unexpected/></uses-permission>'
    rom.need(permission_node in es,"fixture anchor")
    reject(lambda:c.source_manifest(e,es.replace(permission_node,nested,1)))
    reject(lambda:c.source_manifest(e,es.replace('android:exported="true"','android:exported="false"')))
    folder=work/"root/usr/share/pw3";folder.mkdir(parents=True)
    old=c.PGM+b"\xff"*(1072*1448);new=c.PGM+b"\x7f"*(1072*1448)
    (folder/"sleep-en.pgm").write_bytes(old);(folder/"sleep-en.pgm").chmod(0o644)
    raw=work/"fixture.raw"
    with raw.open("xb") as f:f.truncate(16<<20)
    rom.command("mke2fs","-q","-F","-t","ext4","-b","4096","-d",str(work/"root"),str(raw))
    for req in [f"set_inode_field {c.SLEEP} uid 0",f"set_inode_field {c.SLEEP} gid 0",
                f"ea_set {c.SLEEP} security.selinux u:object_r:system_file:s0"]:
        rom.command("debugfs","-w","-R",req,str(raw))
    rom.fsck(raw)
    h=rom.sha(raw);size=raw.stat().st_size
    m={"schema":1,"kind":"equal-size-runtime-asset","base_raw_sha256":h,"raw_bytes":size,"target":c.SLEEP,
       "before_sha256":rom.digest(old),"after_sha256":rom.digest(new),"asset_commit":"0"*40}
    asset=work/"new.pgm";asset.write_bytes(new)
    for k,v in [("target","/priv-app/test.apk"),("base_raw_sha256","0"*64),("after_sha256","0"*64)]:
        reject(lambda:c.asset_manifest(dict(m,**{k:v}),old,new,h,size))
    reject(lambda:c.asset_manifest(m,old,new[:-1],h,size))
    a=work/"a.raw";b=work/"b.raw"
    x=c._replace_asset(raw,asset,m,a,h,size);y=c._replace_asset(raw,asset,m,b,h,size)
    rom.need(x==y and rom.sha(a)==rom.sha(b),"asset reproduction")
    reject(lambda:c._replace_asset(raw,asset,m,a,h,size))
    print("INTAKE FIXTURES PASS: 30 negatives; PGM metadata/diff/fsck reproducible; APK parser fixtures only",flush=True)

def real(work,packed):
    raw=work/"original.raw";candidate=work/"alpha.raw"
    rom.make_reference_raw(packed,raw)
    rom.edit_image(raw,rom.read_manifest(c.ROOT/"tools/rom/manifests/alpha-001.json"),candidate,rom.RAW_SHA,rom.SYSTEM)
    print("ALPHA COMPAT PASS",json.dumps(c.check_alpha(raw,candidate),sort_keys=True),flush=True)
    try:
        data=c.read_target(candidate,work)
        c.pgm(data)
        print("SLEEP INVENTORY",json.dumps({"path":c.SLEEP,"bytes":len(data),"sha256":rom.digest(data),"stat":rom.debug(candidate,"stat "+c.SLEEP),"attrs":rom.debug(candidate,"ea_list "+c.SLEEP)},sort_keys=True),flush=True)
    except ValueError as e:
        print("SLEEP INTAKE BLOCKED",str(e),flush=True)

if __name__=="__main__":
    p=argparse.ArgumentParser();p.add_argument("--reference",type=Path);a=p.parse_args()
    with tempfile.TemporaryDirectory(prefix="intake-") as d:
        if a.reference:real(Path(d),a.reference)
        else:fixture(Path(d))
