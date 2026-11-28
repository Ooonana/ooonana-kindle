#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Read-only exact compile closure. No download, compile, dispatch, staging,
signing, image modification or device access. Optional actual AOSP checkout
preflight validates pins and applies candidate patches only in scratch."""
import argparse, hashlib, json, subprocess, sys, tempfile
from pathlib import Path
import xml.etree.ElementTree as ET
ROOT=Path(__file__).resolve().parents[2]
C=ROOT/"docs/ooonana/rom/platform-candidate"
TEAM5="337511b88007a8a8639318af2843a91f04cfebb2"
PINS={"frameworks/base":"7e7ea0991020d15cdb69c5da933c282c92f884ef",
      "frameworks/native":"5dd8c54fe37a50f4cbf2769176509e90ef42ddf0",
      "hardware/libhardware":"99f49b759d52a9f084e571357811a01ef041348f",
      "system/core":"33421af60f4a5c73b34119c195c5f53d9eadca0e",
      "bionic":"fcabaf45b7a17a2b67b3a7cc019da4b396966bce"}
AM="services/core/java/com/android/server/"
SF="services/surfaceflinger/"
COPY={"frameworks/base":{"Pw3LifecycleFence.java":AM+"Pw3LifecycleFence.java",
    "Pw3ProtectedRegistration.java":AM+"Pw3ProtectedRegistration.java",
    **{n+".java":AM+"am/"+n+".java" for n in ("Pw3ForegroundProducer","Pw3InternalFocusSink","Pw3InternalSampleEndpoint")}},
    "frameworks/native":{"Hwc1Transport.h":SF+"DisplayHardware/Hwc1Transport.h","Pw3HwcEndpoint.h":SF+"Pw3HwcEndpoint.h"}}
PATCHES={"frameworks/base":("foreground-observation.patch","direct-lifecycle-fence.patch"),
         "frameworks/native":("hwc1-live-transport.patch","hwc1-power-fence.patch")}
BROKER=("Pw3PlatformBroker","FocusOrder","RefreshDelivery","SessionDeadline","SerializedActuator",
        "ProtectedActuatorJournal","DurableActuatorJournal","AuthenticatedActuatorAnchor","RecoverySupervisor","ActuatorBackendLifetime","Hwc1BinderPort")
POLICY=("Policy","PropertyTransaction","RecoveryRecord")
WIRE=("BrokerWire.java","AndroidParcelWire.java")
MODULES=("services","surfaceflinger","hwcomposer.pw3","gralloc.pw3","pw3-boottime-probe")
def need(v):
    if not v: raise ValueError("compile contract unavailable")
def run(args,cwd=ROOT):
    p=subprocess.run(args,cwd=cwd,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL)
    need(p.returncode==0);return p.stdout
def digest(data):return hashlib.sha256(data).hexdigest()
def manifest():
    lock=json.loads((ROOT/"source-lock.json").read_text())["aosp"]
    data=(ROOT/lock["resolved_manifest"]).read_bytes()
    need(digest(data)==lock["resolved_manifest_sha256"])
    projects={}
    for p in ET.fromstring(data).findall("project"):
        path=p.get("path",p.get("name"));rev=p.get("revision")
        need(path and not Path(path).is_absolute() and ".." not in Path(path).parts and
             path not in projects and rev and len(rev)==40 and all(c in "0123456789abcdef" for c in rev))
        projects[path]=rev
    need(all(projects.get(k)==v for k,v in PINS.items()))
    return lock,projects
def closure():
    lock,projects=manifest()
    board=(ROOT/"device/amazon/pw3/BoardConfig.mk").read_text().splitlines()
    need(all(x in board for x in ("TARGET_ARCH := arm","TARGET_ARCH_VARIANT := armv7-a-neon",
         "TARGET_USES_64_BIT_BINDER := false","TARGET_USES_HWC2 := false")))
    src={}
    for project,files in COPY.items():
        for name,dst in files.items():src[project+"/"+dst]=digest((C/name).read_bytes())
    for project,patches in PATCHES.items():
        for name in patches:src["candidate-patch/"+project+"/"+name]=digest((C/name).read_bytes())
    for name in BROKER:src["sdk/"+name+".java"]=digest((C/(name+".java")).read_bytes())
    for name in POLICY:
        path="apps/eink-center/src/org/ooonana/eink/"+name+".java"
        src["sdk/"+name+".java"]=digest(run(["git","show",TEAM5+":"+path]))
    for name in WIRE:
        path="apps/eink-center/platform-contract/src/org/ooonana/platform/epdc/wire/"+name
        data=(ROOT/path).read_bytes()
        need(data==run(["git","show",TEAM5+":"+path]));src["sdk/"+name]=digest(data)
    for name in ("Pw3BootLocalAuthority.h","init-property-boundary.patch"):
        src["inactive-init-authority/"+name]=digest((C/name).read_bytes())
    need(len(BROKER)+len(POLICY)+len(WIRE)==16)
    for name in ("boottime_probe.c","Android.mk"):
        src["probe/"+name]=digest((C/"boottime-probe"/name).read_bytes())
    for sub in ("composer","gralloc","epdc"):
        for path in sorted((ROOT/"device/amazon/pw3"/sub).rglob("*")):
            if path.is_file():src[str(path.relative_to(ROOT))]=digest(path.read_bytes())
    return {"schema":1,"aosp_manifest_sha256":lock["resolved_manifest_sha256"],"project_count":len(projects),
            "platform_jdk":"8 (AOSP prebuilts)","sdk_jdk":"17 (separate approved API27 SDK)",
            "modules":list(MODULES),"product":"pw3-userdebug","architecture":"armv7-a-neon/HWC1/32-bit Binder",
            "team5":TEAM5,"sources":src,"compiled":False,"runtime_verified":False,"activation":False}
def check_checkout(root):
    lock,projects=manifest()
    need(run(["git","rev-parse","HEAD"],root/".repo/manifests").decode().strip()==lock["manifest_commit"])
    for path,revision in projects.items():
        need(run(["git","rev-parse","HEAD"],root/path).decode().strip()==revision)
    series=dict(x.split() for x in (ROOT/"patches/projects.txt").read_text().splitlines() if x.strip() and not x.startswith("#"))
    for project,patches in PATCHES.items():
        actual=root/project
        ledger=json.loads((actual/".pw3-applied-patches.json").read_text())
        expected=[{"name":p.name,"sha256":digest(p.read_bytes())} for p in sorted((ROOT/"patches"/series[project]).glob("*.patch"))]
        need(ledger==expected)
        with tempfile.TemporaryDirectory(prefix="pw3-candidate-check-") as d:
            scratch=Path(d)
            for name in patches:
                for line in (C/name).read_text().splitlines():
                    if line.startswith("--- a/"):
                        rel=Path(line[6:]);need(not rel.is_absolute() and ".." not in rel.parts)
                        dest=scratch/rel
                        if not dest.exists():
                            dest.parent.mkdir(parents=True,exist_ok=True);dest.write_bytes((actual/rel).read_bytes())
            run(["git","init","-q"],scratch)
            for name in patches:
                run(["git","apply","--check",str(C/name)],scratch)
                run(["git","apply",str(C/name)],scratch)
            for name,dest in COPY[project].items():
                need(not (actual/dest).exists() and (C/name).is_file())
    # Separate deny-only init experiment; never stage or include in module list.
    core=root/"system/core"
    upstream=run(["git","show",PINS["system/core"]+":init/property_service.cpp"],core)
    need(run(["git","rev-parse",PINS["system/core"]+":init/property_service.cpp"],core).decode().strip()=="fd14bd66f651dab65e2543224514b847493d1d69")
    with tempfile.TemporaryDirectory(prefix="pw3-init-candidate-") as d:
        scratch=Path(d);(scratch/"init").mkdir()
        (scratch/"init/property_service.cpp").write_bytes(upstream)
        run(["git","init","-q"],scratch)
        run(["git","apply","--check",str(C/"init-property-boundary.patch")],scratch)
    for sub in ("composer","gralloc","epdc"):
        for p in (ROOT/"device/amazon/pw3"/sub).rglob("*"):
            if p.is_file():need((root/p.relative_to(ROOT)).read_bytes()==p.read_bytes())
def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--aosp-root",type=Path,help="approved prepared matching checkout; read-only")
    args=p.parse_args()
    try:
        receipt=closure()
        if args.aosp_root:check_checkout(args.aosp_root.resolve())
        print("OREO_COMPILE_PREFLIGHT_PASS sources=%d pinned_projects=%d checkout_checked=%s compiled=false"%
              (len(receipt["sources"]),receipt["project_count"],str(bool(args.aosp_root)).lower()))
    except Exception:
        print("OREO_COMPILE_PREFLIGHT_FAIL",file=sys.stderr);return 1
    return 0
if __name__=="__main__":sys.exit(main())
