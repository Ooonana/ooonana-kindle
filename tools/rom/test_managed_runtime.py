#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
"""Read-only source contract checks; no device claims or authority issuance."""
from pathlib import Path
import subprocess
import tempfile
import edit_image as rom

ROOT=rom.ROOT
def check():
    p=(ROOT/"device/amazon/pw3/preinit/ManagedTestFileInit.h").read_text()
    main=p[p.index("int main(void) {"):]
    needles=["recovery_read_release(&recovery","pw3_fat_cross_check","sha_fd(datafd,data.size",
             "verified_system=open","mount(system,\"/system\"","recovery_consume_release(&recovery",
             "recovery_publish_evidence(&recovery",
             "pw3_file_map_create(control, PW3_FILE_DATA","mount(userdata,","execve("]
    positions=[main.index(n) for n in needles]
    rom.need(positions==sorted(positions),"managed preinit gate ordering")
    rom.need("!pw3_ext4_clean(sb, data.size)" in main and "managed recovery report area required" in main,"clean checkpoint/report requirement")
    rom.need("testfile_stamp_matches(" not in p and "testfile_recheck_write(" not in p,"managed cache bypass")
    rom.need("PW3_MANAGED_RECOVERY_CANDIDATE_V11_INHIBITED" in p and
             "return false;\n}\nstatic bool recovery_consume_release" in p,"unavailable trust source")
    legacy=(ROOT/"device/amazon/pw3/preinit/TestFileInit.h").read_text()
    rom.need("pw3_recovery_inhibited(FAT_MOUNT)" in legacy and "test system image SHA256 rejected" in legacy,"legacy recovery retained")
    f=(ROOT/"device/amazon/pw3/gralloc/framebuffer.cpp").read_text()
    rom.need(f.count("pw3::WaitUpdate")==1 and f.count("waitFor(d, next, &collision)")==1,"sole completion waiter")
    rom.need("refresh.finished(d->refresh.epochValue()" in f and
             "bool refreshAuthorized(uint64_t epoch) { (void)epoch; return false; }" in f,"disabled transport")
    h=(ROOT/"device/amazon/pw3/gralloc/PanelOps.h").read_text()
    rom.need("ops->version == 4" in h and "Pw3PanelOpsMagic, 4" in f,"matched private ABI")
    composer=(ROOT/"device/amazon/pw3/composer/composer.cpp").read_text()
    for name,call in [("pw3_composer_refresh","->refresh("),("pw3_composer_refresh_status","->refreshStatus("),("pw3_composer_refresh_cancel","->refreshCancel(")]:
        part=composer[composer.index('extern "C" '+("void " if name.endswith("cancel") else "int ")+name+"("):]
        rom.need(part.index("hold(d->render)")<part.index(call),"render lock before private transport")
    producer=(ROOT/"docs/ooonana/rom/platform-candidate/Pw3ForegroundProducer.java").read_text()
    rom.need("authority!=UNAVAILABLE||!authority.stillAuthorized" in producer and "synchronized(am)" in producer and
             "awake&&confirmed?pkg:null,awake" in producer and "handler.postDelayed(confirm,300)" in producer and "observe(request,true)" in producer and
             "postDelayed(this" not in producer,"candidate producer remains inhibited and event driven")
    broker=(ROOT/"docs/ooonana/rom/platform-candidate/Pw3PlatformBroker.java").read_text()
    rom.need('private final Port port=null' in broker and 'BACKEND_SIGNER=""' in broker and
             "Binder.getCallingUid()" in broker and "pkgs.length!=1" in broker and "delivery.status(state,marker[0]" in broker and
             "port.claimLease(uid,g,n)" in broker and "handler.postDelayed(leaseExpiry,expires-now)" in broker and
             "g!=epoch||n==null||!n.equals(nonce)" in broker and "port.sourceAuthorized(uid,this,g,n)" in broker and
             "reply!=null" not in broker and "BrokerWire.readControl(new AndroidParcelWire(data),code)" in broker and "BrokerWire.writeEvent(new AndroidParcelWire(p),e)" in broker,
             "broker unavailable and exact peer/marker gates")
    endpoint=(ROOT/"docs/ooonana/rom/platform-candidate/Pw3HwcEndpoint.h").read_text()
    rom.need("static bool registered" in endpoint and "(void)s;(void)uid;return false" in endpoint and
             "postMessageAsync(new Work" in endpoint and "IPCThreadState::self()->getCallingUid()" in endpoint and
             "session_->lost.exchange(true)" in endpoint and "invalidateEpoch(session->epoch)" in endpoint and "WaitUpdate" not in endpoint,"private owner-thread capability remains disabled")
    helper=(ROOT/"boot/launcher/helper.c").read_text()
    rom.need(helper.index("install_prepare();")<helper.index('"managed_recovery_inhibited"')<
             helper.index("pw3_logs_rotate(") and helper.index("install(); alarm(90);")<
             helper.index('"managed_recovery_inhibited_before_handoff"')<helper.index("preflight_pm();"),
             "stock entry inhibition before mutation and handoff")
    with tempfile.TemporaryDirectory(prefix="recovery-native-") as d:
        exe=Path(d)/"native"
        subprocess.run(["cc","-std=c11","-Wall","-Wextra","-Werror",str(ROOT/"tools/rom/recovery_release_test.c"),"-o",str(exe)],check=True)
        subprocess.run([str(exe)],check=True)
    subprocess.run(["bash",str(ROOT/"apps/eink-center/platform-contract/run-host.sh")],check=True)
    subprocess.run(["python3",str(ROOT/"tools/rom/test_platform_v2_interop.py")],check=True)
    subprocess.run(["python3",str(ROOT/"tools/rom/test_actuator_runtime.py")],check=True)
    subprocess.run(["python3",str(ROOT/"tools/rom/test_oreo_compile_preflight.py")],check=True)
    print("MANAGED SOURCE GATES PASS: native parser and source ordering; no runtime proof")
if __name__=="__main__":check()
