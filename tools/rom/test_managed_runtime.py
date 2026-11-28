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
    with tempfile.TemporaryDirectory(prefix="recovery-native-") as d:
        exe=Path(d)/"native"
        subprocess.run(["cc","-std=c11","-Wall","-Wextra","-Werror",str(ROOT/"tools/rom/recovery_release_test.c"),"-o",str(exe)],check=True)
        subprocess.run([str(exe)],check=True)
    print("MANAGED SOURCE GATES PASS: native parser and source ordering; no runtime proof")
if __name__=="__main__":check()
