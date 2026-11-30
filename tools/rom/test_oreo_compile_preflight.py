#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Actual local lifecycle and clock capability fixture; no target compile."""
from pathlib import Path
import tempfile,subprocess
import oreo_compile_preflight as plan
C=plan.C
def main():
    receipt=plan.closure()
    assert receipt["compiled"] is False and receipt["activation"] is False
    assert set(receipt["modules"])=={"services","surfaceflinger","hwcomposer.pw3","gralloc.pw3","pw3-boottime-probe"}
    assert len(receipt["sources"])>20
    with tempfile.TemporaryDirectory() as d:
        w=Path(d);java=w/"FenceTest.java"
        java.write_text('''import com.android.server.Pw3LifecycleFence;
public class FenceTest {public static void main(String[] args){
 long a=Pw3LifecycleFence.capture();if(!Pw3LifecycleFence.current(a))throw new AssertionError();
 Pw3LifecycleFence.changed();if(Pw3LifecycleFence.current(a))throw new AssertionError();
 long b=Pw3LifecycleFence.capture();if(b<=a||!Pw3LifecycleFence.current(b))throw new AssertionError();
 Pw3LifecycleFence.changed();if(Pw3LifecycleFence.current(b))throw new AssertionError();
}}''')
        subprocess.run(["javac","--release","8","-d",str(w),str(C/"Pw3LifecycleFence.java"),str(java)],check=True)
        subprocess.run(["java","-cp",str(w),"FenceTest"],check=True)
        exe=w/"probe"
        subprocess.run(["cc","-std=gnu11","-Wall","-Wextra","-Werror",str(C/"boottime-probe/boottime_probe.c"),"-o",str(exe)],check=True)
        subprocess.run([str(exe)],check=True)
    for patch,anchor in (("direct-lifecycle-fence.patch","setHalAutoSuspendModeLocked"),("hwc1-power-fence.patch","mPw3Transport.powerTransition()")):
        assert anchor in (C/patch).read_text()
    print("OREO_CANDIDATE_HOST_PASS source closure, direct fence and host BOOTTIME probe; no target compile")
if __name__=="__main__":main()
