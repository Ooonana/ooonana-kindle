// SPDX-License-Identifier: Apache-2.0
package com.android.server;
import java.util.concurrent.atomic.AtomicLong;
/** Framework-local synchronous fence. No IO, remote Binder, callbacks or
 * writes under AM/PMS locks. Wakeup never authorizes. The protected
 * cross-process actuator must independently enforce loss. */
public final class Pw3LifecycleFence {
    private static final AtomicLong generation=new AtomicLong(1);
    private Pw3LifecycleFence(){}
    public static void changed(){
        for(;;){
            long g=generation.get();
            if(g==Long.MAX_VALUE||generation.compareAndSet(g,g+1))return;
        }
    }
    public static long capture(){return generation.get();}
    public static boolean current(long g){return g>0&&g!=Long.MAX_VALUE&&generation.get()==g;}
}
