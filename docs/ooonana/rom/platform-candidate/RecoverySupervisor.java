// SPDX-License-Identifier: Apache-2.0
package org.ooonana.platform.epdc;
import java.util.concurrent.Executor;
import java.util.concurrent.atomic.AtomicBoolean;

/** Independent actuator owner keeps its own executor and journal. A backend
 * death callback fences before scheduling recovery. An old queued callback
 * cannot restore a new generation. Failure leaves the fence closed and journal
 * retained; trusted owner may explicitly retry, never resume forward writes. */
public final class RecoverySupervisor {
    private final SerializedActuator actuator;
    private final Executor executor;
    private static final class Entry {
        final SessionDeadline session;final AtomicBoolean queued=new AtomicBoolean();
        Entry(SessionDeadline s){session=s;}
    }
    private volatile Entry current;
    public RecoverySupervisor(SerializedActuator a,Executor e){actuator=a;executor=e;}
    public synchronized boolean admit(SessionDeadline s){
        if(current!=null||!actuator.admit(s))return false;
        current=new Entry(s);return true;
    }
    public boolean lost(SessionDeadline s){
        Entry entry=current;
        if(s==null||entry==null||entry.session!=s)return false;
        s.invalidate();
        if(!entry.queued.compareAndSet(false,true))return true;
        try{
            executor.execute(()->{
                try{
                    if(current==entry&&actuator.recoverSession(s)){
                        synchronized(this){if(current==entry)current=null;}
                    }
                }finally{entry.queued.set(false);}
            });
            return true;
        }catch(RuntimeException e){entry.queued.set(false);return false;}
    }
    public synchronized boolean recoverAtStartup(){
        // Startup recovery is a separate authenticated owner operation.
        return current==null&&actuator.recover();
    }
}
