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
    private volatile SessionDeadline current;
    private final AtomicBoolean queued=new AtomicBoolean();
    public RecoverySupervisor(SerializedActuator a,Executor e){actuator=a;executor=e;}
    public synchronized boolean admit(SessionDeadline s){
        if(current!=null||queued.get()||!actuator.admit(s))return false;
        current=s;return true;
    }
    public boolean lost(SessionDeadline s){
        if(s==null||current!=s)return false;
        s.invalidate();
        if(!queued.compareAndSet(false,true))return true;
        try{
            executor.execute(()->{
                try{
                    if(current==s&&actuator.recoverSession(s)){
                        synchronized(this){if(current==s)current=null;}
                    }
                }finally{queued.set(false);}
            });
            return true;
        }catch(RuntimeException e){queued.set(false);return false;}
    }
    public synchronized boolean recoverAtStartup(){
        // Startup recovery is a separate authenticated owner operation.
        return current==null&&!queued.get()&&actuator.recover();
    }
}
