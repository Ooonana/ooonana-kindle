// SPDX-License-Identifier: Apache-2.0
// Candidate system_server source, not installed or registered.
package com.android.server.am;

import android.app.TaskStackListener;
import com.android.server.Pw3LifecycleFence;
import android.app.KeyguardManager;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.os.Handler;
import android.os.PowerManager;
import android.os.SystemClock;

/** Platform observation only; the separate authenticated broker owns Binder
 * callbacks. Local AM listeners only post work; never call a remote peer under
 * the AM lock. Broadcasts are hints, never positive authorization. */
final class Pw3ForegroundProducer {
    interface Authority {
        boolean stillAuthorized(long epoch,String nonce);
        // Local atomic fence only, never remote Binder/IO while AM lock is held.
        // Actual independently protected provider must implement this and its
        // corresponding actuator fence before positive production admission.
        default void invalidateForward(long epoch,String nonce) {}
    }
    interface Sink { void focus(long sequence,long request,long time,String pkg,boolean awake); void lost(); }
    static final Authority UNAVAILABLE=(epoch,nonce)->false;
    private final ActivityManagerService am;
    private final ActivityStackSupervisor stacks;
    private final Context context;
    private final Handler handler;
    private final Authority authority;
    private final Sink sink;
    private final long epoch;
    private final String nonce;
    private boolean live,registered,receiverRegistered;
    private long sequence,lastRequest;
    private volatile boolean liveSession;
    private final java.util.concurrent.atomic.AtomicLong generation=new java.util.concurrent.atomic.AtomicLong();
    private long lastClock;
    private final java.util.concurrent.atomic.AtomicInteger changes=new java.util.concurrent.atomic.AtomicInteger();
    private final TaskStackListener tasks=new TaskStackListener(){
        @Override public void onTaskStackChanged(){changed();}
    };
    private final BroadcastReceiver power=new BroadcastReceiver(){
        @Override public void onReceive(Context c,Intent i){changed();}
    };
    Pw3ForegroundProducer(ActivityManagerService am,ActivityStackSupervisor stacks,Context context,
            Handler handler,Authority authority,Sink sink,long epoch,String nonce){
        this.am=am;this.stacks=stacks;this.context=context;this.handler=handler;
        this.authority=authority;this.sink=sink;this.epoch=epoch;this.nonce=nonce;
        this.confirm=()->observe(0,true);
    }
    boolean start(){
        if(live||epoch<=0||nonce==null||!nonce.matches("[0-9a-f-]{36}")||sink==null)return false;
        // No substitute provider may enable this candidate.
        if(authority!=UNAVAILABLE||!authority.stillAuthorized(epoch,nonce))return false;
        live=true;liveSession=true;
        try{
            am.mTaskChangeNotificationController.registerTaskStackListener(tasks);registered=true;
            IntentFilter filter=new IntentFilter();
            filter.addAction(Intent.ACTION_SCREEN_ON);filter.addAction(Intent.ACTION_SCREEN_OFF);
            filter.addAction(Intent.ACTION_USER_PRESENT);
            context.registerReceiver(power,filter,null,handler);receiverRegistered=true;
            changed();return true;
        }catch(RuntimeException e){stop();return false;}
    }
    // Never coalesce away negative/changed focus. Every queued transition
    // sends an immediate uncertain observation before one-shot confirmation.
    void changed(){
        if(!liveSession)return;
        authority.invalidateForward(epoch,nonce);
        if(generation.incrementAndGet()<=0){invalidate();return;}
        if(changes.incrementAndGet()>32){changes.decrementAndGet();invalidate();return;}
        if(!handler.post(()->{try{if(live){handler.removeCallbacks(confirm);observe(0,false);
            if(live)handler.postDelayed(confirm,300);}}finally{changes.decrementAndGet();}})){changes.decrementAndGet();invalidate();}
    }
    private final Runnable confirm;
    // Only the protected internal AM transport may invoke this; it must
    // authenticate the actual broker and bind the current lease.
    void sample(long request){
        if(!handler.post(()->{
            if(!live)return;
            if(request<=lastRequest||!authority.stillAuthorized(epoch,nonce)){stop();return;}
            lastRequest=request;observe(request,true);
        }))invalidate();
    }
    private void observe(long request,boolean confirmed){
        if(!live)return;
        if(!authority.stillAuthorized(epoch,nonce)){stop();return;}
        final long observedGeneration=generation.get();
        final long lifecycle=Pw3LifecycleFence.capture();
        try{
            PowerManager pm=(PowerManager)context.getSystemService(Context.POWER_SERVICE);
            KeyguardManager km=(KeyguardManager)context.getSystemService(Context.KEYGUARD_SERVICE);
            if(pm==null||km==null){stop();return;}
            // Power/owner lock are independent from package. Check around AM
            // snapshot; an inconsistent observation is LOST, not a positive.
            boolean interactive=pm.isInteractive(), locked=km.isKeyguardLocked();
            String pkg;boolean amAwake;long time;
            synchronized(am){
                amAwake=!am.isSleepingLocked()&&!stacks.pw3KeyguardLocked();
                pkg=stacks.pw3SingleResumedPackageLocked();
                time=SystemClock.elapsedRealtime();
            }
            if(interactive!=pm.isInteractive()||locked!=km.isKeyguardLocked()||
                    !authority.stillAuthorized(epoch,nonce)){stop();return;}
            if(interactive&&!locked&&!amAwake){stop();return;}
            boolean awake=interactive&&!locked&&amAwake;
            // A real transition with an awake/unlocked screen sends null,true.
            // A positive identity requires the one-shot post-change dwell.
            if(time<=0||time<lastClock||observedGeneration!=generation.get()||!Pw3LifecycleFence.current(lifecycle)||!liveSession||sequence==Long.MAX_VALUE){stop();return;}
            lastClock=time;
            sink.focus(++sequence,request,time,awake&&confirmed?pkg:null,awake);
            if(!awake)stop();
        }catch(RuntimeException e){stop();}
    }
    void invalidate(){liveSession=false;generation.incrementAndGet();authority.invalidateForward(epoch,nonce);handler.post(this::stop);}
    void stop(){
        if(!live)return;
        live=false;liveSession=false;handler.removeCallbacks(confirm);
        try{
            if(registered){registered=false;am.mTaskChangeNotificationController.unregisterTaskStackListener(tasks);}
        }finally{
            try{if(receiverRegistered){receiverRegistered=false;context.unregisterReceiver(power);}}
            finally{sink.lost();}
        }
    }
}
