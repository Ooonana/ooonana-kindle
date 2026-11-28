// SPDX-License-Identifier: Apache-2.0
// Candidate system_server source, not installed or registered.
package com.android.server.am;

import android.app.TaskStackListener;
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
    interface Authority { boolean stillAuthorized(long epoch,String nonce); }
    interface Sink { void focus(long time,String pkg,boolean awake); void lost(); }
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
        this.change=this::onChange;this.confirm=()->observe(true);
    }
    boolean start(){
        if(live||epoch<=0||nonce==null||!nonce.matches("[0-9a-f-]{36}")||sink==null)return false;
        // No substitute provider may enable this candidate.
        if(authority!=UNAVAILABLE||!authority.stillAuthorized(epoch,nonce))return false;
        live=true;
        try{
            am.mTaskChangeNotificationController.registerTaskStackListener(tasks);registered=true;
            IntentFilter filter=new IntentFilter();
            filter.addAction(Intent.ACTION_SCREEN_ON);filter.addAction(Intent.ACTION_SCREEN_OFF);
            filter.addAction(Intent.ACTION_USER_PRESENT);
            context.registerReceiver(power,filter,null,handler);receiverRegistered=true;
            changed();return true;
        }catch(RuntimeException e){stop();return false;}
    }
    // Can be called under AM lock or on a Binder thread. Coalesce on handler.
    void changed(){handler.removeCallbacks(change);handler.post(change);}
    private final Runnable change,confirm;
    private void onChange(){
        if(!live)return;
        handler.removeCallbacks(confirm);
        observe(false);
        if(live)handler.postDelayed(confirm,300); // exactly one dwell, never self-rearms
    }
    private void observe(boolean confirmed){
        if(!live)return;
        if(!authority.stillAuthorized(epoch,nonce)){stop();return;}
        try{
            PowerManager pm=(PowerManager)context.getSystemService(Context.POWER_SERVICE);
            KeyguardManager km=(KeyguardManager)context.getSystemService(Context.KEYGUARD_SERVICE);
            if(pm==null||km==null){stop();return;}
            // Power/owner lock are independent from package. Check around AM
            // snapshot; an inconsistent observation is LOST, not a positive.
            boolean interactive=pm.isInteractive(), locked=km.isKeyguardLocked();
            String pkg;boolean amAwake;long time;
            synchronized(am){
                amAwake=!am.isSleepingLocked()&&!stacks.mKeyguardController.isKeyguardLocked();
                pkg=stacks.pw3SingleResumedPackageLocked();
                time=SystemClock.elapsedRealtime();
            }
            if(interactive!=pm.isInteractive()||locked!=km.isKeyguardLocked()||
                    !authority.stillAuthorized(epoch,nonce)){stop();return;}
            if(interactive&&!locked&&!amAwake){stop();return;}
            boolean awake=interactive&&!locked&&amAwake;
            // A real transition with an awake/unlocked screen sends null,true.
            // A positive identity requires the one-shot post-change dwell.
            sink.focus(time,awake&&confirmed?pkg:null,awake);
            if(!awake)stop();
        }catch(RuntimeException e){stop();}
    }
    void stop(){
        if(!live)return;
        live=false;handler.removeCallbacks(change);handler.removeCallbacks(confirm);
        try{
            if(registered){registered=false;am.mTaskChangeNotificationController.unregisterTaskStackListener(tasks);}
        }finally{
            try{if(receiverRegistered){receiverRegistered=false;context.unregisterReceiver(power);}}
            finally{sink.lost();}
        }
    }
}
