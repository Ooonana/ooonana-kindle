// SPDX-License-Identifier: Apache-2.0
// Candidate source intended for frameworks/base/services/core/java/com/android/server/am.
// Not installed, registered, or compiled by this branch.
package com.android.server.am;

import android.os.Handler;
import android.os.IBinder;
import android.os.Parcel;
import android.os.SystemClock;

/** Actual event encoder for Team5's events.v1 callback. Only the future
 * authenticated platform broker may create a session. No caller-provided
 * package, display or policy evidence is accepted. */
final class Pw3ForegroundProducer {
    interface Authority {
        boolean stillAuthorized(long epoch, String nonce);
    }
    static final Authority UNAVAILABLE = (epoch,nonce)->false;
    private final ActivityManagerService am;
    private final ActivityStackSupervisor stacks;
    private final Handler handler;
    private final Authority authority;
    private final IBinder callback;
    private final long epoch;
    private final String nonce;
    private boolean live;
    private final IBinder.DeathRecipient death;
    Pw3ForegroundProducer(ActivityManagerService am, ActivityStackSupervisor stacks,
            Handler handler, Authority authority, IBinder callback,long epoch,String nonce) {
        this.am=am;this.stacks=stacks;this.handler=handler;this.authority=authority;
        this.callback=callback;this.epoch=epoch;this.nonce=nonce;
        this.death=()->this.handler.post(this::stop);
    }
    // All lifecycle calls on this handler; no binder calls under AM lock.
    boolean start() {
        if(live||epoch<=0||nonce==null||!nonce.matches("[0-9a-f-]{36}")||callback==null||authority==null)return false;
        // Deliberately no positive authority available in candidate.
        if(authority!=UNAVAILABLE||!authority.stillAuthorized(epoch,nonce))return false;
        try{callback.linkToDeath(death,0);}catch(android.os.RemoteException e){return false;}
        live=true;handler.post(sample);return true;
    }
    private boolean send(int code,long time,String pkg) {
        Parcel p=Parcel.obtain();
        try {
            p.writeInterfaceToken("org.ooonana.platform.epdc.events.v1");
            p.writeLong(epoch);p.writeString(nonce);
            if(code==2){p.writeLong(time);p.writeString(pkg);p.writeInt(pkg==null?0:1);}
            return callback.transact(code,p,null,IBinder.FLAG_ONEWAY);
        } catch(android.os.RemoteException|RuntimeException e){return false;}
        finally{p.recycle();}
    }
    private final Runnable sample=new Runnable(){
        public void run(){
            if(!live)return;
            if(!authority.stillAuthorized(epoch,nonce)){stop();return;}
            String pkg;long time;
            synchronized(am){pkg=stacks.pw3SingleResumedPackageLocked();time=SystemClock.elapsedRealtime();}
            if(!authority.stillAuthorized(epoch,nonce)||!send(2,time,pkg)){stop();return;}
            handler.postDelayed(this,1000);
        }
    };
    void stop(){
        if(!live)return;live=false;handler.removeCallbacks(sample);
        send(3,0,null);
        try{callback.unlinkToDeath(death,0);}catch(java.util.NoSuchElementException ignored){}
    }
}
