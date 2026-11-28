// SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
// SPDX-License-Identifier: Apache-2.0
package org.ooonana.eink.backend;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.os.Handler;
import android.os.SystemClock;
import org.ooonana.eink.CandidateIdentity;
import org.ooonana.eink.Policy;

/** Local lifecycle integration; screen-off is a revocation signal, not proof of
 * foreground identity. All positive focus/marker events require an authorized port. */
final class PlatformEvents implements PlatformPort.Events {
    interface Sink {
        boolean permits(CandidateIdentity identity,boolean automatic);
        CandidateIdentity identity();
        void focus(long now,long eventTime,String pkg,Policy desired,boolean awake);
        void lost();
        void uncertain();
        void accepted(long epoch,long id,int marker,boolean drained);
        void finished(long epoch,long id,int marker,boolean success);
    }
    private final Context context;private final Handler handler;private final PlatformPort port;private final Sink sink;
    private volatile boolean registered;private volatile long epoch;private boolean automatic;
    private long lastDelivered=-1;
    private final Runnable expiry=this::expireFocus;
    private final Runnable deliverFocus=()->drainFocus();
    private boolean queued,queuedUncertainty,queuedSleep;private long focusEpoch,focusTime;private String focusPackage;private boolean focusAwake;
    private final BroadcastReceiver screen=new BroadcastReceiver(){
        @Override public void onReceive(Context c,Intent i){if(Intent.ACTION_SCREEN_OFF.equals(i.getAction()))sink.lost();}
    };
    PlatformEvents(Context context,Handler handler,PlatformPort port,Sink sink){this.context=context;this.handler=handler;this.port=port;this.sink=sink;}
    private void expireFocus(){if(registered&&automatic)sink.uncertain();}
    boolean start(boolean enableAutomation){
        if(registered)return true;
        CandidateIdentity id=sink.identity();
        if(id==null||!port.authorized(id)||!sink.permits(id,enableAutomation)||port.epoch()<=0)return false;
        try{
            epoch=port.epoch();automatic=enableAutomation;lastDelivered=-1;registered=true;context.registerReceiver(screen,new IntentFilter(Intent.ACTION_SCREEN_OFF));port.register(this);return true;
        }catch(Exception e){stop();return false;}
    }
    void stop(){
        if(!registered)return;registered=false;epoch=0;handler.removeCallbacks(expiry);handler.removeCallbacks(deliverFocus);
        synchronized(this){queued=false;queuedUncertainty=false;queuedSleep=false;focusPackage=null;}
        try{port.unregister();}catch(Exception ignored){}
        try{context.unregisterReceiver(screen);}catch(IllegalArgumentException ignored){}
    }
    private boolean current(long gen,boolean auto){
        CandidateIdentity id=sink.identity();
        return registered&&gen==epoch&&id!=null&&port.authorized(id)&&sink.permits(id,auto);
    }
    public void foreground(long gen,long time,String pkg,boolean awake){
        synchronized(this){if(!registered||gen!=epoch)return;
            if(!awake)queuedSleep=true;
            if(queued&&(pkg==null||focusPackage==null||!java.util.Objects.equals(pkg,focusPackage)||time<=focusTime))queuedUncertainty=true;
            focusEpoch=gen;focusTime=time;focusPackage=pkg;focusAwake=awake;
            if(!queued){queued=true;handler.post(deliverFocus);}}
    }
    private void drainFocus(){
        long gen,time;String pkg;boolean awake,uncertainty,sleep;
        synchronized(this){gen=focusEpoch;time=focusTime;pkg=focusPackage;awake=focusAwake;uncertainty=queuedUncertainty;sleep=queuedSleep;queued=false;queuedUncertainty=false;queuedSleep=false;focusPackage=null;}
        if(!registered||!automatic||gen!=epoch)return; // late callbacks from an old subscription are ignored
        long now=SystemClock.elapsedRealtime();
        if(!current(gen,true)||!awake||sleep){handler.removeCallbacks(expiry);sink.lost();return;}
        if(time<0||now<time||now-time>=2000||time<=lastDelivered){handler.removeCallbacks(expiry);sink.uncertain();return;}
        lastDelivered=time;
        if(uncertainty||pkg==null)sink.uncertain();
        if(pkg==null){handler.removeCallbacks(expiry);return;}
        try{
            sink.focus(now,time,pkg,port.assigned(pkg),true);
            handler.removeCallbacks(expiry);long remaining=2000-(SystemClock.elapsedRealtime()-time);
            if(remaining<=0)sink.uncertain();else handler.postDelayed(expiry,remaining);
        }catch(Exception e){handler.removeCallbacks(expiry);sink.uncertain();}
    }
    public void lost(long gen){handler.post(()->{if(registered&&gen==epoch)sink.lost();});}
    public void refreshAccepted(long gen,long id,int marker,boolean drained){handler.post(()->{if(current(gen,false))sink.accepted(gen,id,marker,drained);});}
    public void refreshFinished(long gen,long id,int marker,boolean success){handler.post(()->{if(current(gen,false))sink.finished(gen,id,marker,success);});}
}
