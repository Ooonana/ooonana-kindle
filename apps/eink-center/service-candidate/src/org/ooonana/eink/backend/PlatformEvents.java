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
import org.ooonana.eink.ReadingWatch;

/** Owner-scoped v2 subscription. No continuous idle sampling. Ordered producer
 * must deliver every transition, distinct awake state, and correlated snapshots.
 * Missing, late or out-of-order evidence stops the session. */
final class PlatformEvents implements PlatformPort.Events {
    interface Sink {
        boolean permits(CandidateIdentity identity,boolean automatic);
        CandidateIdentity identity();
        void focus(long now,long eventTime,String pkg,Policy desired,boolean awake);
        void invalidateForward();
        void lost();
        void uncertain();
        boolean holding();
        boolean writing();
        long nextEvaluation();
        void accepted(long epoch,long id,int marker,boolean drained);
        void finished(long epoch,long id,int marker,boolean success);
    }
    private final Context context;private final Handler handler;private final PlatformPort port;private final Sink sink;
    private final ReadingWatch watch=new ReadingWatch();
    private volatile boolean registered;private volatile long epoch;private boolean automatic;
    private final Runnable timer=this::onTimer;
    private final Runnable deliverFocus=this::drainFocus;
    private boolean queued,queuedUncertainty,queuedSleep;
    private long focusTime,focusSequence;
    private String focusPackage,receivedPackage;
    private boolean focusAwake,receivedAwake;
    private volatile long deliveredSequence;
    private final BroadcastReceiver screen=new BroadcastReceiver(){
        @Override public void onReceive(Context c,Intent i){if(Intent.ACTION_SCREEN_OFF.equals(i.getAction())){sink.invalidateForward();sink.lost();}}
    };
    PlatformEvents(Context context,Handler handler,PlatformPort port,Sink sink){this.context=context;this.handler=handler;this.port=port;this.sink=sink;}
    boolean start(boolean enableAutomation){
        if(registered)return false;
        CandidateIdentity id=sink.identity();
        if(id==null||!port.authorized(id)||!sink.permits(id,enableAutomation)||port.epoch()<=0||
           (enableAutomation&&!port.orderedFocusApproved()))return false;
        try{
            epoch=port.epoch();automatic=enableAutomation;registered=true;
            context.registerReceiver(screen,new IntentFilter(Intent.ACTION_SCREEN_OFF));port.register(this);
            if(automatic)reschedule();
            return true;
        }catch(Exception e){stop();return false;}
    }
    void stop(){
        if(!registered)return;registered=false;epoch=0;watch.close();sink.invalidateForward();
        handler.removeCallbacks(timer);handler.removeCallbacks(deliverFocus);
        synchronized(this){queued=false;queuedUncertainty=false;queuedSleep=false;focusPackage=null;receivedPackage=null;}
        try{port.unregister();}catch(Exception ignored){}
        try{context.unregisterReceiver(screen);}catch(IllegalArgumentException ignored){}
    }
    private boolean current(long gen,boolean auto){
        CandidateIdentity id=sink.identity();
        return registered&&gen==epoch&&id!=null&&port.authorized(id)&&sink.permits(id,auto)&&(!auto||port.orderedFocusApproved());
    }
    /** No forward write while a newer received event is waiting on the Handler. */
    boolean delivered(){return registered&&deliveredSequence>0&&deliveredSequence==watch.sequence()&&!watch.expired(SystemClock.elapsedRealtime());}
    public void foreground(long gen,long sequence,long request,long time,String pkg,boolean awake){
        synchronized(this){
            if(!registered||gen!=epoch||!automatic)return;
            if(!watch.accept(sequence,request,time,SystemClock.elapsedRealtime())){
                sink.invalidateForward();handler.post(sink::lost);return;
            }
            if(!awake||!receivedAwake||!java.util.Objects.equals(pkg,receivedPackage))sink.invalidateForward();
            receivedPackage=pkg;receivedAwake=awake;
            if(!awake)queuedSleep=true;
            if(queued&&(pkg==null||focusPackage==null||!java.util.Objects.equals(pkg,focusPackage)))queuedUncertainty=true;
            focusSequence=sequence;focusTime=time;focusPackage=pkg;focusAwake=awake;
            if(!queued){queued=true;handler.post(deliverFocus);}
        }
    }
    private void drainFocus(){
        long sequence,time;String pkg;boolean awake,uncertainty,sleep;
        synchronized(this){
            sequence=focusSequence;time=focusTime;pkg=focusPackage;awake=focusAwake;uncertainty=queuedUncertainty;sleep=queuedSleep;
            queued=false;queuedUncertainty=false;queuedSleep=false;focusPackage=null;
        }
        if(!registered||!automatic)return;
        long now=SystemClock.elapsedRealtime();
        if(!current(epoch,true)||!awake||sleep||watch.expired(now)){sink.lost();return;}
        if(time<0||now<time||now-time>=ReadingWatch.FRESH_MS){sink.uncertain();reschedule();return;}
        if(uncertainty||pkg==null)sink.uncertain();
        if(pkg==null){deliveredSequence=sequence;reschedule();return;}
        try{
            Policy policy=port.assigned(pkg);
            deliveredSequence=sequence;
            if(!delivered()){sink.uncertain();reschedule();return;}
            sink.focus(now,time,pkg,policy,true);
            reschedule();
        }catch(Exception e){sink.uncertain();reschedule();}
    }
    void reschedule(){
        handler.removeCallbacks(timer);
        if(!registered||!automatic)return;
        long now=SystemClock.elapsedRealtime(),next=watch.next(now,sink.holding(),sink.writing(),sink.nextEvaluation());
        if(next>=0)handler.postDelayed(timer,Math.max(0,next-now));
    }
    private void onTimer(){
        if(!registered||!automatic)return;
        long now=SystemClock.elapsedRealtime();
        if(!current(epoch,true)||watch.expired(now)){sink.lost();return;}
        long next=watch.next(now,sink.holding(),sink.writing(),sink.nextEvaluation());
        if(next<0)return;
        if(next>now){reschedule();return;}
        long ticket=watch.request(now,watch.limit(now,sink.holding(),sink.writing()));
        if(ticket<0){sink.lost();return;}
        try{port.requestFocus(epoch,ticket);reschedule();}
        catch(Exception e){sink.lost();}
    }
    public void lost(long gen){if(registered&&gen==epoch){watch.close();sink.invalidateForward();handler.post(()->{if(registered&&gen==epoch)sink.lost();});}}
    public void refreshAccepted(long gen,long id,int marker,boolean drained){handler.post(()->{if(current(gen,false))sink.accepted(gen,id,marker,drained);});}
    public void refreshFinished(long gen,long id,int marker,boolean success){handler.post(()->{if(current(gen,false))sink.finished(gen,id,marker,success);});}
}
