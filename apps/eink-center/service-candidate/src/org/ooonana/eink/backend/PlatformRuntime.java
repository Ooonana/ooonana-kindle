// SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
// SPDX-License-Identifier: Apache-2.0
package org.ooonana.eink.backend;

import android.content.Context;
import android.os.Handler;
import android.os.PowerManager;
import android.os.SystemClock;
import org.ooonana.eink.CandidateIdentity;
import org.ooonana.eink.CompositorRefreshBridge;
import org.ooonana.eink.ForegroundCoordinator;
import org.ooonana.eink.ForegroundPlanner;
import org.ooonana.eink.FocusFence;
import org.ooonana.eink.Policy;
import org.ooonana.eink.RefreshCompletion;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

/** Actual Android-side orchestration for a reviewed PlatformPort. No source
 * exists in the frozen ROM yet; the service's unavailable port cannot start it.
 * All subscriptions are session scoped, no permanent poller. */
final class PlatformRuntime implements PlatformEvents.Sink {
    interface Host {
        CandidateIdentity identity();
        boolean permits(CandidateIdentity id,boolean auto);
        void automatic(long id,ForegroundPlanner.Kind kind,Policy policy,PlatformRuntime source)throws Exception;
        void revoke();
    }
    private final Context context;private final PlatformPort port;private final Host host;
    private final PlatformEvents events;private final ForegroundCoordinator foreground;
    private final CompositorRefreshBridge refresh;
    private volatile boolean active,automaticEnabled;
    private final FocusFence focusFence=new FocusFence();
    private long nextRefresh;
    private final long epoch;
    private volatile long outstandingRefresh;
    private volatile CountDownLatch waiting;
    PlatformRuntime(Context context,Handler handler,PlatformPort port,Host host){
        this.context=context;this.port=port;this.host=host;
        epoch=port.epoch();
        if(epoch<=0)throw new SecurityException("No platform epoch");
        foreground=new ForegroundCoordinator((id,kind,policy)->host.automatic(id,kind,policy,this));
        refresh=new CompositorRefreshBridge(port::enqueueRefresh,epoch);
        events=new PlatformEvents(context,handler,port,this);
    }
    boolean start(boolean automatic){
        if(active)return false;
        active=true;automaticEnabled=automatic;
        try{
            if(automatic)foreground.enable(true,true);
            if(events.start(automatic))return true;
        }catch(Exception ignored){}
        stop();return false;
    }
    boolean automaticEnabled(){return active&&automaticEnabled;}
    private void cancelOutstanding(){long id=outstandingRefresh;if(id>0)try{port.cancelRefresh(epoch,id);}catch(Exception ignored){}}
    void stop(){
        active=false;automaticEnabled=false;focusFence.invalidate();cancelOutstanding();events.stop();refresh.tick(SystemClock.elapsedRealtime(),false,false,false);
        CountDownLatch latch=waiting;if(latch!=null)latch.countDown();
        // The service owns restoration via its durable journal; do not enqueue a duplicate here.
    }
    public CandidateIdentity identity(){return host.identity();}
    public boolean permits(CandidateIdentity id,boolean automatic){return active&&host.permits(id,automatic);}
    long captureForeground(Policy policy){return active&&automaticEnabled&&events.delivered()?focusFence.capture(policy,SystemClock.elapsedRealtime()):-1;}
    boolean freshForeground(long token,Policy policy){return active&&automaticEnabled&&events.delivered()&&focusFence.allows(token,policy,SystemClock.elapsedRealtime());}
    public void focus(long now,long observed,String pkg,Policy desired,boolean awake){
        if(!active)return;
        if(awake)focusFence.updateOrdered(observed,pkg,desired);else focusFence.invalidate();
        foreground.orderedEvent(now,observed,pkg,desired,true,awake,permits(identity(),true));
        if(foreground.blocked())host.revoke();
    }
    void cancelledAfterRestore(long id){if(active){if(!foreground.cancelledAfterRestore(id,SystemClock.elapsedRealtime()))host.revoke();else events.reschedule();}}
    void acknowledge(long id,boolean ok,Policy actual){
        if(active){foreground.acknowledge(id,ok,actual,SystemClock.elapsedRealtime());if(foreground.blocked()||!ok)host.revoke();else events.reschedule();}
    }
    public void invalidateForward(){focusFence.invalidate();}
    public boolean holding(){return foreground.holding();}
    public boolean writing(){return foreground.writing();}
    public long nextEvaluation(){return foreground.nextEvaluation();}
    public void uncertain(){focusFence.invalidate();if(active){foreground.uncertain();if(foreground.blocked())host.revoke();}}
    public void lost(){focusFence.invalidate();if(active)host.revoke();}
    public void accepted(long g,long id,int marker,boolean drained){if(active)refresh.accepted(g,id,marker,SystemClock.elapsedRealtime(),drained);}
    public void finished(long g,long id,int marker,boolean ok){
        if(!active||g!=epoch||id!=outstandingRefresh)return;
        refresh.finished(g,id,marker,ok,SystemClock.elapsedRealtime());
        RefreshCompletion.State s=refresh.state();
        CountDownLatch latch=waiting;
        if(latch!=null&&(s==RefreshCompletion.State.COMPLETE||s==RefreshCompletion.State.FAILED))latch.countDown();
    }
    /** Called only by the serialized operation worker, never main/Binder callback.
     * One event-driven completion latch, not a polling loop. */
    String fullRefresh(){
        PowerManager pm=(PowerManager)context.getSystemService(Context.POWER_SERVICE);
        if(!active||pm==null||!pm.isInteractive()||!permits(identity(),false)||nextRefresh==Long.MAX_VALUE)return "Compositor unavailable";
        CountDownLatch latch=new CountDownLatch(1);waiting=latch;
        long now=SystemClock.elapsedRealtime();
        try{
            outstandingRefresh=++nextRefresh;
            if(!refresh.request(outstandingRefresh,now,true,port.authorized(identity()),true,false))return "Compositor request refused";
            if(!latch.await(Math.max(1,10000-(SystemClock.elapsedRealtime()-now)),TimeUnit.MILLISECONDS))return "Refresh completion unknown";
            return active&&refresh.state()==RefreshCompletion.State.COMPLETE?"OK":"Refresh cancelled or failed";
        }catch(InterruptedException e){Thread.currentThread().interrupt();return "Refresh completion unknown";}
        finally{if(refresh.state()!=RefreshCompletion.State.COMPLETE)cancelOutstanding();outstandingRefresh=0;waiting=null;refresh.tick(SystemClock.elapsedRealtime(),false,false,false);}
    }
}
