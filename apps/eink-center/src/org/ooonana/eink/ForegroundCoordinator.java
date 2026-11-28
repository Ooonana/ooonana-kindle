// SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
// SPDX-License-Identifier: Apache-2.0
package org.ooonana.eink;

/** Serialized backend-side adapter contract. Not connected to Android focus events.
 * Caller supplies a verified source and a journaled actuator; never accept client-supplied
 * foreground identity as proof. One in-flight request; acknowledgement is generation-bound. */
public final class ForegroundCoordinator {
    public interface Actuator {
        void request(long id,ForegroundPlanner.Kind kind,Policy policy) throws Exception;
    }
    private final ForegroundPlanner planner=new ForegroundPlanner();
    private final Actuator actuator;
    private long sequence,pendingId;
    private boolean blocked;
    public ForegroundCoordinator(Actuator actuator){this.actuator=actuator;}
    public synchronized void enable(boolean ownerAutomationGrant,boolean recoveryClear){if(blocked)throw new IllegalStateException("Unresolved transaction");planner.enable(ownerAutomationGrant,recoveryClear);}
    private void dispatch(ForegroundPlanner.Decision d){
        if(d.kind==ForegroundPlanner.Kind.BLOCKED){if(pendingId==0)blocked=true;return;}
        if(d.kind==ForegroundPlanner.Kind.NONE)return;
        if(pendingId!=0||sequence==Long.MAX_VALUE){blocked=true;throw new IllegalStateException("Request collision");}
        pendingId=++sequence;
        try{actuator.request(pendingId,d.kind,d.policy);}
        catch(Exception e){pendingId=0;blocked=true;planner.acknowledge(false,null,Long.MAX_VALUE);}
    }
    public synchronized void event(long now,long eventTime,String pkg,Policy desired,boolean sourceAuthorized,boolean awake,boolean ownerGrant){
        if(blocked)return;
        if(!ownerGrant){dispatch(planner.stop());return;}
        dispatch(planner.observe(now,eventTime,pkg,desired,sourceAuthorized,awake));
    }
    public synchronized void orderedEvent(long now,long eventTime,String pkg,Policy desired,boolean sourceAuthorized,boolean awake,boolean ownerGrant){
        if(blocked)return;
        if(!ownerGrant){dispatch(planner.stop());return;}
        dispatch(planner.observeOrdered(now,eventTime,pkg,desired,sourceAuthorized,awake));
    }
    public synchronized boolean holding(){return !blocked&&planner.holding();}
    public synchronized boolean writing(){return !blocked&&planner.writing();}
    public synchronized long nextEvaluation(){return blocked?-1:planner.nextEvaluation();}
    public synchronized void tick(long now,boolean ownerGrant){if(!blocked)dispatch(ownerGrant?planner.tick(now):planner.stop());}
    public synchronized void uncertain(){if(!blocked)dispatch(planner.uncertain());}
    public synchronized void revoke(){if(!blocked)dispatch(planner.stop());}
    public synchronized boolean acknowledge(long id,boolean success,Policy actual,long now){
        if(id<=0||id!=pendingId)return false;
        pendingId=0;
        dispatch(planner.acknowledge(success,actual,now));
        return true;
    }
    public synchronized boolean cancelledAfterRestore(long id,long now){
        if(id<=0||id!=pendingId)return false;
        planner.cancelledAfterRestore(now);pendingId=0;return true;
    }
    public synchronized boolean blocked(){return blocked;}
}
