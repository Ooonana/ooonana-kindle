// SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
// SPDX-License-Identifier: Apache-2.0
package org.ooonana.eink;

/** Contract model for a future compositor-owned request. Not a hardware actuator.
 * Completion means the exact accepted marker was reported successful by the driver. */
public final class RefreshCompletion {
    public enum State { IDLE, QUEUED, SUBMITTED, COMPLETE, FAILED }
    private State state=State.IDLE;
    private long id, deadline;
    private int marker;
    public State state(){return state;}
    public boolean enqueue(long request,long now,boolean awake,boolean stopping) {
        if(request<=0||now<0||now>Long.MAX_VALUE-10000||!awake||stopping||state==State.QUEUED||state==State.SUBMITTED||request<=id)return false;
        id=request;deadline=now+10000;state=State.QUEUED;marker=0;return true;
    }
    public boolean submitted(long request,int acceptedMarker,long now,boolean queueDrained) {
        expire(now);
        if(state!=State.QUEUED||request!=id||acceptedMarker==0||!queueDrained)return false;
        marker=acceptedMarker;state=State.SUBMITTED;return true;
    }
    public void completed(long request,int finishedMarker,boolean success,long now){
        expire(now);
        if(state==State.SUBMITTED&&request==id&&finishedMarker==marker)state=success?State.COMPLETE:State.FAILED;
    }
    public void cancel(){if(state==State.QUEUED||state==State.SUBMITTED)state=State.FAILED;}
    public void expire(long now){if((state==State.QUEUED||state==State.SUBMITTED)&&(now<0||now>=deadline))state=State.FAILED;}
}
