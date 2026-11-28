// SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
// SPDX-License-Identifier: Apache-2.0
package org.ooonana.eink;

/** Pure candidate controller. No Android surveillance, timers, property access or
 * automatic enablement. Only a future approved foreground source may feed events.
 * The actuator must journal a session baseline and acknowledge readback. */
public final class ForegroundPlanner {
    public enum Kind { NONE, APPLY, RESTORE, BLOCKED }
    public static final class Decision {
        public final Kind kind; public final Policy policy;
        Decision(Kind kind,Policy policy){this.kind=kind;this.policy=policy;}
    }
    private static final long DWELL_MS=1500, MIN_SWITCH_MS=5000, MAX_AGE_MS=2000;
    private boolean enabled, active, failed, pending, revokedDuringRequest;
    private long lastTime=-1, lastEvent=-1, candidateSince, lastChange=-1;
    private String candidate;
    private Policy candidatePolicy, applied, requested;
    private Kind outstanding=Kind.NONE;
    /** Must be explicitly authorized for this process session, never restored on boot. */
    public void enable(boolean authorized,boolean recoveryClear) {
        if(enabled||active||pending||failed||!authorized||!recoveryClear) throw new IllegalStateException("session not authorized or unresolved");
        enabled=true; candidate=null; candidatePolicy=null; lastTime=-1; lastEvent=-1; lastChange=-1; revokedDuringRequest=false;
    }
    private Decision none(){return new Decision(Kind.NONE,null);}
    private Decision request(Kind k,Policy p){pending=true;outstanding=k;requested=p;return new Decision(k,p);}
    /** One fresh single foreground package, or null on ambiguous focus/sleep/lock/unknown.
     * desired is null for unassigned packages. now and eventTime use elapsed realtime. */
    public Decision observe(long now,long eventTime,String packageName,Policy desired,boolean trusted,boolean unlockedAwake) {
        return observeInternal(now,eventTime,packageName,desired,trusted,unlockedAwake,false);
    }
    /** Only an independently approved ordered change feed may bypass the old
     * inter-event gap assumption; the observation itself must remain fresh. */
    public Decision observeOrdered(long now,long eventTime,String packageName,Policy desired,boolean trusted,boolean unlockedAwake){
        return observeInternal(now,eventTime,packageName,desired,trusted,unlockedAwake,true);
    }
    private Decision observeInternal(long now,long eventTime,String packageName,Policy desired,boolean trusted,boolean unlockedAwake,boolean ordered){
        if(failed) return new Decision(Kind.BLOCKED,null);
        if(!enabled) return none();
        boolean fresh=now>=0&&eventTime>=0&&now>=eventTime&&now-eventTime<=MAX_AGE_MS&&now>=lastTime&&(ordered?eventTime>=lastEvent:eventTime>lastEvent);
        boolean gap=!ordered&&lastTime>=0&&fresh&&now-lastTime>MAX_AGE_MS;
        if(!fresh||!trusted||!unlockedAwake||packageName==null||gap) {
            candidate=null;candidatePolicy=null;
            if(fresh)lastTime=now;
            if(pending){revokedDuringRequest=true;return none();}
            return active?request(Kind.RESTORE,null):none();
        }
        lastTime=now;lastEvent=eventTime;
        if(pending){
            if(!packageName.equals(candidate)||desired==null||!desired.equals(candidatePolicy))revokedDuringRequest=true;
            return none();
        }
        if(revokedDuringRequest){revokedDuringRequest=false;return active?request(Kind.RESTORE,null):none();}
        try{StateCodec.packageKey(packageName);}catch(IllegalArgumentException e){candidate=null;candidatePolicy=null;return active?request(Kind.RESTORE,null):none();}
        if(desired==null)return uncertain();
        if(!packageName.equals(candidate)||!desired.equals(candidatePolicy)){
            candidate=packageName;candidatePolicy=desired;candidateSince=now;
            if(ordered&&active&&!desired.equals(applied))return request(Kind.RESTORE,null);
            return none();
        }
        if(now-candidateSince<DWELL_MS||(lastChange>=0&&now-lastChange<MIN_SWITCH_MS)||desired.equals(applied)) return none();
        // A single baseline per session; restore before applying another profile.
        return active?request(Kind.RESTORE,null):request(Kind.APPLY,desired);
    }
    public boolean holding(){return enabled&&active&&!pending&&!failed;}
    public boolean writing(){return enabled&&pending&&outstanding==Kind.APPLY&&!failed;}
    public long nextEvaluation(){
        if(!enabled||failed||pending||candidatePolicy==null||candidatePolicy.equals(applied))return -1;
        return Math.max(candidateSince+DWELL_MS,lastChange<0?0:lastChange+MIN_SWITCH_MS);
    }
    /** Future event source must invoke this watchdog even when no events arrive. */
    public Decision tick(long now){
        if(failed)return new Decision(Kind.BLOCKED,null);
        if(!enabled||lastEvent<0)return none();
        if(now<lastEvent||now-lastEvent>MAX_AGE_MS){candidate=null;candidatePolicy=null;if(pending){revokedDuringRequest=true;return none();}if(active)return request(Kind.RESTORE,null);}
        return none();
    }
    /** Ambiguous focus or expired observation restores baseline, not owner consent. */
    public Decision uncertain(){
        if(failed)return new Decision(Kind.BLOCKED,null);
        candidate=null;candidatePolicy=null;
        if(pending){revokedDuringRequest=true;return none();}
        return active?request(Kind.RESTORE,null):none();
    }
    public Decision stop(){
        enabled=false;candidate=null;candidatePolicy=null;
        if(pending){revokedDuringRequest=true;return new Decision(Kind.BLOCKED,null);}
        if(failed) return new Decision(Kind.BLOCKED,null);
        return active?request(Kind.RESTORE,null):none();
    }
    /** Only after durable journal clearance and verified original readback, or no writes admitted. */
    public void cancelledAfterRestore(long now){
        if(!pending||outstanding!=Kind.APPLY||now<lastTime)throw new IllegalStateException("Unexpected cancellation");
        pending=false;outstanding=Kind.NONE;requested=null;active=false;applied=null;revokedDuringRequest=false;candidate=null;candidatePolicy=null;lastChange=now;
    }
    public Decision acknowledge(boolean success,Policy actual,long now){
        if(!pending)throw new IllegalStateException("no outstanding request");
        Kind k=outstanding;Policy expected=requested;pending=false;outstanding=Kind.NONE;requested=null;
        if(!success||now<lastTime||(k==Kind.APPLY&&(actual==null||!actual.equals(expected)))||(k==Kind.RESTORE&&actual!=null)){
            failed=true;enabled=false;return new Decision(Kind.BLOCKED,null);
        }
        lastChange=now;lastTime=now;active=k==Kind.APPLY;applied=active?actual:null;
        // A lost/changed focus or stop during an in-flight apply needs immediate restoration.
        if(active&&(!enabled||revokedDuringRequest)){revokedDuringRequest=false;return request(Kind.RESTORE,null);}
        revokedDuringRequest=false;return none();
    }
}
