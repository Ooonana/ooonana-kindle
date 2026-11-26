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
    private boolean enabled, active, failed, pending;
    private long lastTime=-1, candidateSince, lastChange=-1;
    private String candidate;
    private Policy candidatePolicy, applied;
    private Kind outstanding=Kind.NONE;
    /** Must be explicitly authorized for this process session, never restored on boot. */
    public void enable(boolean authorized,boolean recoveryClear) {
        if(enabled||active||pending||failed||!authorized||!recoveryClear) throw new IllegalStateException("session not authorized or unresolved");
        enabled=true; candidate=null; candidatePolicy=null; lastTime=-1; lastChange=-1;
    }
    private Decision none(){return new Decision(Kind.NONE,null);}
    private Decision request(Kind k,Policy p){pending=true;outstanding=k;return new Decision(k,p);}
    /** One fresh single foreground package, or null on ambiguous focus/sleep/lock/unknown.
     * desired is null for unassigned packages. now and eventTime use elapsed realtime. */
    public Decision observe(long now,long eventTime,String packageName,Policy desired,boolean trusted,boolean unlockedAwake) {
        if(failed) return new Decision(Kind.BLOCKED,null);
        if(!enabled||pending) return none();
        boolean fresh=now>=0&&eventTime>=0&&now>=eventTime&&now-eventTime<=MAX_AGE_MS&&now>=lastTime;
        if(!fresh||!trusted||!unlockedAwake||packageName==null) {
            candidate=null;candidatePolicy=null;
            return active?request(Kind.RESTORE,null):none();
        }
        lastTime=now;
        try{StateCodec.packageKey(packageName);}catch(IllegalArgumentException e){candidate=null;candidatePolicy=null;return active?request(Kind.RESTORE,null):none();}
        if(desired==null){candidate=null;candidatePolicy=null;return active?request(Kind.RESTORE,null):none();}
        if(!packageName.equals(candidate)||!desired.equals(candidatePolicy)){
            candidate=packageName;candidatePolicy=desired;candidateSince=now;return none();
        }
        if(now-candidateSince<DWELL_MS||(lastChange>=0&&now-lastChange<MIN_SWITCH_MS)||desired.equals(applied)) return none();
        // A single baseline per session; restore before applying another profile.
        return active?request(Kind.RESTORE,null):request(Kind.APPLY,desired);
    }
    public Decision stop(){
        enabled=false;candidate=null;candidatePolicy=null;
        if(failed||pending) return new Decision(Kind.BLOCKED,null);
        return active?request(Kind.RESTORE,null):none();
    }
    public void acknowledge(boolean success,Policy actual,long now){
        if(!pending)throw new IllegalStateException("no outstanding request");
        Kind k=outstanding;pending=false;outstanding=Kind.NONE;
        if(!success||now<lastTime||(k==Kind.APPLY&&(actual==null||!actual.equals(candidatePolicy)))||(k==Kind.RESTORE&&actual!=null)){
            failed=true;enabled=false;return;
        }
        lastChange=now;lastTime=now;active=k==Kind.APPLY;applied=active?actual:null;
        // Stop during an in-flight apply leaves recovery required; never silently re-enable.
        if(!enabled&&active)failed=true;
    }
}
