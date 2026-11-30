// SPDX-License-Identifier: Apache-2.0
package org.ooonana.platform.epdc;
/** Irreversible per-session fence. All times are elapsed boot milliseconds.
 * No delayed callback or renewal can revive a fenced session. */
public final class SessionDeadline {
    private final long epoch,lease;
    private final String nonce;
    private long last,hold;
    private String retainedPackage;
    private boolean lost;
    public SessionDeadline(long e,String n,long now,long until){
        if(e<=0||n==null||now<=0||until<=now||until-now>900000)throw new IllegalArgumentException("lease");
        epoch=e;nonce=n;last=now;lease=until;
    }
    public long epoch(){return epoch;}
    public String nonce(){return nonce;}
    public boolean matches(long e,String n){return epoch==e&&nonce.equals(n);}
    public synchronized void invalidate(){lost=true;}
    public synchronized boolean allows(long now){
        if(lost||now<=0||now<last||now>=lease||(hold!=0&&now>=hold)){lost=true;return false;}
        last=now;return true;
    }
    // Only independent actuator's verified transaction acknowledgment may arm.
    public synchronized boolean retain(String pkg,long observed,long now){
        if(!allows(now)||hold!=0||pkg==null||observed<=0||observed>now||now-observed>=2000||observed>Long.MAX_VALUE-30000){lost=true;return false;}
        retainedPackage=pkg;hold=Math.min(lease,observed+30000);return true;
    }
    public synchronized boolean ingress(String pkg,boolean awake,long observed,long now){
        if(!allows(now)||!awake||observed<=0||observed>now||now-observed>=2000||(hold!=0&&!retainedPackage.equals(pkg))){lost=true;return false;}
        return true;
    }
    public synchronized boolean observe(String pkg,boolean awake,long observed,long now){
        if(!ingress(pkg,awake,observed,now))return false;
        if(hold!=0){
            if(!retainedPackage.equals(pkg)||observed>Long.MAX_VALUE-30000){lost=true;return false;}
            hold=Math.max(hold,Math.min(lease,observed+30000));
        }
        return true;
    }
    public synchronized long expiry(){return hold==0?lease:Math.min(hold,lease);}
}
