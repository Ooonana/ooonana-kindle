// SPDX-License-Identifier: Apache-2.0
package com.android.server;
import android.os.Binder;
import android.os.IBinder;
import android.os.RemoteException;
import android.os.SystemClock;
/** Candidate private one-use registration boundary, not a service.
 * Issuer must independently authenticate dedicated peer package/signer/domain,
 * complete boot identity, owner grant, and exclusive actuator ownership.
 * No positive issuer or public registration is selected. */
public final class Pw3ProtectedRegistration {
    static final class Grant {
        final int uid;
        final long epoch,expiry,generation;
        final String nonce,bootBinding;
        final IBinder peer;
        Grant(int u,long e,String n,long d,long g,String b,IBinder p){
            uid=u;epoch=e;nonce=n;expiry=d;generation=g;bootBinding=b;peer=p;
        }
    }
    interface Issuer {
        Grant consume(int uid,IBinder peer,long epoch,String nonce);
        boolean current(Grant grant);
        void fence(Grant grant);
    }
    private static final Issuer UNAVAILABLE=new Issuer(){
        public Grant consume(int uid,IBinder peer,long epoch,String nonce){return null;}
        public boolean current(Grant grant){return false;}
        public void fence(Grant grant){}
    };
    private final Issuer issuer=UNAVAILABLE;
    private Grant active;
    private IBinder.DeathRecipient death;
    private long lastClock;
    public synchronized boolean register(IBinder peer,long epoch,String nonce){
        int uid=Binder.getCallingUid();
        long now=SystemClock.elapsedRealtime();
        if(active!=null||peer==null||epoch<=0||now<=0||nonce==null||!nonce.matches("[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"))return false;
        Grant g=issuer.consume(uid,peer,epoch,nonce);
        if(g==null||g.uid!=uid||g.peer!=peer||g.epoch!=epoch||!nonce.equals(g.nonce)||
                g.bootBinding==null||!g.bootBinding.matches("[0-9a-f]{64}")||g.bootBinding.matches("0+")||
                g.expiry<=now||g.expiry-now>900000||!Pw3LifecycleFence.current(g.generation)||!issuer.current(g))return false;
        active=g;lastClock=now;death=()->revoke(g);
        try{
            peer.linkToDeath(death,0);
            if(!peer.isBinderAlive()||!permitted(g)){revoke(g);return false;}
            return true;
        }catch(RemoteException|RuntimeException e){revoke(g);return false;}
    }
    private synchronized boolean permitted(Grant g){
        long now=SystemClock.elapsedRealtime();
        if(active!=g||now<=0||now<lastClock||now>=g.expiry||!Pw3LifecycleFence.current(g.generation)||!issuer.current(g)){
            revoke(g);return false;
        }
        lastClock=now;return true;
    }
    public synchronized boolean permits(IBinder peer,long epoch,String nonce){
        Grant g=active;
        return g!=null&&Binder.getCallingUid()==g.uid&&peer==g.peer&&epoch==g.epoch&&g.nonce.equals(nonce)&&permitted(g);
    }
    private synchronized void revoke(Grant g){
        if(active!=g)return;
        active=null;issuer.fence(g);
        if(death!=null)try{g.peer.unlinkToDeath(death,0);}catch(RuntimeException ignored){}
        death=null;
    }
}
