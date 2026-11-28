// SPDX-License-Identifier: Apache-2.0
// Candidate separate APK endpoint: no manifest, permission grant or registration.
package org.ooonana.platform.epdc;

import android.app.Service;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.content.pm.Signature;
import android.os.Binder;
import android.os.Handler;
import android.os.IBinder;
import android.os.Parcel;
import android.os.SystemClock;
import java.security.MessageDigest;
import java.util.Locale;

/** Dedicated peer, NOT system_server or a shared UID. All actual authority
 * remains absent. The future protected AM and SF links are represented by Port;
 * never accept a caller-supplied foreground package or completion marker. */
public final class Pw3PlatformBroker extends Service {
    private static final String CONTROL="org.ooonana.platform.epdc.control.v1";
    private static final String EVENTS="org.ooonana.platform.epdc.events.v1";
    private static final String BACKEND_PACKAGE="org.ooonana.eink.backend";
    private static final String BACKEND_SIGNER=""; // no approved signer
    private static final String PERMISSION=""; // no approved signature permission
    interface Port {
        // Actual independent boot/owner lease, including current screen/lock.
        boolean authorized(int uid,long epoch,String nonce);
        // Independently consumed, one-use session admission; returns elapsed expiry or 0.
        long claimLease(int uid,long epoch,String nonce);
        void subscribe(Pw3PlatformBroker sink,long epoch,String nonce);
        void unsubscribe(long epoch,String nonce);
        int refresh(long epoch,long request);
        // 0/1 waiting, 2 submitted, 3 complete, 4 failed; exact uint32 marker.
        int status(long epoch,long request,int[] marker);
        void cancel(long epoch,long request);
    }
    private final Handler handler=new Handler(android.os.Looper.getMainLooper());
    private final Port port=null; // deliberately unavailable; not injectable
    private int owner=-1;
    private long epoch,request,lastRequest,deadline,leaseDeadline;
    private Runnable leaseExpiry;
    private String nonce;
    private IBinder callback;
    private IBinder.DeathRecipient death;
    private int acceptedMarker;
    private boolean approvedCaller(int uid){
        if(!BACKEND_SIGNER.matches("[0-9a-f]{64}")||PERMISSION.isEmpty())return false;
        try{
            PackageManager pm=getPackageManager();
            String[] pkgs=pm.getPackagesForUid(uid);
            if(pkgs==null||pkgs.length!=1||!BACKEND_PACKAGE.equals(pkgs[0])||
                    pm.getApplicationInfo(BACKEND_PACKAGE,0).uid!=uid||
                    pm.checkPermission(PERMISSION,BACKEND_PACKAGE)!=PackageManager.PERMISSION_GRANTED)return false;
            Signature[] certs=pm.getPackageInfo(BACKEND_PACKAGE,PackageManager.GET_SIGNATURES).signatures;
            if(certs==null||certs.length!=1)return false;
            StringBuilder hex=new StringBuilder();
            for(byte b:MessageDigest.getInstance("SHA-256").digest(certs[0].toByteArray()))
                hex.append(String.format(Locale.ROOT,"%02x",b&255));
            return BACKEND_SIGNER.equals(hex.toString());
        }catch(Exception e){return false;}
    }
    private boolean authorized(int uid,long g,String challenge){
        return port!=null&&approvedCaller(uid)&&port.authorized(uid,g,challenge)&&
                (callback==null||SystemClock.elapsedRealtime()<leaseDeadline);
    }
    @Override public IBinder onBind(Intent intent){return port==null?null:control;}
    private final Binder control=new Binder(){
        @Override protected boolean onTransact(int code,Parcel data,Parcel reply,int flags)throws android.os.RemoteException{
            if(code==INTERFACE_TRANSACTION)return super.onTransact(code,data,reply,flags);
            final int uid=Binder.getCallingUid();
            if(port==null||!approvedCaller(uid)||flags!=IBinder.FLAG_ONEWAY||reply!=null||
                    data.dataSize()>1024||code<1||code>4)return false;
            try{
                data.enforceInterface(CONTROL);
                final long g=data.readLong();final String n=data.readString();
                if(g<=0||n==null||!n.matches("[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"))return false;
                final IBinder cb=code==1?data.readStrongBinder():null;
                final long id=code>=3?data.readLong():0;
                if(data.dataAvail()!=0||(code==1&&cb==null)||(code>=3&&id<=0))return false;
                return handler.post(()->dispatch(uid,g,n,code,cb,id));
            }catch(RuntimeException e){return false;}
        }
    };
    private void dispatch(int uid,long g,String n,int code,IBinder cb,long id){
        if(code==1){
            if(callback!=null||!authorized(uid,g,n))return;
            long now=SystemClock.elapsedRealtime();
            long expires=port.claimLease(uid,g,n);
            if(expires<=now)return;
            owner=uid;epoch=g;nonce=n;callback=cb;lastRequest=0;leaseDeadline=expires;
            leaseExpiry=()->{if(callback==cb&&epoch==g&&n.equals(nonce))closeSession();};
            handler.postDelayed(leaseExpiry,expires-now);
            death=()->handler.post(()->{if(callback==cb)closeSession();});
            try{cb.linkToDeath(death,0);port.subscribe(this,g,n);}
            catch(Exception e){closeSession();}
            return;
        }
        if(callback==null||uid!=owner||g!=epoch||!n.equals(nonce))return;
        if(code==2){closeSession();return;} // cleanup survives expired lease
        if(code==4){if(id==request)cancel();return;}
        if(!authorized(uid,g,n)){closeSession();return;}
        if(request!=0||id<=lastRequest)return;
        lastRequest=id;request=id;deadline=SystemClock.elapsedRealtime()+10000;
        acceptedMarker=0;
        if(port.refresh(g,id)!=0){closeSession();return;}
        checkRefresh.run();
    }
    private boolean send(int code,long time,String pkg,boolean awake,int marker,boolean ok){
        if(callback==null)return false;
        Parcel p=Parcel.obtain();
        try{
            p.writeInterfaceToken(EVENTS);p.writeLong(epoch);p.writeString(nonce);
            if(code==2){p.writeLong(time);p.writeString(pkg);p.writeInt(awake?1:0);}
            if(code==4||code==5){p.writeLong(request);p.writeInt(marker);p.writeInt(ok?1:0);}
            return callback.transact(code,p,null,IBinder.FLAG_ONEWAY);
        }catch(android.os.RemoteException|RuntimeException e){return false;}
        finally{p.recycle();}
    }
    // Called only by future authenticated internal platform port, never the
    // public Binder. No package identity is inferred from screen state.
    void observed(long g,String n,long time,String pkg,boolean awake){
        handler.post(()->{
            if(callback==null||g!=epoch||n==null||!n.equals(nonce))return;
            long now=SystemClock.elapsedRealtime();
            if(!authorized(owner,epoch,nonce)||time<0||time>now||now-time>=2000||
                    !send(2,time,awake?pkg:null,awake)||!awake)closeSession();
        });
    }
    void sourceLost(long g,String n){handler.post(()->{
        if(callback!=null&&g==epoch&&n!=null&&n.equals(nonce))closeSession();
    });}
    private final Runnable checkRefresh=new Runnable(){
        public void run(){
            if(callback==null||request==0)return;
            if(!authorized(owner,epoch,nonce)||SystemClock.elapsedRealtime()>=deadline){closeSession();return;}
            int[] marker={0};int state=port.status(epoch,request,marker);
            if(state<0||state>4||state==4){closeSession();return;}
            if(state==2||state==3){
                if(marker[0]==0||(acceptedMarker!=0&&marker[0]!=acceptedMarker)){closeSession();return;}
                if(acceptedMarker==0){
                    acceptedMarker=marker[0];
                    if(!send(4,0,null,false,acceptedMarker,true)){closeSession();return;}
                }
                if(state==3){
                    if(!send(5,0,null,false,acceptedMarker,true)){closeSession();return;}
                    request=0;acceptedMarker=0;return;
                }
            }
            // Bounded only while an explicit request exists; never foreground polling.
            handler.postDelayed(this,50);
        }
    };
    private void cancel(){
        handler.removeCallbacks(checkRefresh);
        if(port!=null&&request!=0)port.cancel(epoch,request);
        request=0;acceptedMarker=0;
    }
    private void closeSession(){
        if(leaseExpiry!=null){handler.removeCallbacks(leaseExpiry);leaseExpiry=null;}
        cancel();
        IBinder old=callback;IBinder.DeathRecipient oldDeath=death;
        long oldEpoch=epoch;String oldNonce=nonce;
        if(old!=null)send(3,0,null,false,0,false);
        callback=null;death=null;owner=-1;epoch=0;nonce=null;lastRequest=0;leaseDeadline=0;
        if(port!=null&&old!=null)port.unsubscribe(oldEpoch,oldNonce);
        if(old!=null&&oldDeath!=null)try{old.unlinkToDeath(oldDeath,0);}catch(java.util.NoSuchElementException ignored){}
    }
    @Override public void onDestroy(){closeSession();super.onDestroy();}
}
