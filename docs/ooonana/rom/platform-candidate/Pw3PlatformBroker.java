// SPDX-License-Identifier: Apache-2.0
// Candidate separate APK endpoint: no manifest, permission grant or registration.
package org.ooonana.platform.epdc;

import android.app.Service;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.content.pm.Signature;
import android.content.pm.PermissionInfo;
import android.os.Binder;
import android.os.Handler;
import android.os.IBinder;
import android.os.Parcel;
import android.os.SystemClock;
import java.security.MessageDigest;
import java.util.Locale;
import org.ooonana.platform.epdc.wire.BrokerWire;
import org.ooonana.platform.epdc.wire.AndroidParcelWire;
import static org.ooonana.platform.epdc.wire.BrokerWire.*;

/** Dedicated peer, NOT system_server or a shared UID. All actual authority
 * remains absent. The future protected AM and SF links are represented by Port;
 * never accept a caller-supplied foreground package or completion marker. */
public final class Pw3PlatformBroker extends Service {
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
        void sample(long epoch,String nonce,long requestId);
        // Must independently check protected peer, current boot, domain and capability.
        boolean sourceAuthorized(int uid,IBinder capability,long epoch,String nonce);
        int refresh(long epoch,long request);
        // 0/1 waiting, 2 submitted, 3 complete, 4 failed; exact uint32 marker.
        int status(long epoch,long request,int[] marker);
        void cancel(long epoch,long request);
        // Must immediately fence the independently owned actuator/native capability;
        // must not wait on handler, perform IO, or depend on backend survival.
        void invalidate(long epoch,String nonce);
    }
    private final Handler handler=new Handler(android.os.Looper.getMainLooper());
    private final Port port=null; // deliberately unavailable; not injectable
    private volatile SessionDeadline fence;
    private volatile int owner=-1;
    private long epoch,request,lastRequest,deadline,leaseDeadline;
    private Runnable leaseExpiry;
    private String nonce;
    private IBinder callback;
    private IBinder.DeathRecipient death;
    private RefreshDelivery delivery;
    private FocusOrder focus;
    private final java.util.concurrent.atomic.AtomicInteger queued=new java.util.concurrent.atomic.AtomicInteger();
    private final Runnable sampleTimeout=()->{if(focus!=null&&focus.expired(SystemClock.elapsedRealtime()))closeSession();};
    private boolean approvedCaller(int uid){
        if(!BACKEND_SIGNER.matches("[0-9a-f]{64}")||PERMISSION.isEmpty()||
                !android.os.UserHandle.getUserHandleForUid(uid).equals(android.os.UserHandle.getUserHandleForUid(0)))return false;
        try{
            PackageManager pm=getPackageManager();
            String[] pkgs=pm.getPackagesForUid(uid);
            if(pkgs==null||pkgs.length!=1||!BACKEND_PACKAGE.equals(pkgs[0])||
                    pm.getApplicationInfo(BACKEND_PACKAGE,0).uid!=uid||
                    pm.checkPermission(PERMISSION,BACKEND_PACKAGE)!=PackageManager.PERMISSION_GRANTED)return false;
            PermissionInfo permission=pm.getPermissionInfo(PERMISSION,0);
            if(!getPackageName().equals(permission.packageName)||
                    (permission.protectionLevel&PermissionInfo.PROTECTION_MASK_BASE)!=PermissionInfo.PROTECTION_SIGNATURE)return false;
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
                (fence==null||fence.matches(g,challenge)&&fence.allows(SystemClock.elapsedRealtime()));
    }
    private void invalidate(SessionDeadline expected){
        if(expected==null)return;
        expected.invalidate(); // synchronous at ingress, not queued behind operations
        try{if(port!=null&&fence==expected)port.invalidate(expected.epoch(),expected.nonce());}
        finally{handler.post(()->{if(fence==expected)closeSession();});}
    }
    @Override public IBinder onBind(Intent intent){return port==null?null:control;}
    private final Binder control=new Binder(){
        @Override protected boolean onTransact(int code,Parcel data,Parcel reply,int flags)throws android.os.RemoteException{
            if(code==INTERFACE_TRANSACTION)return super.onTransact(code,data,reply,flags);
            final int uid=Binder.getCallingUid();
            if(port==null||!approvedCaller(uid))return false;
            final SessionDeadline ingress=fence;
            try{
                if(flags!=IBinder.FLAG_ONEWAY||data.dataSize()>MAX_BYTES)throw new IllegalArgumentException("control envelope");
                BrokerWire.Control<IBinder> cmd=BrokerWire.readControl(new AndroidParcelWire(data),code);
                if(ingress!=null&&ingress.matches(cmd.header.epoch,cmd.header.nonce)&&code==UNREGISTER)ingress.invalidate();
                if(queued.incrementAndGet()>32){queued.decrementAndGet();invalidate(ingress);return false;}
                boolean posted=handler.post(()->{try{dispatch(uid,cmd.header.epoch,cmd.header.nonce,code,cmd.callback,cmd.request);}
                    catch(RuntimeException e){closeSession();}finally{queued.decrementAndGet();}});
                if(!posted){queued.decrementAndGet();invalidate(ingress);}
                return posted;
            }catch(RuntimeException e){invalidate(ingress);return false;}
        }
    };
    private void dispatch(int uid,long g,String n,int code,IBinder cb,long id){
        if(code==1){
            if(callback!=null||!authorized(uid,g,n))return;
            long now=SystemClock.elapsedRealtime();
            long expires=port.claimLease(uid,g,n);
            if(now<=0||expires<=now||expires-now>900000)return;
            final SessionDeadline admitted=new SessionDeadline(g,n,now,expires);
            fence=admitted;
            owner=uid;epoch=g;nonce=n;callback=cb;lastRequest=0;leaseDeadline=expires;focus=new FocusOrder();
            leaseExpiry=()->{if(fence==admitted){if(!admitted.allows(SystemClock.elapsedRealtime()))invalidate(admitted);else scheduleExpiry(admitted);}};
            if(!handler.postDelayed(leaseExpiry,expires-now)){closeSession();return;}
            death=()->invalidate(admitted);
            try{cb.linkToDeath(death,0);port.subscribe(this,g,n);}
            catch(Exception e){closeSession();}
            return;
        }
        if(callback==null||uid!=owner||g!=epoch||!n.equals(nonce))return;
        if(code==2){closeSession();return;} // cleanup survives expired lease
        if(code==4){if(id==request)cancel();else if(id>lastRequest)closeSession();return;}
        if(!authorized(uid,g,n)){closeSession();return;}
        if(code==SAMPLE){
            if(focus==null||!focus.request(id,SystemClock.elapsedRealtime())){closeSession();return;}
            handler.removeCallbacks(sampleTimeout);if(!handler.postDelayed(sampleTimeout,2000)){closeSession();return;}
            port.sample(g,n,id);return;
        }
        if(request!=0||id<=lastRequest){closeSession();return;}
        lastRequest=id;request=id;deadline=SystemClock.elapsedRealtime()+10000;
        delivery=new RefreshDelivery();
        if(!authorized(uid,g,n)||port.refresh(g,id)!=0){closeSession();return;}
        checkRefresh.run();
    }
    private boolean send(int code,long sequence,long snapshot,long time,String pkg,boolean awake,int marker,boolean ok){
        if(callback==null)return false;
        Parcel p=Parcel.obtain();
        try{
            BrokerWire.Header h=new BrokerWire.Header(epoch,nonce);
            BrokerWire.Event e=code==FOCUS?BrokerWire.Event.focus(h,sequence,snapshot,time,pkg,awake):
                    code==LOST?BrokerWire.Event.lost(h):BrokerWire.Event.refresh(code,h,request,marker,ok);
            BrokerWire.writeEvent(new AndroidParcelWire(p),e);
            return callback.transact(code,p,null,IBinder.FLAG_ONEWAY);
        }catch(android.os.RemoteException|RuntimeException e){return false;}
        finally{p.recycle();}
    }
    // Private capability returned only by future protected AM registration.
    // A shared system UID alone is never enough. One-way caller PID may be
    // unavailable; bind the protected capability + actual UID + independently
    // verified registration/SELinux domain/boot/session, never PID identity.
    IBinder internalFocus(long g,String n){
        final SessionDeadline bound=fence;
        if(port==null||bound==null||!bound.matches(g,n)||!bound.allows(SystemClock.elapsedRealtime()))return null;
        return new Binder(){
            @Override protected boolean onTransact(int code,Parcel data,Parcel reply,int flags){
                final int uid=Binder.getCallingUid();
                if(!port.sourceAuthorized(uid,this,g,n))return false;
                if(fence!=bound||!bound.allows(SystemClock.elapsedRealtime())){invalidate(bound);return false;}
                try{
                    if(flags!=IBinder.FLAG_ONEWAY||data.dataSize()>1024||(code!=2&&code!=3))throw new IllegalArgumentException();
                    data.enforceInterface("org.ooonana.platform.epdc.internal.focus.v2");
                    long e=data.readLong();String challenge=data.readString();
                    if(e!=g||!n.equals(challenge))throw new IllegalArgumentException();
                    long seq=code==2?data.readLong():0,id=code==2?data.readLong():0,time=code==2?data.readLong():0;
                    String pkg=code==2?data.readString():null;int awake=code==2?data.readInt():0;
                    if(data.dataAvail()!=0||(awake!=0&&awake!=1))
                        throw new IllegalArgumentException();
                    if(code==FOCUS)BrokerWire.Event.focus(new BrokerWire.Header(g,n),seq,id,time,pkg,awake==1);
                    if(code==LOST||awake==0||!bound.ingress(pkg,awake==1,time,SystemClock.elapsedRealtime())){invalidate(bound);return true;}
                    if(queued.incrementAndGet()>32){queued.decrementAndGet();invalidate(bound);return false;}
                    boolean posted=handler.post(()->{try{
                        if(fence!=bound||callback==null||g!=epoch||!n.equals(nonce))return;
                        if(!port.sourceAuthorized(uid,this,g,n)||code==3){closeSession();return;}
                        observed(g,n,seq,id,time,pkg,awake==1);
                    }catch(RuntimeException ex){closeSession();}finally{queued.decrementAndGet();}});
                    if(!posted){queued.decrementAndGet();invalidate(bound);}return posted;
                }catch(RuntimeException ex){invalidate(bound);return false;}
            }
        };
    }
    private void observed(long g,String n,long seq,long id,long time,String pkg,boolean awake){
        if(callback==null||g!=epoch||n==null||!n.equals(nonce))return;
        long now=SystemClock.elapsedRealtime();
        if(!authorized(owner,epoch,nonce)||focus==null||!focus.accept(seq,id,time,now)||
                fence==null||!fence.observe(pkg,awake,time,now)||!send(2,seq,id,time,pkg,awake,0,false)||!awake){closeSession();return;}
        if(id!=0)handler.removeCallbacks(sampleTimeout);
        if(fence!=null&&!scheduleExpiry(fence))closeSession();
    }
    private void sourceLost(long g,String n){SessionDeadline s=fence;if(s!=null&&s.matches(g,n))invalidate(s);}
    // Only future protected actuator readback receipt may call this; never public wire.
    private boolean retainVerified(SessionDeadline s,String pkg,long observed){
        if(s==null||s!=fence||!s.retain(pkg,observed,SystemClock.elapsedRealtime())){invalidate(s);return false;}
        return scheduleExpiry(s);
    }
    private boolean scheduleExpiry(SessionDeadline s){
        if(s!=fence||leaseExpiry==null)return false;
        handler.removeCallbacks(leaseExpiry);
        long remaining=s.expiry()-SystemClock.elapsedRealtime();
        if(remaining<=0||!handler.postDelayed(leaseExpiry,remaining)){invalidate(s);return false;}return true;
    }

    private final Runnable checkRefresh=new Runnable(){
        public void run(){
            if(callback==null||request==0)return;
            if(!authorized(owner,epoch,nonce)||SystemClock.elapsedRealtime()>=deadline){closeSession();return;}
            int[] marker={0};int state=port.status(epoch,request,marker);
            if(!authorized(owner,epoch,nonce)){closeSession();return;}
            int result=delivery==null?-1:delivery.status(state,marker[0],
                    (code,m,ok)->send(code,0,0,0,null,false,m,ok));
            if(result<0){closeSession();return;}
            if(result==1){request=0;delivery=null;return;}
            // Bounded only while an explicit request exists; never foreground polling.
            if(!handler.postDelayed(this,50))closeSession();
        }
    };
    private void cancel(){
        handler.removeCallbacks(checkRefresh);
        if(port!=null&&request!=0)port.cancel(epoch,request);
        if(delivery!=null)delivery.cancel();delivery=null;request=0;
    }
    private void closeSession(){
        SessionDeadline oldFence=fence;if(oldFence!=null){oldFence.invalidate();if(port!=null)port.invalidate(oldFence.epoch(),oldFence.nonce());}
        handler.removeCallbacks(sampleTimeout);focus=null;
        if(leaseExpiry!=null){handler.removeCallbacks(leaseExpiry);leaseExpiry=null;}
        cancel();
        IBinder old=callback;IBinder.DeathRecipient oldDeath=death;
        long oldEpoch=epoch;String oldNonce=nonce;
        if(old!=null)send(3,0,0,0,null,false,0,false);
        callback=null;death=null;owner=-1;epoch=0;nonce=null;fence=null;lastRequest=0;leaseDeadline=0;
        if(port!=null&&old!=null)port.unsubscribe(oldEpoch,oldNonce);
        if(old!=null&&oldDeath!=null)try{old.unlinkToDeath(oldDeath,0);}catch(java.util.NoSuchElementException ignored){}
    }
    @Override public void onDestroy(){closeSession();super.onDestroy();}
}
