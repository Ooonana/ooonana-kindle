// SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
// SPDX-License-Identifier: Apache-2.0
package org.ooonana.eink;

import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.ServiceConnection;
import android.content.pm.PackageManager;
import android.content.pm.ServiceInfo;
import android.os.IBinder;
import android.os.Parcel;

/** Explicit opt-in connection to an independently reviewed, same-signer helper.
 * No implicit service discovery, no root fallback, no automatic writes. */
final class ServiceBackend implements DisplayBackend {
    // Ordinary APK integration lane: no helper may be contacted until HQ approves deployment.
    private static final boolean CLIENT_DEPLOYMENT_APPROVED=false;
    static boolean connectionAvailable(){return CLIENT_DEPLOYMENT_APPROVED;}
    private final Context context;
    private final Runnable changed;
    private volatile IBinder remote;
    private final IBinder clientToken=new android.os.Binder();
    private boolean bound;
    private volatile EpdcProtocol.Readiness readiness=EpdcProtocol.Readiness.LOCKED;
    private final java.util.concurrent.ExecutorService handshake=java.util.concurrent.Executors.newSingleThreadExecutor();
    private final android.os.Handler ui=new android.os.Handler(android.os.Looper.getMainLooper());
    private volatile String state=lockedStatus();
    private static String lockedStatus(){return CLIENT_DEPLOYMENT_APPROVED?"Preview only — approved EPDC service not connected.":"EPDC control locked — service authorization not approved. Profiles are saved locally only.";}
    private final ServiceConnection connection=new ServiceConnection() {
        public void onServiceConnected(ComponentName name,IBinder binder) {
            if(!name.equals(component())) { state="Unexpected service component"; changed.run(); return; }
            remote=binder; readiness=EpdcProtocol.Readiness.LOCKED;
            state="Service connected; checking authorization and recovery state."; changed.run();
            handshake.execute(()->{
                EpdcProtocol.Readiness result;
                try { result=EpdcProtocol.Readiness.valueOf(exchange(binder,EpdcProtocol.HELLO,null)); }
                catch(Exception e){result=EpdcProtocol.Readiness.LOCKED;}
                final EpdcProtocol.Readiness value=result;
                ui.post(()->{if(remote==binder){readiness=value;state="EPDC service: "+value.name()+"; hardware unverified.";changed.run();}});
            });
        }
        public void onServiceDisconnected(ComponentName name) {
            remote=null; readiness=EpdcProtocol.Readiness.LOCKED; state="Service disconnected; no further writes."; changed.run();
        }
        @Override public void onBindingDied(ComponentName name) {
            close(); state="Service binding died; reconnect explicitly."; changed.run();
        }
    };
    ServiceBackend(Context context,Runnable changed) { this.context=context; this.changed=changed; }
    private ComponentName component() { return new ComponentName(EpdcProtocol.PACKAGE,EpdcProtocol.SERVICE); }
    void connect() {
        if(!CLIENT_DEPLOYMENT_APPROVED){state=lockedStatus();changed.run();return;}
        if(bound) return;
        try {
            PackageManager pm=context.getPackageManager();
            ServiceInfo info=pm.getServiceInfo(component(),0);
            android.content.pm.PermissionInfo permission=pm.getPermissionInfo(EpdcProtocol.PERMISSION,0);
            if(!info.enabled||!info.exported||!EpdcProtocol.PERMISSION.equals(info.permission)||
               !EpdcProtocol.PACKAGE.equals(permission.packageName)||
               permission.protectionLevel!=android.content.pm.PermissionInfo.PROTECTION_SIGNATURE||
               pm.checkSignatures(context.getPackageName(),EpdcProtocol.PACKAGE)!=PackageManager.SIGNATURE_MATCH||
               pm.checkPermission(EpdcProtocol.PERMISSION,context.getPackageName())!=PackageManager.PERMISSION_GRANTED)
                throw new SecurityException("Service identity/permission not approved");
            bound=context.bindService(new Intent().setComponent(component()),connection,Context.BIND_AUTO_CREATE);
            state=bound?"Connecting to approved-signer service…":"Approved service refused connection";
        } catch(Exception e) { state="EPDC service unavailable: "+e.getClass().getSimpleName(); }
        changed.run();
    }
    void close() {
        remote=null; readiness=EpdcProtocol.Readiness.LOCKED;
        if(bound) { context.unbindService(connection); bound=false; }
        state=lockedStatus();
    }
    public String status(){ return state; }
    void destroy(){close();handshake.shutdownNow();}
    public boolean canApply(){ return CLIENT_DEPLOYMENT_APPROVED&&remote!=null&&readiness==EpdcProtocol.Readiness.READY; }
    boolean canRestore(){return CLIENT_DEPLOYMENT_APPROVED&&remote!=null&&readiness==EpdcProtocol.Readiness.RECOVERY_CURRENT;}
    boolean canDiscard(){return CLIENT_DEPLOYMENT_APPROVED&&remote!=null&&readiness==EpdcProtocol.Readiness.RECOVERY_STALE;}
    void disconnect(){close();changed.run();}
    void openOwner(android.app.Activity activity){
        if(!CLIENT_DEPLOYMENT_APPROVED||remote==null)throw new IllegalStateException("Owner interface locked");
        activity.startActivityForResult(new Intent().setComponent(new ComponentName(EpdcProtocol.PACKAGE,EpdcProtocol.PACKAGE+".OwnerControlActivity")),72);
    }
    void refresh(){IBinder target=remote;if(target==null)return;handshake.execute(()->{EpdcProtocol.Readiness next=EpdcProtocol.Readiness.LOCKED;try{next=EpdcProtocol.Readiness.valueOf(exchange(target,EpdcProtocol.HELLO,null));}catch(Exception ignored){}final EpdcProtocol.Readiness value=next;ui.post(()->{if(remote==target){readiness=value;state="EPDC service: "+value.name()+"; hardware unverified.";changed.run();}});});}
    private String exchange(IBinder target,int op,String arg) {
        if(!CLIENT_DEPLOYMENT_APPROVED)throw new SecurityException("Client deployment not approved");
        if(target==null) throw new IllegalStateException("EPDC service disconnected");
        Parcel data=Parcel.obtain(),reply=Parcel.obtain();
        try {
            data.writeInterfaceToken(EpdcProtocol.DESCRIPTOR); data.writeInt(EpdcProtocol.VERSION);
            if(arg!=null) data.writeString(arg);
            if(op!=EpdcProtocol.HELLO&&op!=EpdcProtocol.QUERY)data.writeStrongBinder(clientToken);
            if(!target.transact(op,data,reply,0)) throw new IllegalStateException("Unsupported service protocol");
            reply.readException();
            String result=reply.readString();
            if(result==null||result.length()>205)throw new IllegalStateException("Invalid service response");
            return result;
        } catch(android.os.RemoteException e) { throw new IllegalStateException("Service communication failed; readback unknown",e); }
        finally { data.recycle(); reply.recycle(); }
    }
    private void request(int op,String arg) {
        IBinder target=remote;
        try {
            String accepted=exchange(target,op,arg);
            if(!accepted.startsWith("ACCEPTED:"))throw new IllegalStateException(accepted);
            String ticket=accepted.substring(9);
            long end=android.os.SystemClock.elapsedRealtime()+45000;
            while(remote==target&&android.os.SystemClock.elapsedRealtime()<end){
                String result=exchange(target,EpdcProtocol.QUERY,ticket);
                if(result.startsWith("DONE:")){if(!"DONE:OK".equals(result))throw new IllegalStateException(result.substring(5));return;}
                if(!"RUNNING".equals(result))break;
                try{Thread.sleep(250);}catch(InterruptedException e){Thread.currentThread().interrupt();break;}
            }
            throw new IllegalStateException("Completion unknown; inspect recovery, do not retry automatically");
        }
        finally {
            // Re-handshake on the same worker, never assume journal state after a failed request.
            EpdcProtocol.Readiness next=EpdcProtocol.Readiness.LOCKED;
            try{next=EpdcProtocol.Readiness.valueOf(exchange(target,EpdcProtocol.HELLO,null));}catch(Exception ignored){}
            if(remote==target){readiness=next;state="EPDC service: "+next.name()+"; hardware unverified.";}
        }
    }
    public void apply(Policy policy) { if(!canApply())throw new IllegalStateException("Writer not ready");request(EpdcProtocol.APPLY,policy.serialize()); }
    void restore() { if(!canRestore())throw new IllegalStateException("No current-boot recovery available");request(EpdcProtocol.RESTORE,null); }
    void discardStale(){if(!canDiscard())throw new IllegalStateException("No stale recovery");request(EpdcProtocol.DISCARD_STALE,null);}
}
