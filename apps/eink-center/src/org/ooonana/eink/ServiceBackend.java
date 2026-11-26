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
    private final Context context;
    private final Runnable changed;
    private volatile IBinder remote;
    private boolean bound;
    private volatile String state="Preview only — approved EPDC service not connected.";
    private final ServiceConnection connection=new ServiceConnection() {
        public void onServiceConnected(ComponentName name,IBinder binder) {
            if(!name.equals(component())) { state="Unexpected service component"; changed.run(); return; }
            remote=binder;
            state="Approved-signer service connected; property permission and hardware response not yet verified.";
            changed.run();
        }
        public void onServiceDisconnected(ComponentName name) {
            remote=null; state="Service disconnected; no further writes."; changed.run();
        }
        @Override public void onBindingDied(ComponentName name) {
            close(); state="Service binding died; reconnect explicitly."; changed.run();
        }
    };
    ServiceBackend(Context context,Runnable changed) { this.context=context; this.changed=changed; }
    private ComponentName component() { return new ComponentName(EpdcProtocol.PACKAGE,EpdcProtocol.SERVICE); }
    void connect() {
        if(bound) return;
        try {
            PackageManager pm=context.getPackageManager();
            ServiceInfo info=pm.getServiceInfo(component(),0);
            android.content.pm.PermissionInfo permission=pm.getPermissionInfo(EpdcProtocol.PERMISSION,0);
            if(!info.enabled||!info.exported||!EpdcProtocol.PERMISSION.equals(info.permission)||
               !EpdcProtocol.PACKAGE.equals(permission.packageName)||
               (permission.protectionLevel & android.content.pm.PermissionInfo.PROTECTION_MASK_BASE)!=android.content.pm.PermissionInfo.PROTECTION_SIGNATURE||
               pm.checkSignatures(context.getPackageName(),EpdcProtocol.PACKAGE)!=PackageManager.SIGNATURE_MATCH||
               pm.checkPermission(EpdcProtocol.PERMISSION,context.getPackageName())!=PackageManager.PERMISSION_GRANTED)
                throw new SecurityException("Service identity/permission not approved");
            bound=context.bindService(new Intent().setComponent(component()),connection,Context.BIND_AUTO_CREATE);
            state=bound?"Connecting to approved-signer service…":"Approved service refused connection";
        } catch(Exception e) { state="EPDC service unavailable: "+e.getClass().getSimpleName(); }
        changed.run();
    }
    void close() {
        remote=null;
        if(bound) { context.unbindService(connection); bound=false; }
        state="Preview only — approved EPDC service not connected.";
    }
    public String status(){ return state; }
    public boolean canApply(){ return remote!=null; }
    private void request(int op,String arg) {
        IBinder target=remote;
        if(target==null) throw new IllegalStateException("EPDC service disconnected");
        Parcel data=Parcel.obtain(),reply=Parcel.obtain();
        try {
            data.writeInterfaceToken(EpdcProtocol.DESCRIPTOR); data.writeInt(EpdcProtocol.VERSION);
            if(arg!=null) data.writeString(arg);
            if(!target.transact(op,data,reply,0)) throw new IllegalStateException("Unsupported service protocol");
            reply.readException();
            String result=reply.readString();
            if(!"OK".equals(result)) throw new IllegalStateException(result==null?"Empty service response":result);
        } catch(android.os.RemoteException e) { throw new IllegalStateException("Service communication failed; readback unknown",e); }
        finally { data.recycle(); reply.recycle(); }
    }
    public void apply(Policy policy) { request(EpdcProtocol.APPLY,policy.serialize()); }
    void restore() { request(EpdcProtocol.RESTORE,null); }
}
