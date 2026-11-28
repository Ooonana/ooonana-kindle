// SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
// SPDX-License-Identifier: Apache-2.0
package org.ooonana.eink.backend;

import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.ServiceConnection;
import android.content.pm.PackageManager;
import android.content.pm.ServiceInfo;
import android.os.IBinder;
import android.os.Parcel;
import android.os.Handler;
import org.ooonana.platform.epdc.wire.BrokerWire;
import org.ooonana.platform.epdc.wire.AndroidParcelWire;
import static org.ooonana.platform.epdc.wire.BrokerWire.*;
import org.ooonana.eink.CandidateIdentity;
import org.ooonana.eink.Policy;
import org.ooonana.eink.RuntimeEvidence;

/** Proposed backend-side connector, not selected by the service. All endpoint
 * pins are required; no discovery/fallback and no public service registration. */
final class PlatformBinderPort implements PlatformPort {
    interface Assignments { Policy get(String pkg) throws Exception; }
    // No approved ordered producer or broker exists yet.
    private static final boolean ORDERED_FOCUS_APPROVED=false;
    private final Context context;private final Handler handler;private final ComponentName component;
    private final String signer,permission,policy,contexts,system,entry;
    private final Assignments assignments;
    private final RuntimeEvidence.Provider bootEvidence;
    private volatile IBinder peer;private volatile long epoch;private volatile String nonce;
    private volatile Events listener;private PlatformBinderReceiver receiver;
    private boolean bound;private long generation;
    private IBinder.DeathRecipient death;
    PlatformBinderPort(Context context,Handler handler,ComponentName component,String signer,String permission,
                       String policy,String contexts,String system,String entry,Assignments assignments,RuntimeEvidence.Provider bootEvidence){
        this.context=context;this.handler=handler;this.component=component;this.signer=signer;this.permission=permission;
        this.policy=policy;this.contexts=contexts;this.system=system;this.entry=entry;this.assignments=assignments;this.bootEvidence=bootEvidence;
    }
    private boolean sha(String s){return s!=null&&s.matches("[0-9a-f]{64}");}
    private int approvedUid()throws Exception{
        if(component==null||!sha(signer)||!sha(policy)||!sha(contexts)||!sha(system)||!sha(entry)||permission==null||permission.isEmpty())throw new SecurityException("Unapproved pins");
        PackageManager pm=context.getPackageManager();
        ServiceInfo si=pm.getServiceInfo(component,0);
        android.content.pm.PermissionInfo pi=pm.getPermissionInfo(permission,0);
        if(!si.enabled||!si.exported||!permission.equals(si.permission)||!component.getPackageName().equals(pi.packageName)||
           pi.protectionLevel!=android.content.pm.PermissionInfo.PROTECTION_SIGNATURE||!component.getPackageName().equals(si.packageName))
            throw new SecurityException("Unexpected endpoint");
        android.content.pm.Signature[] certs=pm.getPackageInfo(component.getPackageName(),PackageManager.GET_SIGNATURES).signatures;
        if(certs==null||certs.length!=1)throw new SecurityException("Unexpected signer");
        StringBuilder digest=new StringBuilder();for(byte b:java.security.MessageDigest.getInstance("SHA-256").digest(certs[0].toByteArray()))digest.append(String.format(java.util.Locale.ROOT,"%02x",b&255));
        String[] names=pm.getPackagesForUid(si.applicationInfo.uid);
        if(!signer.equals(digest.toString())||!android.os.UserHandle.getUserHandleForUid(si.applicationInfo.uid).equals(android.os.UserHandle.getUserHandleForUid(0))||
           names==null||names.length!=1||!component.getPackageName().equals(names[0]))
            throw new SecurityException("Unapproved platform peer");
        return si.applicationInfo.uid;
    }
    boolean connect(){
        if(bound)return true;
        try{approvedUid();bound=context.bindService(new Intent().setComponent(component),connection,Context.BIND_AUTO_CREATE);return bound;}
        catch(Exception e){return false;}
    }
    private final ServiceConnection connection=new ServiceConnection(){
        public void onServiceConnected(ComponentName name,IBinder binder){
            if(!bound||peer!=null||!component.equals(name)){lost();return;}
            try{
                int uid=approvedUid();if(generation==Long.MAX_VALUE)throw new SecurityException("Epoch exhausted");
                epoch=++generation;nonce=java.util.UUID.randomUUID().toString();peer=binder;
                final long connectedEpoch=epoch;
                IBinder.DeathRecipient recipient=()->signalLoss(binder,connectedEpoch);
                death=recipient;binder.linkToDeath(recipient,0);
            }catch(Exception e){lost();}
        }
        public void onServiceDisconnected(ComponentName name){lost();}
        @Override public void onBindingDied(ComponentName name){lost();}
    };
    /** Invalidate the receiver's forward fence immediately, before main-thread
     * cleanup. A delayed old death callback cannot close a new peer. */
    private void signalLoss(IBinder expected,long generation){
        if(expected==null||expected!=peer||generation!=epoch)return;
        Events l=listener;if(l!=null)l.lost(generation);
        handler.post(()->{if(expected==peer&&generation==epoch)lost();});
    }
    private void send(int code,long request,IBinder callback)throws Exception{
        IBinder target=peer;if(target==null)throw new SecurityException("Disconnected platform");
        Parcel data=Parcel.obtain();try{
            BrokerWire.writeControl(new AndroidParcelWire(data),new BrokerWire.Control<>(code,new BrokerWire.Header(epoch,nonce),request,callback));
            if(data.dataSize()>MAX_BYTES)throw new SecurityException("Oversize control parcel");
            if(!target.transact(code,data,null,IBinder.FLAG_ONEWAY))throw new SecurityException("Unsupported platform request");
        }finally{data.recycle();}
    }
    CandidateIdentity identity(){
        IBinder p=peer;long g=epoch;
        if(p==null||!p.isBinderAlive())return null;
        CandidateIdentity actual;try{actual=bootEvidence.observe();}catch(Exception e){return null;}
        return p==peer&&g==epoch&&actual!=null&&actual.valid()?actual:null;
    }
    public long epoch(){return epoch;}
    public boolean authorized(CandidateIdentity id){CandidateIdentity actual=identity();return id!=null&&actual!=null&&id.journalIdentity().equals(actual.journalIdentity());}
    public void register(Events e)throws Exception{
        if(e==null||peer==null||listener!=null||receiver!=null||identity()==null)throw new IllegalStateException("Platform not ready");
        int uid=approvedUid();listener=e;
        try{
                receiver=new PlatformBinderReceiver(uid,epoch,nonce,new PlatformBinderReceiver.Sink(){
                    public void foreground(long g,long seq,long request,long time,String pkg,boolean awake){Events l=listener;if(l!=null)l.foreground(g,seq,request,time,pkg,awake);}
                    public void lost(long g){signalLoss(peer,g);}
                    public void refreshAccepted(long g,long id,int m,boolean ok){Events l=listener;if(l!=null)l.refreshAccepted(g,id,m,ok);}
                    public void refreshFinished(long g,long id,int m,boolean ok){Events l=listener;if(l!=null)l.refreshFinished(g,id,m,ok);}
                });

            send(REGISTER,0,receiver);
        }catch(Exception ex){listener=null;close();throw ex;}
    }
    public void unregister(){listener=null;close();}
    public boolean orderedFocusApproved(){return ORDERED_FOCUS_APPROVED&&peer!=null&&peer.isBinderAlive();}
    public void requestFocus(long g,long id)throws Exception{if(!orderedFocusApproved()||g!=epoch||id<=0||listener==null)throw new SecurityException("Unapproved ordered source");send(SAMPLE,id,null);}
    public Policy assigned(String pkg)throws Exception{return assignments.get(pkg);}
    public void enqueueRefresh(long g,long id)throws Exception{if(g!=epoch||id<=0||identity()==null)throw new SecurityException("Unverified refresh channel");send(REFRESH,id,null);}
    public void cancelRefresh(long g,long id)throws Exception{if(g==epoch&&id>0&&peer!=null)send(CANCEL,id,null);}
    void close(){try{if(peer!=null&&receiver!=null)send(UNREGISTER,0,null);}catch(Exception ignored){}lost();}
    private void lost(){
        long old=epoch;Events l=listener;listener=null;IBinder p=peer;IBinder.DeathRecipient oldDeath=death;peer=null;death=null;epoch=0;nonce=null;
        if(receiver!=null){receiver.close();receiver=null;}
        if(p!=null&&oldDeath!=null)try{p.unlinkToDeath(oldDeath,0);}catch(java.util.NoSuchElementException ignored){}
        if(bound){bound=false;try{context.unbindService(connection);}catch(IllegalArgumentException ignored){}}
        if(l!=null)l.lost(old);
    }
}
