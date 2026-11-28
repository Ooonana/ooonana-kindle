// SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
// SPDX-License-Identifier: Apache-2.0
package org.ooonana.eink.backend;

import android.app.Service;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.PackageManager;
import android.os.Binder;
import android.os.IBinder;
import android.os.Parcel;
import android.os.Process;
import android.os.SystemClock;
import org.ooonana.eink.EpdcProtocol;
import org.ooonana.eink.Policy;
import org.ooonana.eink.PropertyTransaction;
import org.ooonana.eink.RecoveryEpoch;
import org.ooonana.eink.CandidateIdentity;
import org.ooonana.eink.OwnerSession;
import org.ooonana.eink.RollbackBudget;
import org.ooonana.eink.AsyncOperation;
import org.ooonana.eink.RuntimeEvidence;
import org.ooonana.eink.RecoveryRecord;
import org.ooonana.eink.SessionFence;
import java.io.ByteArrayOutputStream;
import java.util.concurrent.TimeUnit;

/** Disabled service candidate. No production permission/domain is presumed.
 * Only exact same-signer app UID can request bounded operations. */
public final class EpdcService extends Service {
    private static final String CLIENT="org.ooonana.eink";
    // Deliberate second independent gate; no approved deployment identity exists.
    private static final boolean DEPLOYMENT_APPROVED=false;
    private static final String APPROVED_POLICY_ID="";
    private static final String APPROVED_BUILD_FINGERPRINT="";
    private static final String APPROVED_INCREMENTAL="";
    // Owner-side consent/revocation implementation is still under review.
    private static final boolean OWNER_AUTHORIZATION_IMPLEMENTED=false;
    private static final String APPROVED_SIGNER_SHA256="";
    private RollbackBudget budget;
    private String requestIdentity;
    private final OwnerSession ownerSession=new OwnerSession();
    private final SessionFence session=new SessionFence();
    private static final java.util.concurrent.locks.ReentrantLock PROCESS_TRANSACTION=new java.util.concurrent.locks.ReentrantLock();
    private static volatile EpdcService live;
    private volatile boolean closed;
    private final AsyncOperation mailbox=new AsyncOperation(java.util.UUID.randomUUID().toString());
    private final java.util.concurrent.ExecutorService operations=java.util.concurrent.Executors.newSingleThreadExecutor();
    private final android.os.Handler main=new android.os.Handler(android.os.Looper.getMainLooper());
    private IBinder ownerToken;
    private IBinder.DeathRecipient ownerDeath;
    private final Runnable leaseExpired=()->revokeAndRecover();
    private volatile boolean recoveryRequested;
    private final PlatformPort platform=PlatformPort.UNAVAILABLE;
    private final RuntimeEvidence.Provider bootEvidence=RuntimeEvidence.UNAVAILABLE;
    private volatile PlatformRuntime runtime;
    private boolean automaticOperation;
    private long automaticFocus;
    private Policy automaticPolicy;
    private boolean focusAllowed(){PlatformRuntime r=runtime;return r!=null&&r.freshForeground(automaticFocus,automaticPolicy);}
    static boolean ownerInterfaceAvailable(){EpdcService s=live;return s!=null&&!s.closed&&s.deploymentVerified();}
    static final class OwnerChallenge {
        final EpdcService service;final long epoch;
        OwnerChallenge(EpdcService service,long epoch){this.service=service;this.epoch=epoch;}
    }
    static OwnerChallenge challengeLocal(){EpdcService s=live;if(s==null||!ownerInterfaceAvailable())return null;long e=s.session.challenge();return e>0?new OwnerChallenge(s,e):null;}
    static String grantLocal(OwnerChallenge challenge,boolean automatic){
        EpdcService s=live;
        if(s==null)return "Authorization unavailable";
        synchronized(s){
            if(challenge==null||challenge.service!=s||!s.session.accepts(challenge.epoch)||s.closed||s.ownerToken==null||!s.deploymentVerified()||s.mailbox.running()||s.recoveryRequested||s.runtime!=null)return "Authorization unavailable";
            try{
                if(!s.interactive()||!s.session.consume(challenge.epoch))return "Owner challenge expired";
                if(automatic&&!s.platform.authorized(s.observedIdentity()))return "Automatic foreground source unavailable";
                s.ownerSession.grant(s.observedIdentity(),SystemClock.elapsedRealtime(),true,automatic,s.recovery()==RecoveryEpoch.State.EMPTY);
                if(s.platform.authorized(s.observedIdentity())){
                    if(!s.startPlatform(automatic)&&automatic){s.ownerSession.revoke();return "Automatic event registration failed";}
                }
                s.main.removeCallbacks(s.leaseExpired);s.main.postDelayed(s.leaseExpired,OwnerSession.LEASE_MS);
                return "Owner authorization granted for 15 minutes";
            }catch(Exception e){return "Authorization refused; inspect recovery state";}
        }
    }
    private boolean interactive(){android.os.PowerManager p=(android.os.PowerManager)getSystemService(POWER_SERVICE);return p!=null&&p.isInteractive();}
    private boolean startPlatform(boolean automatic){
        if(runtime!=null)return false;
        try{
            PlatformRuntime r=new PlatformRuntime(this,main,platform,new PlatformRuntime.Host(){
                public CandidateIdentity identity(){return observedIdentity();}
                public boolean permits(CandidateIdentity id,boolean auto){return !closed&&session.challenge()>0&&ownerSession.permits(id,SystemClock.elapsedRealtime(),auto);}
                public void automatic(long id,org.ooonana.eink.ForegroundPlanner.Kind kind,Policy policy,PlatformRuntime source)throws Exception{
                    submitAutomatic(id,kind,policy,source);
                }
                public void revoke(){revokeAndRecover();}
            });
            runtime=r;if(r.start(automatic))return true;runtime=null;return false;
        }catch(Exception e){runtime=null;return false;}
    }
    private void stopPlatform(){
        PlatformRuntime old=runtime;runtime=null;
        if(old!=null)main.post(old::stop);
    }
    private synchronized void submitAutomatic(long id,org.ooonana.eink.ForegroundPlanner.Kind kind,Policy policy,PlatformRuntime source){
        if(closed||source!=runtime||!ownerSession.permits(observedIdentity(),SystemClock.elapsedRealtime(),true)||mailbox.running()||recoveryRequested)
            throw new IllegalStateException("Automation not admitted");
        final long focus=kind==org.ooonana.eink.ForegroundPlanner.Kind.APPLY?source.captureForeground(policy):-1;
        if(kind==org.ooonana.eink.ForegroundPlanner.Kind.APPLY&&focus<0)throw new IllegalStateException("Foreground no longer fresh");
        String ticket=mailbox.accept();if(ticket==null)throw new IllegalStateException("Operation busy");
        try{operations.execute(()->{
            automaticOperation=true;automaticFocus=focus;automaticPolicy=policy;
            String result;
            try{
                int op=kind==org.ooonana.eink.ForegroundPlanner.Kind.APPLY?EpdcProtocol.APPLY:EpdcProtocol.RESTORE;
                result=finishOperation(ticket,op,policy==null?null:policy.serialize());
            }finally{automaticOperation=false;automaticFocus=-1;automaticPolicy=null;}
            boolean ok="OK".equals(result);
            final boolean cancelled="FOCUS_CANCELLED_RESTORED".equals(result);
            main.post(()->{if(source==runtime){if(cancelled)source.cancelledAfterRestore(id);else source.acknowledge(id,ok,kind==org.ooonana.eink.ForegroundPlanner.Kind.APPLY&&ok?policy:null);}});
        });}catch(java.util.concurrent.RejectedExecutionException e){mailbox.finish(ticket,"Automation unavailable");throw e;}
    }
    static void revokeLocal(){EpdcService s=live;if(s!=null)s.revokeAndRecover();}
    static String restoreLocal(){
        EpdcService s=live;
        if(s==null||s.closed||!s.deploymentVerified())return "Recovery unavailable; reconnect approved controller";
        s.revokeAndRecover();return "Recovery requested; reconnect to inspect actual readback";
    }
    private final android.content.BroadcastReceiver screenOff=new android.content.BroadcastReceiver(){
        @Override public void onReceive(android.content.Context c,Intent i){if(Intent.ACTION_SCREEN_OFF.equals(i.getAction())){session.sleep();revokeAndRecover();}}
    };
    @Override public void onCreate(){super.onCreate();live=this;registerReceiver(screenOff,new android.content.IntentFilter(Intent.ACTION_SCREEN_OFF));}
    @Override public boolean onUnbind(Intent intent){session.disconnect();revokeAndRecover();unlinkOwner();return false;}
    @Override public void onDestroy(){
        revokeAndRecover();closed=true;session.close();ownerSession.revoke();stopPlatform();main.removeCallbacks(leaseExpired);unlinkOwner();unregisterReceiver(screenOff);
        if(live==this)live=null;
        operations.shutdown();super.onDestroy();
    }
    private synchronized void unlinkOwner(){
        if(ownerToken!=null){try{ownerToken.unlinkToDeath(ownerDeath,0);}catch(java.util.NoSuchElementException ignored){}ownerToken=null;ownerDeath=null;}
    }
    private synchronized boolean linkOwner(IBinder token){
        if(token==null)return false;
        if(ownerToken==token)return true;
        if(ownerToken!=null)return false;
        try{
            IBinder.DeathRecipient recipient=()->{synchronized(EpdcService.this){if(ownerToken!=token)return;session.disconnect();revokeAndRecover();unlinkOwner();}};
            token.linkToDeath(recipient,0);ownerToken=token;ownerDeath=recipient;session.attach();return true;
        }
        catch(android.os.RemoteException e){return false;}
    }
    private void revokeAndRecover(){
        synchronized(this){session.revoke();ownerSession.revoke();stopPlatform();main.removeCallbacks(leaseExpired);if(closed)return;recoveryRequested=true;}
        // If a request owns the single slot, its worker drains recovery before publishing completion.
        if(!mailbox.running())submitRecovery();
    }
    private synchronized void submitRecovery(){
        if(closed||!recoveryRequested||mailbox.running())return;
        String ticket=mailbox.accept();if(ticket==null)return;
        try{operations.execute(()->finishOperation(ticket,EpdcProtocol.RESTORE,null));}
        catch(java.util.concurrent.RejectedExecutionException e){mailbox.finish(ticket,"Recovery pending; reconnect");}
    }
    private String finishOperation(String ticket,int op,String arg){
        String result;
        try{result=handle(op,arg);}catch(Exception e){result="Property operation failed; inspect recovery journal";}
        // Revocation/death during forward work must leave no new active profile if safe restore is possible.
        boolean recover;
        synchronized(this){recover=recoveryRequested;recoveryRequested=false;}
        if(recover&&op!=EpdcProtocol.RESTORE){
            result="Authorization revoked; inspect recovery state";
            try{if(recovery()==RecoveryEpoch.State.CURRENT){String restored=handle(EpdcProtocol.RESTORE,null);
                result="OK".equals(restored)?"Authorization revoked; original values read back":"Authorization revoked; recovery pending";}}
            catch(Exception e){result="Authorization revoked; recovery pending";}
        }
        mailbox.finish(ticket,result);
        synchronized(this){if(recoveryRequested&&!closed)submitRecovery();}
        return result;
    }
    private synchronized String submit(int op,String arg,IBinder token){
        if(closed||!DEPLOYMENT_APPROVED||!OWNER_AUTHORIZATION_IMPLEMENTED)return "LOCKED";
        if(!linkOwner(token))return "Caller session unavailable";
        if(mailbox.running()||recoveryRequested)return "BUSY";
        if(runtime!=null&&runtime.automaticEnabled()&&(op==EpdcProtocol.APPLY||op==EpdcProtocol.RESTORE))return "Revoke automation before manual property changes or restoration";
        String ticket=mailbox.accept();if(ticket==null)return "BUSY";
        try{operations.execute(()->finishOperation(ticket,op,arg));return "ACCEPTED:"+ticket;}
        catch(java.util.concurrent.RejectedExecutionException e){mailbox.finish(ticket,"Operation unavailable");return "LOCKED";}
    }
    // No approved trusted runtime boot/domain evidence provider exists yet. Fail closed.
    // Do not replace this with a client-supplied value or compiled expected hash.
    private CandidateIdentity observedIdentity(){return RuntimeEvidence.verify(bootEvidence,APPROVED_BUILD_FINGERPRINT,APPROVED_INCREMENTAL,APPROVED_POLICY_ID,APPROVED_SIGNER_SHA256);}
    private long lastRequest;
    private final PropertyTransaction tx=new PropertyTransaction(new PropertyTransaction.Transport(){
        public String read(Policy.Field f) throws Exception { return command("/system/bin/getprop",Policy.PREFIX+f.key); }
        public void beginRollback(){budget.beginRecovery();}
        public void write(Policy.Field f,String value) throws Exception {
            PropertyTransaction.validateRaw(f,value);
            CandidateIdentity actual=observedIdentity();
            if(!deploymentVerified()||actual==null||!actual.journalIdentity().equals(requestIdentity))
                throw new SecurityException("Candidate identity changed");
            if(budget.recovering()){
                if(!OwnerSession.permitsRecovery(actual,journal().getString("build",null),true))
                    throw new SecurityException("Recovery identity changed");
            }else if(closed||!interactive()||session.challenge()<0||!ownerSession.permits(actual,SystemClock.elapsedRealtime(),automaticOperation)||
                    (automaticOperation&&!focusAllowed()))
                throw new SecurityException("Owner grant revoked or expired");
            command("/system/bin/setprop",Policy.PREFIX+f.key,value);
        }
    });
    private String command(String... args) throws Exception {
        long remaining=budget.commandAllowance();
        java.lang.Process p=new ProcessBuilder(args).redirectErrorStream(true).start();
        long end=SystemClock.elapsedRealtime()+remaining;
        java.util.concurrent.FutureTask<byte[]> drain=new java.util.concurrent.FutureTask<>(()->{
            try(java.io.InputStream in=p.getInputStream()){
                ByteArrayOutputStream out=new ByteArrayOutputStream();
                int b; while((b=in.read())!=-1){if(out.size()>=128){p.destroyForcibly();throw new IllegalStateException("property output too large");}out.write(b);}
                return out.toByteArray();
            }
        });
        Thread reader=new Thread(drain,"bounded-property-output");reader.setDaemon(true);reader.start();
        try {
            if(!p.waitFor(Math.max(1,end-SystemClock.elapsedRealtime()),TimeUnit.MILLISECONDS)) throw new IllegalStateException("property operation timed out");
            if(p.exitValue()!=0) throw new IllegalStateException("property operation denied or failed");
            byte[] out=drain.get(Math.max(1,end-SystemClock.elapsedRealtime()),TimeUnit.MILLISECONDS);
            return new String(out,java.nio.charset.StandardCharsets.UTF_8).replaceFirst("[\\r\\n]+$","");
        } finally { p.destroyForcibly(); drain.cancel(true); }
    }
    private void authorize() {
        int uid=Binder.getCallingUid();
        enforceCallingPermission(EpdcProtocol.PERMISSION,"signature permission required");
        String[] names=getPackageManager().getPackagesForUid(uid);
        if(!android.os.UserHandle.getUserHandleForUid(uid).equals(Process.myUserHandle())||
           !Process.myUserHandle().equals(android.os.UserHandle.getUserHandleForUid(0))||
           names==null||names.length!=1||!CLIENT.equals(names[0])||
           getPackageManager().checkSignatures(uid,Process.myUid())!=PackageManager.SIGNATURE_MATCH)
            throw new SecurityException("Unapproved caller");
    }
    private int boot(){return android.provider.Settings.Global.getInt(getContentResolver(),"boot_count",-1);}
    private String build(){CandidateIdentity id=observedIdentity();return id!=null&&id.valid()?id.journalIdentity():null;}
    private boolean deploymentVerified(){
        if(!DEPLOYMENT_APPROVED||!OWNER_AUTHORIZATION_IMPLEMENTED||!APPROVED_POLICY_ID.matches("[0-9a-f]{64}")||APPROVED_INCREMENTAL.isEmpty()||!APPROVED_INCREMENTAL.equals(android.os.Build.VERSION.INCREMENTAL)||
           APPROVED_BUILD_FINGERPRINT.isEmpty()||!APPROVED_BUILD_FINGERPRINT.equals(android.os.Build.FINGERPRINT)||!APPROVED_SIGNER_SHA256.matches("[0-9a-f]{64}")||boot()<0)return false;
        try {
            android.content.pm.Signature[] certs=getPackageManager().getPackageInfo(getPackageName(),PackageManager.GET_SIGNATURES).signatures;
            if(certs==null||certs.length!=1)return false;
            byte[] hash=java.security.MessageDigest.getInstance("SHA-256").digest(certs[0].toByteArray());
            StringBuilder hex=new StringBuilder();for(byte b:hash)hex.append(String.format(java.util.Locale.ROOT,"%02x",b&255));
            CandidateIdentity actual=observedIdentity();
            return APPROVED_SIGNER_SHA256.equals(hex.toString())&&actual!=null&&actual.matches(APPROVED_BUILD_FINGERPRINT,APPROVED_INCREMENTAL,APPROVED_POLICY_ID,APPROVED_SIGNER_SHA256);
        }catch(Exception e){return false;}
    }
    private RecoveryEpoch.State recovery(){return CandidateIdentity.classifyJournal(journal().contains("before")||journal().contains("target"),journal().getInt("boot",-1),journal().getString("build",null),boot(),observedIdentity());}
    private EpdcProtocol.Readiness readiness(){
        if(!deploymentVerified())return EpdcProtocol.Readiness.LOCKED;
        switch(recovery()){
            case EMPTY:return ownerSession.permits(observedIdentity(),SystemClock.elapsedRealtime(),false)?EpdcProtocol.Readiness.READY:EpdcProtocol.Readiness.LOCKED;
            case CURRENT:return EpdcProtocol.Readiness.RECOVERY_CURRENT;
            case UNKNOWN:return EpdcProtocol.Readiness.RECOVERY_UNKNOWN;
            default:return EpdcProtocol.Readiness.RECOVERY_STALE;
        }
    }
    private SharedPreferences journal(){return getSharedPreferences("epdc_recovery_v1",MODE_PRIVATE);}
    private String encode(String[] values) { return android.text.TextUtils.join(",",values); }

    private String handle(int op,String arg) throws Exception {
        if(!PROCESS_TRANSACTION.tryLock())return "Busy; recovery may be pending";
        try{if(live!=null&&live!=this)return "Service epoch changed; inspect recovery";return handleLocked(op,arg);}finally{PROCESS_TRANSACTION.unlock();}
    }
    private String handleLocked(int op,String arg) throws Exception {
        if(op==EpdcProtocol.HELLO)return readiness().name();
        if(!deploymentVerified())return "Deployment authorization unavailable";
        long now=SystemClock.elapsedRealtime();
        requestIdentity=build();
        if(requestIdentity==null)return "Candidate identity unavailable";
        budget=new RollbackBudget(SystemClock::elapsedRealtime);
        // Recovery must not be delayed by forward-write rate limits or expired consent.
        if(op==EpdcProtocol.APPLY||op==EpdcProtocol.FULL_REFRESH){
            if(closed||!interactive()||session.challenge()<0)return "Session closed or screen asleep";
            if(!ownerSession.permits(observedIdentity(),now,automaticOperation))return "Owner authorization unavailable";
            if(automaticOperation&&!focusAllowed())return recovery()==RecoveryEpoch.State.EMPTY?"FOCUS_CANCELLED_RESTORED":"Recovery pending";
            if(lastRequest!=0&&now-lastRequest<1000)return "Rate limited";
            lastRequest=now;budget.beginForward();
        }else if(op==EpdcProtocol.RESTORE)budget.beginRecovery();
        if(op==EpdcProtocol.DISCARD_STALE){
            if(recovery()!=RecoveryEpoch.State.STALE_BOOT&&recovery()!=RecoveryEpoch.State.DIFFERENT_BUILD)return "Uncertain/current recovery cannot be discarded";
            return journal().edit().clear().commit()?"OK":"Journal clear failed";
        }
        if(op==EpdcProtocol.FULL_REFRESH){PlatformRuntime r=runtime;return r==null?"Manual refresh unsupported: no approved compositor transport":r.fullRefresh();}
        if(op==EpdcProtocol.APPLY) {
            Policy desired=Policy.parse(arg);
            if(recovery()!=RecoveryEpoch.State.EMPTY) return "Restore existing recovery record before applying another profile";
            String[] before=tx.snapshot();
            if(!journal().edit().putString("before",encode(before)).putString("target",encode(PropertyTransaction.desired(desired))).putInt("boot",boot()).putString("build",requestIdentity).commit())
                return "Recovery journal write failed";
            try{tx.apply(desired,before);}
            catch(PropertyTransaction.RestoredFailure e){
                // A normal focus transition may abort a write. Resume only after verified rollback and journal clearance.
                if(automaticOperation&&!focusAllowed()&&deploymentVerified()&&requestIdentity.equals(build())&&journal().edit().clear().commit())return "FOCUS_CANCELLED_RESTORED";
                throw e;
            }
            return "OK";
        }
        if(op==EpdcProtocol.RESTORE) {
            if(!RecoveryEpoch.canRestore(recovery())||!OwnerSession.permitsRecovery(observedIdentity(),journal().getString("build",null),true))return "No verified current-identity recovery; no writes";
            RecoveryRecord record=RecoveryRecord.parse(journal().getString("before",null),journal().getString("target",null));
            record.restore(tx);
            return journal().edit().clear().commit()?"OK":"Original read back; journal clear failed";
        }
        return "Unsupported operation";
    }
    private final Binder binder=new Binder() {
        @Override protected boolean onTransact(int code,Parcel data,Parcel reply,int flags) throws android.os.RemoteException {
            if(code==INTERFACE_TRANSACTION)return super.onTransact(code,data,reply,flags);
            if(code<1||code>6||reply==null||(flags&IBinder.FLAG_ONEWAY)!=0||data.dataSize()>EpdcProtocol.MAX_PARCEL_BYTES)return false;
            authorize(); data.enforceInterface(EpdcProtocol.DESCRIPTOR);
            int version=data.readInt();
            String arg=(code==EpdcProtocol.APPLY||code==EpdcProtocol.QUERY)?data.readString():null;
            IBinder token=code==EpdcProtocol.QUERY?null:data.readStrongBinder();
            String result;
            if(version!=EpdcProtocol.VERSION||data.dataAvail()!=0) result="Protocol mismatch";
            else { long identity=Binder.clearCallingIdentity();try {
                if(code==EpdcProtocol.HELLO)result=(!DEPLOYMENT_APPROVED||!OWNER_AUTHORIZATION_IMPLEMENTED||!linkOwner(token)||mailbox.running())?"LOCKED":readiness().name();
                else if(code==EpdcProtocol.QUERY)result=mailbox.query(arg);
                else result=submit(code,arg,token);
            } catch(Exception e){result="Property request failed; recovery state may require review";} finally{Binder.restoreCallingIdentity(identity);} }
            reply.writeNoException(); reply.writeString(result); return true;
        }
    };
    @Override public IBinder onBind(Intent intent) {return binder;}
}
