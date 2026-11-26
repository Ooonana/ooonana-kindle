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
import java.io.ByteArrayOutputStream;
import java.util.concurrent.TimeUnit;

/** Disabled service candidate. No production permission/domain is presumed.
 * Only exact same-signer app UID can request bounded operations. */
public final class EpdcService extends Service {
    private static final String CLIENT="org.ooonana.eink";
    // Deliberate second independent gate; no approved deployment identity exists.
    private static final boolean DEPLOYMENT_APPROVED=false;
    private static final String APPROVED_POLICY_ID="";
    private static final String APPROVED_SIGNER_SHA256="";
    private long deadline;
    private long lastRequest;
    private final PropertyTransaction tx=new PropertyTransaction(new PropertyTransaction.Transport(){
        public String read(Policy.Field f) throws Exception { return command("/system/bin/getprop",Policy.PREFIX+f.key); }
        public void write(Policy.Field f,String value) throws Exception {
            PropertyTransaction.validateRaw(f,value);
            command("/system/bin/setprop",Policy.PREFIX+f.key,value);
        }
    });
    private String command(String... args) throws Exception {
        long remaining=deadline-SystemClock.elapsedRealtime();
        if(remaining<=0)throw new IllegalStateException("transaction deadline exceeded");
        java.lang.Process p=new ProcessBuilder(args).redirectErrorStream(true).start();
        try {
            if(!p.waitFor(Math.min(2000,remaining),TimeUnit.MILLISECONDS)) throw new IllegalStateException("property operation timed out");
            if(p.exitValue()!=0) throw new IllegalStateException("property operation denied or failed");
            ByteArrayOutputStream out=new ByteArrayOutputStream();
            int b; while((b=p.getInputStream().read())!=-1){if(out.size()>=128)throw new IllegalStateException("property output too large");out.write(b);}
            return new String(out.toByteArray(),java.nio.charset.StandardCharsets.UTF_8).replaceFirst("[\\r\\n]+$","");
        } finally { p.destroyForcibly(); }
    }
    private void authorize() {
        int uid=Binder.getCallingUid();
        enforceCallingPermission(EpdcProtocol.PERMISSION,"signature permission required");
        String[] names=getPackageManager().getPackagesForUid(uid);
        if(names==null||names.length!=1||!CLIENT.equals(names[0])||
           getPackageManager().checkSignatures(uid,Process.myUid())!=PackageManager.SIGNATURE_MATCH)
            throw new SecurityException("Unapproved caller");
    }
    private int boot(){return android.provider.Settings.Global.getInt(getContentResolver(),"boot_count",-1);}
    private String build(){return android.os.Build.FINGERPRINT+"|"+APPROVED_POLICY_ID;}
    private boolean approved(){
        if(!DEPLOYMENT_APPROVED||APPROVED_POLICY_ID.isEmpty()||!APPROVED_SIGNER_SHA256.matches("[0-9a-f]{64}")||boot()<0)return false;
        try {
            android.content.pm.Signature[] certs=getPackageManager().getPackageInfo(getPackageName(),PackageManager.GET_SIGNATURES).signatures;
            if(certs==null||certs.length!=1)return false;
            byte[] hash=java.security.MessageDigest.getInstance("SHA-256").digest(certs[0].toByteArray());
            StringBuilder hex=new StringBuilder();for(byte b:hash)hex.append(String.format(java.util.Locale.ROOT,"%02x",b&255));
            return APPROVED_SIGNER_SHA256.equals(hex.toString());
        }catch(Exception e){return false;}
    }
    private RecoveryEpoch.State recovery(){return RecoveryEpoch.classify(journal().contains("before")||journal().contains("target"),journal().getInt("boot",-1),journal().getString("build",null),boot(),build());}
    private EpdcProtocol.Readiness readiness(){
        if(!approved())return EpdcProtocol.Readiness.LOCKED;
        switch(recovery()){
            case EMPTY:return EpdcProtocol.Readiness.READY;
            case CURRENT:return EpdcProtocol.Readiness.RECOVERY_CURRENT;
            case UNKNOWN:return EpdcProtocol.Readiness.RECOVERY_UNKNOWN;
            default:return EpdcProtocol.Readiness.RECOVERY_STALE;
        }
    }
    private SharedPreferences journal(){return getSharedPreferences("epdc_recovery_v1",MODE_PRIVATE);}
    private String encode(String[] values) { return android.text.TextUtils.join(",",values); }
    private synchronized String handle(int op,String arg) throws Exception {
        if(op==EpdcProtocol.HELLO)return readiness().name();
        if(!approved())return "Deployment authorization unavailable";
        long now=SystemClock.elapsedRealtime();
        deadline=now+30000;
        if(lastRequest!=0&&now-lastRequest<1000) return "Rate limited";
        lastRequest=now;
        if(op==EpdcProtocol.DISCARD_STALE){
            if(!RecoveryEpoch.canDiscardWithoutWriting(recovery()))return "Current recovery cannot be discarded";
            return journal().edit().clear().commit()?"OK":"Journal clear failed";
        }
        if(op==EpdcProtocol.FULL_REFRESH) return "Manual refresh unsupported: no compositor contract";
        if(op==EpdcProtocol.APPLY) {
            Policy desired=Policy.parse(arg);
            if(recovery()!=RecoveryEpoch.State.EMPTY) return "Restore existing recovery record before applying another profile";
            String[] before=tx.snapshot();
            if(!journal().edit().putString("before",encode(before)).putString("target",encode(PropertyTransaction.desired(desired))).putInt("boot",boot()).putString("build",build()).commit())
                return "Recovery journal write failed";
            tx.apply(desired,before);
            return "OK";
        }
        if(op==EpdcProtocol.RESTORE) {
            if(!RecoveryEpoch.canRestore(recovery()))return "No current-boot recovery; no writes";
            String before=journal().getString("before",null), target=journal().getString("target",null);
            if(before==null||target==null) return "No complete recovery record";
            String[] original=before.split(",",-1), requested=target.split(",",-1), current=tx.snapshot();
            if(original.length!=current.length||requested.length!=current.length) return "Invalid recovery record";
            for(Policy.Field f:Policy.Field.values()) {
                int i=f.ordinal(); PropertyTransaction.validateRaw(f,original[i]); PropertyTransaction.validateRaw(f,requested[i]);
                if(!current[i].equals(original[i])&&!current[i].equals(requested[i])) return "External property change; refusing overwrite";
            }
            tx.restore(original,requested);
            return journal().edit().clear().commit()?"OK":"Original read back; journal clear failed";
        }
        return "Unsupported operation";
    }
    private final Binder binder=new Binder() {
        @Override protected boolean onTransact(int code,Parcel data,Parcel reply,int flags) throws android.os.RemoteException {
            if(code==INTERFACE_TRANSACTION)return super.onTransact(code,data,reply,flags);
            if(code<1||code>5||reply==null||(flags&IBinder.FLAG_ONEWAY)!=0||data.dataSize()>EpdcProtocol.MAX_PARCEL_BYTES)return false;
            authorize(); data.enforceInterface(EpdcProtocol.DESCRIPTOR);
            int version=data.readInt();
            String arg=code==EpdcProtocol.APPLY?data.readString():null;
            String result;
            if(version!=EpdcProtocol.VERSION||data.dataAvail()!=0) result="Protocol mismatch";
            else { long identity=Binder.clearCallingIdentity();try { result=handle(code,arg); } catch(Exception e){result="Property request failed; recovery state may require review";} finally{Binder.restoreCallingIdentity(identity);} }
            reply.writeNoException(); reply.writeString(result); return true;
        }
    };
    @Override public IBinder onBind(Intent intent) {return binder;}
}
