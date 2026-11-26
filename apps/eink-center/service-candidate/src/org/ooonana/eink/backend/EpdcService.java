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
import java.io.ByteArrayOutputStream;
import java.util.Arrays;
import java.util.concurrent.TimeUnit;

/** Disabled service candidate. No production permission/domain is presumed.
 * Only exact same-signer app UID can request bounded operations. */
public final class EpdcService extends Service {
    private static final String CLIENT="org.ooonana.eink";
    private long lastRequest;
    private final PropertyTransaction tx=new PropertyTransaction(new PropertyTransaction.Transport(){
        public String read(Policy.Field f) throws Exception { return command("/system/bin/getprop",Policy.PREFIX+f.key); }
        public void write(Policy.Field f,String value) throws Exception {
            PropertyTransaction.validateRaw(f,value);
            command("/system/bin/setprop",Policy.PREFIX+f.key,value);
        }
    });
    private static String command(String... args) throws Exception {
        java.lang.Process p=new ProcessBuilder(args).redirectErrorStream(true).start();
        try {
            if(!p.waitFor(2,TimeUnit.SECONDS)) throw new IllegalStateException("property operation timed out");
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
    private SharedPreferences journal(){return getSharedPreferences("epdc_recovery_v1",MODE_PRIVATE);}
    private String encode(String[] values) { return android.text.TextUtils.join(",",values); }
    private synchronized String handle(int op,String arg) throws Exception {
        long now=SystemClock.elapsedRealtime();
        if(lastRequest!=0&&now-lastRequest<1000) return "Rate limited";
        lastRequest=now;
        if(op==EpdcProtocol.HELLO) return "OK";
        if(op==EpdcProtocol.FULL_REFRESH) return "Manual refresh unsupported: no compositor contract";
        if(op==EpdcProtocol.APPLY) {
            Policy desired=Policy.parse(arg);
            if(journal().contains("before")) return "Restore existing recovery record before applying another profile";
            String[] before=tx.snapshot();
            if(!journal().edit().putString("before",encode(before)).putString("target",encode(PropertyTransaction.desired(desired))).commit())
                return "Recovery journal write failed";
            tx.apply(desired);
            return "OK";
        }
        if(op==EpdcProtocol.RESTORE) {
            String before=journal().getString("before",null), target=journal().getString("target",null);
            if(before==null||target==null) return "No complete recovery record";
            String[] original=before.split(",",-1), requested=target.split(",",-1), current=tx.snapshot();
            if(original.length!=current.length||requested.length!=current.length) return "Invalid recovery record";
            for(Policy.Field f:Policy.Field.values()) {
                int i=f.ordinal(); PropertyTransaction.validateRaw(f,original[i]); PropertyTransaction.validateRaw(f,requested[i]);
                if(!current[i].equals(original[i])&&!current[i].equals(requested[i])) return "External property change; refusing overwrite";
            }
            tx.restore(original);
            return journal().edit().remove("before").remove("target").commit()?"OK":"Original read back; journal clear failed";
        }
        return "Unsupported operation";
    }
    private final Binder binder=new Binder() {
        @Override protected boolean onTransact(int code,Parcel data,Parcel reply,int flags) throws android.os.RemoteException {
            if(code<1||code>4) return super.onTransact(code,data,reply,flags);
            authorize(); data.enforceInterface(EpdcProtocol.DESCRIPTOR);
            if(reply==null) return false;
            int version=data.readInt();
            String arg=code==EpdcProtocol.APPLY?data.readString():null;
            String result;
            if(version!=EpdcProtocol.VERSION||data.dataAvail()!=0) result="Protocol mismatch";
            else { try { result=handle(code,arg); } catch(Exception e){result="Property request failed; inspect recovery journal and permission state: "+e.getMessage();} }
            reply.writeNoException(); reply.writeString(result); return true;
        }
    };
    @Override public IBinder onBind(Intent intent) {return binder;}
}
