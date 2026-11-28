// SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
// SPDX-License-Identifier: Apache-2.0
package org.ooonana.eink.backend;

import android.content.Context;
import android.content.pm.PackageManager;
import android.os.Build;
import android.os.SystemClock;
import org.ooonana.eink.CandidateIdentity;
import org.ooonana.eink.PlatformEvidence;
import java.io.ByteArrayOutputStream;
import java.io.FileInputStream;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;

/** Read only actual self context, kernel boot UUID and enforcing state; no broad
 * selinux policy access, shell, hidden API or fallback. Denial means unavailable. */
final class LocalRuntimeEvidence {
    static String read(String path,int max)throws Exception{
        try(FileInputStream in=new FileInputStream(path);ByteArrayOutputStream out=new ByteArrayOutputStream()){
            int b;while((b=in.read())!=-1){if(out.size()>=max)throw new SecurityException("Observation too large");out.write(b);}
            return new String(out.toByteArray(),StandardCharsets.US_ASCII).replaceFirst("[\\x00\\r\\n]+$","");
        }
    }
    static String signer(Context context)throws Exception{
        android.content.pm.Signature[] certs=context.getPackageManager().getPackageInfo(context.getPackageName(),PackageManager.GET_SIGNATURES).signatures;
        if(certs==null||certs.length!=1)throw new SecurityException("Signer unavailable");
        StringBuilder digest=new StringBuilder();
        for(byte b:MessageDigest.getInstance("SHA-256").digest(certs[0].toByteArray()))digest.append(String.format(java.util.Locale.ROOT,"%02x",b&255));
        return digest.toString();
    }
    static CandidateIdentity verify(Context context,PlatformEvidence receipt,boolean authenticated,String nonce,long epoch,
                                    String policy,String contexts,String system,String entry){
        try{
            if(receipt==null||!authenticated)return null;
            android.content.pm.Signature[] certs=context.getPackageManager().getPackageInfo(context.getPackageName(),PackageManager.GET_SIGNATURES).signatures;
            if(certs==null||certs.length!=1)return null;
            StringBuilder digest=new StringBuilder();
            for(byte b:MessageDigest.getInstance("SHA-256").digest(certs[0].toByteArray()))digest.append(String.format(java.util.Locale.ROOT,"%02x",b&255));
            return receipt.verify(authenticated,nonce,epoch,SystemClock.elapsedRealtime(),read("/proc/sys/kernel/random/boot_id",64),
                read("/proc/self/attr/current",256),"1".equals(read("/sys/fs/selinux/enforce",8)),Build.FINGERPRINT,
                Build.VERSION.INCREMENTAL,digest.toString(),policy,contexts,system,entry);
        }catch(Exception e){return null;}
    }
}
