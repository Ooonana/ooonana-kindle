// SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
// SPDX-License-Identifier: Apache-2.0
package org.ooonana.eink.backend;

import android.content.Context;
import android.os.Build;
import android.system.Os;
import android.system.OsConstants;
import android.system.StructStat;
import org.ooonana.eink.BootEvidence;
import org.ooonana.eink.CandidateIdentity;
import org.ooonana.eink.RuntimeEvidence;
import java.io.FileDescriptor;
import java.io.FileInputStream;
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;

/** Proposed boot-local receipt consumer, unselected until Team1/3 approve the
 * publisher, SELinux label, trusted directory and immutable-policy contract.
 * Root ownership and mode checks alone are NOT proof of the publisher. */
final class BootReceiptProvider implements RuntimeEvidence.Provider {
    // Proposed path; not an existing file in released ROM. Dedicated read-only label required.
    static final String DIRECTORY="/dev/ooonana-epdc";
    static final String RECEIPT=DIRECTORY+"/boot-identity";
    private final Context context;
    private final String policy,contexts,system,entry,generation,loaded;
    private final boolean publisherApproved;
    BootReceiptProvider(Context context,String policy,String contexts,String system,String entry,String generation,String loaded,boolean publisherApproved){
        this.context=context;this.policy=policy;this.contexts=contexts;this.system=system;this.entry=entry;this.generation=generation;this.loaded=loaded;
        this.publisherApproved=publisherApproved;
    }
    private static boolean protectedDirectory(StructStat s){
        return OsConstants.S_ISDIR(s.st_mode)&&s.st_uid==0&&s.st_gid==0&&(s.st_mode&0022)==0;
    }
    private static boolean protectedFile(StructStat s){
        return OsConstants.S_ISREG(s.st_mode)&&s.st_uid==0&&s.st_gid==0&&(s.st_mode&07777)==0444&&s.st_nlink==1&&s.st_size>0&&s.st_size<=BootEvidence.MAX_BYTES;
    }
    @Override public CandidateIdentity observe()throws Exception{
        if(!publisherApproved)return null;
        StructStat dir=Os.lstat(DIRECTORY);
        if(!protectedDirectory(dir))return null;
        FileDescriptor fd=Os.open(RECEIPT,OsConstants.O_RDONLY|OsConstants.O_NOFOLLOW|OsConstants.O_CLOEXEC|OsConstants.O_NONBLOCK,0);
        String content;
        try(FileInputStream in=new FileInputStream(fd);ByteArrayOutputStream out=new ByteArrayOutputStream()){
            StructStat before=Os.fstat(fd);
            if(!protectedFile(before))return null;
            byte[] buffer=new byte[256];int n;
            while((n=in.read(buffer))!=-1){if(n==0||out.size()+n>BootEvidence.MAX_BYTES)return null;out.write(buffer,0,n);}
            StructStat after=Os.fstat(fd),named=Os.lstat(RECEIPT),dirAfter=Os.lstat(DIRECTORY);
            if(!protectedFile(after)||!protectedFile(named)||!protectedDirectory(dirAfter)||
               before.st_dev!=after.st_dev||before.st_ino!=after.st_ino||after.st_dev!=named.st_dev||after.st_ino!=named.st_ino||
               before.st_size!=after.st_size||after.st_size!=out.size()||before.st_mtime!=after.st_mtime||before.st_ctime!=after.st_ctime||
               dir.st_dev!=dirAfter.st_dev||dir.st_ino!=dirAfter.st_ino)return null;
            content=new String(out.toByteArray(),StandardCharsets.US_ASCII);
        }finally{if(fd.valid())Os.close(fd);}
        return BootEvidence.parse(content).verify(true,LocalRuntimeEvidence.read("/proc/sys/kernel/random/boot_id",64),
            LocalRuntimeEvidence.read("/proc/self/attr/current",256),"1".equals(LocalRuntimeEvidence.read("/sys/fs/selinux/enforce",8)),
            Build.FINGERPRINT,Build.VERSION.INCREMENTAL,LocalRuntimeEvidence.signer(context),policy,contexts,system,entry,generation,loaded);
    }
}
