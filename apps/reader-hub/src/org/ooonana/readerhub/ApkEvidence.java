// SPDX-License-Identifier: Apache-2.0
package org.ooonana.readerhub;
import java.io.*;
import java.security.*;
import java.util.Locale;

/** Transport fingerprint only, not an APK signature verifier. */
public final class ApkEvidence {
    public static final long LIMIT=64L*1024*1024;
    public final long size;
    public final String sha256;
    private ApkEvidence(long size,String sha256){this.size=size;this.sha256=sha256;}
    public static ApkEvidence inspect(InputStream in,long limit) throws IOException {
        if(in==null||limit<=0||limit>LIMIT)throw new IOException("Invalid input");
        final MessageDigest md;
        try{md=MessageDigest.getInstance("SHA-256");}catch(NoSuchAlgorithmException e){throw new IOException(e);}
        byte[] buf=new byte[16384];long total=0;int n;
        while((n=in.read(buf))!=-1){
            if(Thread.currentThread().isInterrupted()||n==0||n>limit-total)throw new IOException("Interrupted or oversized APK");
            md.update(buf,0,n);total+=n;
        }
        if(total==0)throw new IOException("Empty APK");
        StringBuilder hash=new StringBuilder(64);
        for(byte v:md.digest())hash.append(String.format(Locale.ROOT,"%02x",v&255));
        return new ApkEvidence(total,hash.toString());
    }
    public String report(){
        return "Transport fingerprint only; NOT VERIFIED.\n"+candidate()+"\nBytes: "+size+"\nSHA-256: "+sha256+
            "\nNo signature, architecture, Android API, license or installation approval. A hash match does not authorize installation."+
            "\nNo APK or URI is passed to the installer. A later selection in Files may contain different bytes; obtain independent verification of the exact file before separately opening it in Android Files. Android installer consent is required.";
    }
    public String candidate(){
        if(size==29085335&&sha256.equals("37c5b72202241ee8e85d186b9147534ffde28d39a98981e3e8f794274ee7df93"))return "KOReader v2026.07.1 (publisher transport pin)";
        if(size==8976570&&sha256.equals("18a05ea9e63252acad22fae93a807b5c4fc3cea24131d762ed7ef9610d7a3aed"))return "Aard 2 0.61 (publisher transport pin)";
        return "No matching publisher transport pin";
    }
}
