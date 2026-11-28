// SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
// SPDX-License-Identifier: Apache-2.0
package org.ooonana.eink;

/** Strict versioned receipt published by a reviewed independent platform verifier.
 * No age limit: valid for the actual boot only, with immutable policy and entry
 * provenance, and re-read on demand. A missing/changed receipt denies writes. */
public final class BootEvidence {
    public static final int MAX_BYTES=2048;
    public static final String HEADER="OOONANA_EPDC_BOOT_V1";
    private final String boot,policy,contexts,system,entry,generation,loadedPolicy;
    private BootEvidence(String[] v){boot=v[1];policy=v[2];contexts=v[3];system=v[4];entry=v[5];generation=v[6];loadedPolicy=v[7];}
    private static boolean sha(String s){return s!=null&&s.matches("[0-9a-f]{64}");}
    public static BootEvidence parse(String text){
        if(text==null||text.length()>MAX_BYTES)throw new IllegalArgumentException("Receipt bound");
        String[] v=text.split("\n",-1);
        if(v.length!=10||!HEADER.equals(v[0])||!"enforcing=1".equals(v[8])||!v[9].isEmpty()||
           !v[1].matches("[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"))
            throw new IllegalArgumentException("Receipt format");
        for(int i=2;i<=7;i++)if(!sha(v[i]))throw new IllegalArgumentException("Receipt digest");
        return new BootEvidence(v);
    }
    /** loadedPolicy is a separate approved measurement of kernel-exported policy,
     * not the expected ramdisk policy file hash. trustedSource means independently
     * verified publisher, protected location and policy reload/invalidation contract. */
    public CandidateIdentity verify(boolean trustedSource,String ownBoot,String ownDomain,boolean enforcing,
            String fp,String inc,String signer,String expectedPolicy,String expectedContexts,String expectedSystem,
            String expectedEntry,String expectedGeneration,String expectedLoadedPolicy){
        if(!trustedSource||!enforcing||!boot.equals(ownBoot)||!policy.equals(expectedPolicy)||
           !contexts.equals(expectedContexts)||!system.equals(expectedSystem)||!entry.equals(expectedEntry)||
           !generation.equals(expectedGeneration)||!loadedPolicy.equals(expectedLoadedPolicy))return null;
        String binding;
        try{
            byte[] hash=java.security.MessageDigest.getInstance("SHA-256").digest(
                (policy+"\n"+contexts+"\n"+system+"\n"+entry+"\n"+generation+"\n"+loadedPolicy+"\n").getBytes(java.nio.charset.StandardCharsets.US_ASCII));
            StringBuilder hex=new StringBuilder();for(byte b:hash)hex.append(String.format(java.util.Locale.ROOT,"%02x",b&255));binding=hex.toString();
        }catch(java.security.NoSuchAlgorithmException e){return null;}
        CandidateIdentity id=new CandidateIdentity(fp,inc,policy,signer,ownDomain,ownBoot,true,true,binding);
        return id.valid()?id:null;
    }
}
