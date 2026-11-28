// SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
// SPDX-License-Identifier: Apache-2.0
package org.ooonana.eink;

/** Evidence contract. Observations must come from an independently trusted boot/domain
 * verifier, not from the client, expected constants, or an arbitrary property. */
public final class CandidateIdentity {
    public final String fingerprint,incremental,policySha256,signerSha256,domain,bootId,bootBinding;
    public final boolean enforcing,verifiedBootProvenance;
    public CandidateIdentity(String fingerprint,String incremental,String policySha256,String signerSha256,
                             String domain,String bootId,boolean enforcing,boolean verifiedBootProvenance){
        this(fingerprint,incremental,policySha256,signerSha256,domain,bootId,enforcing,verifiedBootProvenance,null);
    }
    public CandidateIdentity(String fingerprint,String incremental,String policySha256,String signerSha256,
                             String domain,String bootId,boolean enforcing,boolean verifiedBootProvenance,String bootBinding){
        this.bootBinding=bootBinding;
        this.fingerprint=fingerprint;this.incremental=incremental;this.policySha256=policySha256;
        this.signerSha256=signerSha256;this.domain=domain;this.bootId=bootId;
        this.enforcing=enforcing;this.verifiedBootProvenance=verifiedBootProvenance;
    }
    private static boolean atom(String s){return s!=null&&!s.isEmpty()&&s.length()<=256&&s.matches("[A-Za-z0-9._:/+-]+");}
    private static boolean sha(String s){return s!=null&&s.matches("[0-9a-f]{64}");}
    private static boolean boot(String s){return s!=null&&s.matches("[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")&&!s.equals("00000000-0000-0000-0000-000000000000");}
    public boolean valid(){
        return atom(fingerprint)&&atom(incremental)&&sha(policySha256)&&sha(signerSha256)
            &&"u:r:ooonana_epdc_service:s0".equals(domain)&&boot(bootId)&&enforcing&&verifiedBootProvenance&&(bootBinding==null||sha(bootBinding));
    }
    public boolean matches(String fp,String inc,String policy,String signer){
        return valid()&&fingerprint.equals(fp)&&incremental.equals(inc)&&policySha256.equals(policy)&&signerSha256.equals(signer);
    }
    /** Strict journal schema: legacy or malformed identity is UNKNOWN, not stale.
     * Current identity must itself be a verified runtime observation. */
    public static RecoveryEpoch.State classifyJournal(boolean pending,int savedBoot,String saved,int bootCount,CandidateIdentity current){
        if(!pending)return RecoveryEpoch.State.EMPTY;
        if(savedBoot<0||bootCount<0||saved==null||current==null||!current.valid())return RecoveryEpoch.State.UNKNOWN;
        String[] parts=saved.split("\\|",-1);
        if(parts.length!=6&&parts.length!=7)return RecoveryEpoch.State.UNKNOWN;
        if((parts.length==7)!=(current.bootBinding!=null))return RecoveryEpoch.State.UNKNOWN;
        CandidateIdentity old=new CandidateIdentity(parts[0],parts[1],parts[2],parts[3],parts[4],parts[5],true,true,parts.length==7?parts[6]:null);
        if(!old.valid())return RecoveryEpoch.State.UNKNOWN;
        if(!old.matches(current.fingerprint,current.incremental,current.policySha256,current.signerSha256))return RecoveryEpoch.State.DIFFERENT_BUILD;
        if(!old.bootId.equals(current.bootId))return RecoveryEpoch.State.STALE_BOOT;
        if(!java.util.Objects.equals(old.bootBinding,current.bootBinding))return RecoveryEpoch.State.UNKNOWN;
        return savedBoot==bootCount?RecoveryEpoch.State.CURRENT:RecoveryEpoch.State.UNKNOWN;
    }
    public String journalIdentity(){
        if(!valid())throw new IllegalStateException("Unverified candidate identity");
        return fingerprint+"|"+incremental+"|"+policySha256+"|"+signerSha256+"|"+domain+"|"+bootId+(bootBinding==null?"":"|"+bootBinding);
    }
}
