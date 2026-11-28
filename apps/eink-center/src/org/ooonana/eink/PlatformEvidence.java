// SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
// SPDX-License-Identifier: Apache-2.0
package org.ooonana.eink;

/** Candidate boot receipt from an independently authenticated, platform-owned source.
 * Never infer authorization from expected constants or a caller's claimed identity. */
public final class PlatformEvidence {
    public final String nonce,bootId,policyHash,contextsHash,systemHash,entryHash;
    public final long epoch,observedElapsed;
    public final boolean enforcing,verifiedBootProvenance;
    public PlatformEvidence(String nonce,String bootId,String policyHash,String contextsHash,String systemHash,String entryHash,
                            long epoch,long observedElapsed,boolean enforcing,boolean verifiedBootProvenance){
        this.nonce=nonce;this.bootId=bootId;this.policyHash=policyHash;this.contextsHash=contextsHash;this.systemHash=systemHash;this.entryHash=entryHash;
        this.epoch=epoch;this.observedElapsed=observedElapsed;this.enforcing=enforcing;this.verifiedBootProvenance=verifiedBootProvenance;
    }
    private static boolean sha(String s){return s!=null&&s.matches("[0-9a-f]{64}");}
    public CandidateIdentity verify(boolean authenticated,String challenge,long expectedEpoch,long now,String ownBoot,String ownDomain,
                                    boolean ownEnforcing,String fp,String inc,String signer,String policy,String contexts,String system,String entry){
        if(!authenticated||challenge==null||!challenge.matches("[0-9a-f-]{36}")||!challenge.equals(nonce)||epoch<=0||epoch!=expectedEpoch||
           observedElapsed<0||now<observedElapsed||now-observedElapsed>2000||
           ownBoot==null||!ownBoot.equals(bootId)||!ownEnforcing||!enforcing||!verifiedBootProvenance||
           !sha(policy)||!policy.equals(policyHash)||!sha(contexts)||!contexts.equals(contextsHash)||
           !sha(system)||!system.equals(systemHash)||!sha(entry)||!entry.equals(entryHash))return null;
        CandidateIdentity id=new CandidateIdentity(fp,inc,policyHash,signer,ownDomain,ownBoot,true,true);
        return id.valid()?id:null;
    }
}
