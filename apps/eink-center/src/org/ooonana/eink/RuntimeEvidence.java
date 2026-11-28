// SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
// SPDX-License-Identifier: Apache-2.0
package org.ooonana.eink;

/** The source must be platform-owned and reviewed, not a caller assertion.
 * Default provider is deliberately unavailable. */
public final class RuntimeEvidence {
    public interface Provider { CandidateIdentity observe() throws Exception; }
    public static final Provider UNAVAILABLE=()->null;
    public static CandidateIdentity verify(Provider provider,String fp,String inc,String policy,String signer){
        try{
            CandidateIdentity actual=provider.observe();
            return actual!=null&&actual.matches(fp,inc,policy,signer)?actual:null;
        }catch(Exception e){return null;}
    }
    private RuntimeEvidence(){}
}
