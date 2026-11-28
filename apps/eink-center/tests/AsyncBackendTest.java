// SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
// SPDX-License-Identifier: Apache-2.0
package org.ooonana.eink;
public final class AsyncBackendTest {
    static void check(boolean b){if(!b)throw new AssertionError();}
    public static void main(String[] args){
        AsyncOperation a=new AsyncOperation("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee");
        String first=a.accept();check(first!=null&&a.accept()==null&&a.running());
        check("RUNNING".equals(a.query(first))&&!a.finish("wrong","OK"));
        check(a.finish(first,"OK")&&"DONE:OK".equals(a.query(first)));
        String second=a.accept();check(!first.equals(second)&&"UNKNOWN".equals(a.query(first)));
        check(!a.finish(second,new String(new char[201])));check(a.finish(second,"Recovery pending"));
        AsyncOperation restart=new AsyncOperation("ffffffff-bbbb-cccc-dddd-eeeeeeeeeeee");
        check("UNKNOWN".equals(restart.query(second))&&!restart.accept().equals(second));
        String sha=String.join("",java.util.Collections.nCopies(64,"a"));
        CandidateIdentity id=new CandidateIdentity("fp","inc",sha,sha,"u:r:ooonana_epdc_service:s0","aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",true,true);
        check(RuntimeEvidence.verify(RuntimeEvidence.UNAVAILABLE,"fp","inc",sha,sha)==null);
        check(RuntimeEvidence.verify(()->{throw new IllegalStateException();},"fp","inc",sha,sha)==null);
        check(RuntimeEvidence.verify(()->id,"fp","wrong",sha,sha)==null);
        check(RuntimeEvidence.verify(()->id,"fp","inc",sha,sha)==id);
        System.out.println("Async backend tests passed: one slot, stale/dead epoch, evidence failure.");
    }
}
