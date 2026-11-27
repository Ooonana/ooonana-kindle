// SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
// SPDX-License-Identifier: Apache-2.0
package org.ooonana.eink;

public final class PolicyTest {
    private static void require(boolean ok){if(!ok)throw new AssertionError();}
    private static void rejects(Runnable r){try{r.run();}catch(IllegalArgumentException e){return;}throw new AssertionError("accepted invalid input");}
    public static void main(String[] args) {
        Policy b=Policy.preset(Policy.Profile.BALANCED);
        require(b.serialize().equals("1,1,1,0,50,50,0,12,0,20,350"));
        for(Policy.Profile p:Policy.Profile.values()) if(p!=Policy.Profile.CUSTOM) {
            Policy v=Policy.preset(p); require(v.equals(Policy.parse(v.serialize())));
            System.out.println(p.name()+"="+v.serialize());
        }
        for(Policy.Field f:Policy.Field.values()){
            require(b.with(f,f.min).get(f)==f.min); require(b.with(f,f.max).get(f)==f.max);
            rejects(()->b.with(f,f.min-1)); rejects(()->b.with(f,f.max+1));
        }
        for(String bad:new String[]{"", "1,1", "1,1,1,0,50,50,0,12,0,256,350", "1,1,1,0,50,50,0,12,0,20,049", "1,1,1,0,50,50,0,12,0,20,350,0"}) rejects(()->Policy.parse(bad));
        rejects(()->Policy.preset(Policy.Profile.CUSTOM));
        require(!new DisplayBackend.Unsupported().canApply());
        try {new DisplayBackend.Unsupported().apply(b); throw new AssertionError("unexpected apply");}
        catch(UnsupportedOperationException expected){}
    }
}
