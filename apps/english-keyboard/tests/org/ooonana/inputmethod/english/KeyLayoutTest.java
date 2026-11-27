// SPDX-License-Identifier: Apache-2.0
package org.ooonana.inputmethod.english;

import java.util.HashSet;
import java.util.Set;

public final class KeyLayoutTest {
    private static Set<String> keys(String[][] rows) {
        Set<String> result=new HashSet<>();
        for(String[] row:rows) {
            if(row.length==0 || row.length>10) throw new AssertionError("row width");
            for(String key:row) {
                if(key.isEmpty()) throw new AssertionError("empty key");
                result.add(key);
            }
        }
        return result;
    }
    public static void main(String[] args) {
        Set<String> all=keys(KeyLayout.letters(false));
        all.addAll(keys(KeyLayout.letters(true)));
        all.addAll(keys(KeyLayout.symbols(false)));
        all.addAll(keys(KeyLayout.symbols(true)));
        all.add(" ");
        for(char c=32;c<=126;c++) if(!all.contains(String.valueOf(c)))
            throw new AssertionError("missing ASCII "+(int)c);
        Set<String> number=keys(KeyLayout.numeric(false,false,false));
        for(char c='0';c<='9';c++) if(!number.contains(String.valueOf(c)))
            throw new AssertionError("missing digit");
        if(number.contains(".") || number.contains("-")) throw new AssertionError("integer flags");
        Set<String> decimal=keys(KeyLayout.numeric(false,true,true));
        if(!decimal.contains(".") || !decimal.contains("-")) throw new AssertionError("number flags");
        Set<String> phone=keys(KeyLayout.numeric(true,false,false));
        if(!phone.contains("+") || !phone.contains("*") || !phone.contains("#"))
            throw new AssertionError("phone keys");
        Set<String> date=keys(KeyLayout.dateTime());
        if(!date.contains("/") || !date.contains(":") || !date.contains("-") || !date.contains("."))
            throw new AssertionError("date/time keys");
        if(!all.contains(KeyLayout.SWITCH)) throw new AssertionError("switch missing");
        System.out.println("English IME ASCII and numeric layout tests passed");
    }
}
