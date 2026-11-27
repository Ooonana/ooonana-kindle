// SPDX-License-Identifier: Apache-2.0
package org.ooonana.inputmethod.english;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/** Pure layout data, independent of Android. Printable ASCII and explicit controls. */
final class KeyLayout {
    static final String SHIFT="SHIFT", DELETE="DEL", SPACE="SPACE", ENTER="ENTER",
            SYMBOLS="123", MORE="MORE", LETTERS="ABC", SWITCH="IME";
    private KeyLayout() {}

    private static String[] chars(String s) {
        String[] result = new String[s.length()];
        for (int i=0;i<s.length();i++) result[i]=String.valueOf(s.charAt(i));
        return result;
    }
    private static String[] row(String start, String letters, String end) {
        List<String> result=new ArrayList<>();
        if (start!=null) result.add(start);
        for (String c: chars(letters)) result.add(c);
        if (end!=null) result.add(end);
        return result.toArray(new String[0]);
    }
    static String[][] letters(boolean shifted) {
        String a="qwertyuiop", b="asdfghjkl", c="zxcvbnm";
        if (shifted) {
            a=a.toUpperCase(Locale.ROOT);
            b=b.toUpperCase(Locale.ROOT);
            c=c.toUpperCase(Locale.ROOT);
        }
        return new String[][] {chars(a),chars(b),row(SHIFT,c,DELETE),
                {SYMBOLS,",",SPACE,".",ENTER,SWITCH}};
    }
    static String[][] symbols(boolean more) {
        return more
                ? new String[][] {chars("~" + "\u0060" + "<>?:;'\"/"),
                  chars("!@#$%^&*()"),chars("-_=+[]{}\\|"),
                  {LETTERS,MORE,",",SPACE,".",DELETE,ENTER,SWITCH}}
                : new String[][] {chars("1234567890"),chars("!@#$%^&*()"),
                  chars("-_=+[]{}\\|"),
                  {LETTERS,MORE,",",SPACE,".",DELETE,ENTER,SWITCH}};
    }
    static String[][] dateTime() {
        return new String[][] {chars("123"),chars("456"),chars("789"),
                {"/",":","-",".",DELETE,"0",ENTER,SWITCH}};
    }
    static String[][] numeric(boolean phone, boolean signed, boolean decimal) {
        List<String> bottom = new ArrayList<>();
        if (phone) {
            bottom.add("+"); bottom.add("*"); bottom.add("#");
        } else if (signed) {
            bottom.add("-"); bottom.add("+");
        }
        if (decimal) bottom.add(".");
        bottom.add(DELETE); bottom.add("0"); bottom.add(ENTER); bottom.add(SWITCH);
        return new String[][] {chars("123"),chars("456"),chars("789"),bottom.toArray(new String[0])};
    }
}
