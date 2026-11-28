// SPDX-License-Identifier: Apache-2.0
package org.ooonana.readerhub;
import java.io.IOException;
import java.util.*;
public final class LibraryTest {
    static int checks;
    static void check(boolean value){checks++;if(!value)throw new AssertionError("check "+checks);}
    static String uri(int i){return "content://com.android.externalstorage.documents/document/primary%3ABooks%2F"+i;}
    static Library.Book book(int i,String name){return new Library.Book(uri(i),name,Library.type(name),-1,0);}
    static void bad(String s)throws Exception{try{Library.decode(s);throw new AssertionError("accepted corrupt state");}catch(IOException expected){checks++;}}
    public static void main(String[] args)throws Exception{
        check(Library.validUri(uri(1)));
        for(String s:new String[]{null,"file:///tmp/book.pdf","https://example.org/a","content://evil/document/a","content://com.android.externalstorage.documents@evil/document/a","content://com.android.externalstorage.documents/document/","content://com.android.externalstorage.documents/document/a/b","content://com.android.externalstorage.documents/document/a?b","content://com.android.externalstorage.documents/document/a#b","content://com.android.externalstorage.documents/tree/a/document/b"})check(!Library.validUri(s));
        for(String s:new String[]{null,"","../a.pdf","x.apk","a.pdf.apk","a"+(char)92+"b.pdf","x"+(char)10+".pdf","x"+(char)0x202e+".pdf"})check(Library.type(s).isEmpty());
        check(Library.type("A.EPUB").equals("application/epub+zip"));
        check(Library.type("A.PDF").equals("application/pdf"));
        Library l=new Library();Library.Book a=book(1,"Z.pdf"),b=book(2,"a.epub");
        check(l.add(a));check(l.add(b));check(!l.add(book(3,"x.apk")));
        check(l.list("",false).get(0).uri.equals(b.uri));
        l.opened(a.uri,42);check(l.list("",true).get(0).uri.equals(a.uri));
        check(l.list("A.EP",false).size()==1);
        check(!Library.canOpen(a,false,true));check(!Library.canOpen(a,true,false));check(Library.canOpen(a,true,true));
        check(l.add(book(1,"new.pdf")));check(l.size()==2);check(l.list("",true).get(0).opened==42);
        Library round=Library.decode(l.encode());check(round.size()==2);check(round.list("",true).get(0).name.equals("new.pdf"));
        round.remove(a.uri);check(round.size()==1);check(l.size()==2);
        bad("not base64");bad("AAAA");bad(l.encode()+"AAAA");bad(String.join("",Collections.nCopies(Library.MAX_STATE+1,"A")));
        for(int i=3;i<=Library.MAX;i++)check(l.add(book(i,i+".pdf")));
        check(l.size()==Library.MAX);check(!l.add(book(999,"overflow.pdf")));
        check(Library.decode(l.encode()).size()==Library.MAX);
        System.out.println("Reader Hub host model: "+checks+" checks passed");
    }
}
