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
        check(l.copy().size()==l.size());
        check(IndexStore.orphanReads(l,Arrays.asList(uri(1),uri(999),"content://evil/document/a")).equals(Collections.singletonList(uri(999))));
        java.io.File dir=java.nio.file.Files.createTempDirectory("reader-test").toFile();
        java.io.File index=new java.io.File(dir,"library.index");
        IndexStore store=new IndexStore(index);
        store.save(l);check(store.load().size()==Library.MAX);
        Library changed=l.copy();changed.remove(uri(1));store.save(changed);
        check(store.load().size()==Library.MAX-1);check(l.size()==Library.MAX);
        java.io.File blocked=new java.io.File(dir,"blocked");check(blocked.mkdir());
        try{new IndexStore(blocked).save(l);throw new AssertionError("replaced directory");}catch(IOException expected){checks++;}
        check(blocked.isDirectory());check(blocked.delete());check(store.load().size()==Library.MAX-1);
        java.nio.file.Files.write(index.toPath(),new byte[0]);
        try{store.load();throw new AssertionError("empty index");}catch(IOException expected){checks++;}
        check(index.delete());check(dir.delete());
        ApkEvidence hash=ApkEvidence.inspect(new java.io.ByteArrayInputStream(new byte[]{97,98,99}),3);
        check(hash.size==3);check(hash.sha256.equals("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));check(hash.candidate().startsWith("No matching"));
        try{ApkEvidence.inspect(new java.io.ByteArrayInputStream(new byte[4]),3);throw new AssertionError("oversized");}catch(IOException expected){checks++;}
        try{ApkEvidence.inspect(new java.io.ByteArrayInputStream(new byte[0]),3);throw new AssertionError("empty");}catch(IOException expected){checks++;}
        check(IndexStore.mayInitialize(false,false));check(IndexStore.mayInitialize(true,true));check(!IndexStore.mayInitialize(false,true));
        check(Library.sameSelection(uri(1),uri(1)));check(!Library.sameSelection(uri(1),uri(2)));check(Library.sameSelection(null,uri(2)));check(!Library.sameSelection(null,"file:///a"));
        check(Library.matchesProviderType("application/pdf","application/pdf"));check(Library.matchesProviderType("application/pdf","application/octet-stream"));check(!Library.matchesProviderType("application/pdf","application/vnd.android.package-archive"));
        check(Library.matchesProviderType("application/x-fictionbook+xml","application/x-fb2"));check(!Library.matchesProviderType("application/pdf","image/png"));
        check(hash.report().contains("NOT VERIFIED"));check(hash.report().contains("later selection in Files may contain different bytes"));check(hash.report().contains("No APK or URI is passed"));
        try{ApkEvidence.inspect(new java.io.ByteArrayInputStream(new byte[]{1}),ApkEvidence.LIMIT+1);throw new AssertionError("bad limit");}catch(IOException expected){checks++;}
        Thread.currentThread().interrupt();
        try{ApkEvidence.inspect(new java.io.ByteArrayInputStream(new byte[]{1}),1);throw new AssertionError("interrupted");}catch(IOException expected){checks++;}finally{Thread.interrupted();}
        System.out.println("Reader Hub host model: "+checks+" checks passed");
    }
}
