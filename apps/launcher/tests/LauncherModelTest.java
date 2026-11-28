// SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
// SPDX-License-Identifier: Apache-2.0
package org.ooonana.launcher;

import java.util.*;
import java.io.*;
import java.nio.file.*;
import java.util.concurrent.atomic.AtomicBoolean;
import static org.ooonana.launcher.LauncherModel.*;

public final class LauncherModelTest {
    private static int checks;
    private static void check(boolean condition, String message) {
        checks++; if (!condition) throw new AssertionError(message);
    }
    private static List<String> ids(String... values) { return Arrays.asList(values); }
    public static void main(String[] args) throws Exception {
        App a = new App("a/Main", "Reader");
        App b = new App("b/Main", "Books");
        App c = new App("a/Other", "reader");
        List<App> catalog = Arrays.asList(a, b, c, a);
        check(search(catalog, "").size() == 3, "component deduplication");
        check(search(catalog, "  READER ").size() == 2, "case insensitive label");
        check(search(catalog, "a/other").get(0) == c, "component match");
        check(search(catalog, "absent").isEmpty(), "empty search");
        check(search(catalog, "").get(0) == b, "deterministic alphabetical");
        check(available(catalog, ids("a/Main", "gone", "a/Main", "b/Main")).equals(Arrays.asList(a, b)), "stale and duplicate favorites hidden");
        check(favorite(ids(), a.id).equals(ids(a.id)), "pin");
        check(favorite(ids(a.id), a.id).isEmpty(), "unpin");
        List<String> full = new ArrayList<>();
        for (int i = 0; i < MAX_FAVORITES; i++) full.add("id" + i);
        check(favorite(full, "overflow").equals(full), "favorite limit");
        check(favorite(full, "id0").size() == MAX_FAVORITES-1, "unpin at limit");
        check(touch(ids("a", "b", "a"), "b", 2).equals(ids("b", "a")), "MRU order/dedup");
        check(touch(ids("a", "b", "c"), "d", 3).equals(ids("d", "a", "b")), "MRU eviction");
        check(touch(ids("a"), "a", MAX_BOOKS).equals(ids("a")), "book reopen");
        check(textSize(1) == 16 && textSize(99) == 28, "text bounds");
        check(iconSize(1) == 32 && iconSize(99) == 64, "icon bounds");
        check(columns(0) == 1 && columns(99) == 3, "layout bounds");
        check(pages(0) == 1 && pages(8) == 1 && pages(9) == 2, "page count");
        check(page(full, -1).size() == PAGE_SIZE, "negative page clamp");
        check(page(full, 99).get(0).equals("id16"), "high page clamp");
        check(page(Collections.emptyList(), 99).isEmpty(), "empty page");
        State state = new State(Screen.HOME, "", 0).go(Screen.APPS).search("reader").page(2);
        check(state.screen == Screen.APPS && state.page == 2 && state.query.equals("reader"), "drawer state");
        check(state.search("b").page == 0, "search resets page");
        check(state.back().screen == Screen.HOME && state.back().query.isEmpty(), "back resets screen and query");
        check(state.go(Screen.BOOKS).page == 0 && state.go(Screen.BOOKS).query.isEmpty(), "navigation isolation");
        check(new State(Screen.SETTINGS, null, -1).page == 0, "restore clamping");
        Generation generation = new Generation();
        int first = generation.next(), second = generation.next();
        check(!generation.current(first) && generation.current(second), "stale result rejected");
        generation.next();
        check(!generation.current(second), "stop invalidates result");
        check(validDocumentUri("content://com.android.providers.downloads.documents/document/42"), "SAF document");
        for (String bad : new String[]{null, "file:///sdcard/x.png", "https://a/document/1",
                "content:///document/1", "content://a/tree/1", "content://a/document/",
                "content://a/document/1#fragment", "content://user@a/document/1"})
            check(!validDocumentUri(bad), "reject malformed/non-document URI");
        check(imageTypesMatch("image/png", "image/png"), "matching image");
        check(!imageTypesMatch("image/jpeg", "image/png"), "mismatched image");
        check(!imageTypesMatch("application/pdf", "application/pdf"), "not image");
        check(!imageType("image/svg+xml") && !imageType("image/gif"), "unsupported formats");
        check(imageSample(512, 1024) == 1, "exact decoded limit");
        check(imageSample(1072, 1448) == 2, "PW3 sample");
        check(imageSample(8192, 8192) == 16, "large sample");
        for (int[] dim : new int[][]{{0, 1}, {-1, 3}, {16385, 1}, {10000, 10000}, {Integer.MAX_VALUE, 1}}) {
            boolean rejected = false;
            try { imageSample(dim[0], dim[1]); } catch (IllegalArgumentException e) { rejected = true; }
            check(rejected, "reject oversized or malformed dimensions");
        }
        check(decodedSize(512, 1024, MAX_DECODE_PIXELS*4), "allocation limit");
        check(!decodedSize(1024, 1024, 1) && !decodedSize(512, 1024, MAX_DECODE_PIXELS*4+1), "postdecode guard");
        check(withinInputLimit(MAX_SOURCE_BYTES-1, 1) && !withinInputLimit(MAX_SOURCE_BYTES, 1), "stream limit");
        check(!withinInputLimit(Long.MAX_VALUE, 1) && !withinInputLimit(0, -1), "stream overflow");
        check(monogram(" reader").equals("R") && monogram("").equals("?"), "monogram");
        check(monogram("한글").equals("한"), "unicode glyph");
        check(!generation.publish(second, true, false), "stale callback");
        int fresh = generation.next();
        check(generation.publish(fresh, true, false), "resumed current callback");
        check(!generation.publish(fresh, false, false), "stopped callback");
        check(!generation.publish(fresh, true, true), "destroyed callback");
        check(Arrays.equals(wallpaperRect(200,100,100,100,false), new float[]{0,25,100,75}), "fit");
        check(Arrays.equals(wallpaperRect(200,100,100,100,true), new float[]{-50,0,150,100}), "crop");
        check(Arrays.equals(wallpaperRect(100,200,100,100,true), new float[]{0,-50,100,150}), "portrait crop");
        check(Arrays.equals(wallpaperRect(0,200,100,100,false), new float[4]), "invalid geometry");
        int[][] expected = {{1,0,0,1},{-1,0,0,1},{-1,0,0,-1},{1,0,0,-1},
                            {0,1,1,0},{0,-1,1,0},{0,-1,-1,0},{0,1,-1,0}};
        for(int o=1;o<=8;o++) {
            float[] m=orientationMatrix(o);
            int[] e=expected[o-1];
            check(m[0]==e[0] && m[1]==e[1] && m[3]==e[2] && m[4]==e[3], "orientation transform "+o);
            byte[] tiff={'I','I',42,0,8,0,0,0,1,0,18,1,3,0,1,0,0,0,(byte)o,0,0,0,0,0,0,0};
            check(ImageOrientation.tiff(tiff,0)==o, "little-endian EXIF "+o);
            byte[] big={'M','M',0,42,0,0,0,8,0,1,1,18,0,3,0,0,0,1,0,(byte)o,0,0,0,0,0,0};
            check(ImageOrientation.tiff(big,0)==o, "big-endian EXIF "+o);
        }
        check(ImageOrientation.tiff(new byte[]{'I','I',42,0,-1,-1,-1,-1},0)==1, "malformed offset");
        File dir=Files.createTempDirectory("launcher-fixture").toFile();
        try {
            File stale=new File(dir,"wallpaper-import-old.tmp"), other=new File(dir,"unrelated.tmp");
            Files.write(stale.toPath(),new byte[]{1}); Files.write(other.toPath(),new byte[]{2});
            ImportScratch.cleanup(dir);
            check(!stale.exists() && other.exists(), "scratch cleanup limited to import files");
            byte[] tiff={'I','I',42,0,8,0,0,0,1,0,18,1,3,0,1,0,0,0,6,0,0,0,0,0,0,0};
            File image=new File(dir,"image.fixture");
            try(DataOutputStream out=new DataOutputStream(new FileOutputStream(image))) {
                out.writeShort(0xffd8); out.writeShort(0xffe1); out.writeShort(tiff.length+8);
                out.write(new byte[]{'E','x','i','f',0,0}); out.write(tiff); out.writeShort(0xffd9);
            }
            check(ImageOrientation.read(image,"image/jpeg")==6, "JPEG EXIF container");
            try(DataOutputStream out=new DataOutputStream(new FileOutputStream(image))) {
                out.writeLong(0x89504e470d0a1a0aL); out.writeInt(tiff.length); out.writeInt(0x65584966);
                out.write(tiff); out.writeInt(0);
            }
            check(ImageOrientation.read(image,"image/png")==6, "PNG eXIf container");
            try(DataOutputStream out=new DataOutputStream(new FileOutputStream(image))) {
                out.writeInt(0x52494646); out.writeInt(Integer.reverseBytes(12+tiff.length));
                out.writeInt(0x57454250); out.writeInt(0x45584946);
                out.writeInt(Integer.reverseBytes(tiff.length)); out.write(tiff);
            }
            check(ImageOrientation.read(image,"image/webp")==6, "WebP EXIF container");
            AtomicBoolean valid=new AtomicBoolean(true);
            ImportScratch.check(valid::get);
            valid.set(false);
            boolean cancelled=false;
            try { ImportScratch.check(valid::get); } catch(InterruptedIOException e) { cancelled=true; }
            check(cancelled,"invalid generation cancels import");
            Thread.currentThread().interrupt();
            cancelled=false;
            try { ImportScratch.check(() -> true); } catch(InterruptedIOException e) { cancelled=true; }
            finally { Thread.interrupted(); }
            check(cancelled,"interrupt cancels import");
        } finally {
            for(File f:dir.listFiles()) Files.deleteIfExists(f.toPath());
            Files.deleteIfExists(dir.toPath());
        }
        System.out.println(checks + " launcher model/UI state checks passed");
    }
}
