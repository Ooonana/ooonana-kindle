// SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
// SPDX-License-Identifier: Apache-2.0
package org.ooonana.launcher;

import java.util.*;
import static org.ooonana.launcher.LauncherModel.*;

public final class LauncherModelTest {
    private static int checks;
    private static void check(boolean condition, String message) {
        checks++; if (!condition) throw new AssertionError(message);
    }
    private static List<String> ids(String... values) { return Arrays.asList(values); }
    public static void main(String[] args) {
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
        System.out.println(checks + " launcher model/UI state checks passed");
    }
}
