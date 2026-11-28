// SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
// SPDX-License-Identifier: Apache-2.0
package org.ooonana.launcher;

import android.app.Activity;
import android.content.*;
import android.content.pm.*;
import android.database.Cursor;
import android.graphics.*;
import android.graphics.drawable.*;
import android.net.Uri;
import android.os.Bundle;
import android.provider.OpenableColumns;
import android.provider.Settings;
import android.text.*;
import android.view.*;
import android.view.inputmethod.InputMethodManager;
import android.widget.*;
import org.json.*;
import java.util.*;
import static org.ooonana.launcher.LauncherModel.*;

public final class HomeActivity extends Activity {
    private static final String CENTER = "org.ooonana.eink";
    private static final int PICK_BOOK = 101;
    private SharedPreferences prefs;
    private State state = new State(Screen.HOME, "", 0);
    private List<App> apps = new ArrayList<>();
    private LinearLayout root, results;
    private int ink, paper, background, textSize, iconSize, columns;
    private String font;
    private int dp(int value) { return Math.round(value * getResources().getDisplayMetrics().density); }

    @Override public void onCreate(Bundle saved) {
        super.onCreate(saved);
        prefs = getSharedPreferences("launcher", MODE_PRIVATE);
        if (saved != null) {
            try { state = new State(Screen.valueOf(saved.getString("screen", "HOME")),
                    saved.getString("query", ""), saved.getInt("page")); }
            catch (IllegalArgumentException ignored) { state = state.go(Screen.HOME); }
        }
    }
    @Override protected void onResume() {
        super.onResume();
        refreshApps();
        render();
    }
    @Override protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        setIntent(intent);
        if (intent.hasCategory(Intent.CATEGORY_HOME)) {
            state = state.go(Screen.HOME);
            render();
        }
    }
    @Override protected void onSaveInstanceState(Bundle out) {
        out.putString("screen", state.screen.name());
        out.putString("query", state.query);
        out.putInt("page", state.page);
        super.onSaveInstanceState(out);
    }
    @Override public void onBackPressed() {
        if (state.screen != Screen.HOME) go(Screen.HOME);
        else if (!getIntent().hasCategory(Intent.CATEGORY_HOME)) super.onBackPressed();
    }
    private void refreshApps() {
        List<App> list = new ArrayList<>();
        Intent query = new Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER);
        for (ResolveInfo ri : getPackageManager().queryIntentActivities(query, 0)) {
            ActivityInfo ai = ri.activityInfo;
            if (ai == null || !ai.exported || !ai.enabled || getPackageName().equals(ai.packageName)) continue;
            ComponentName cn = new ComponentName(ai.packageName, ai.name);
            CharSequence label = ri.loadLabel(getPackageManager());
            list.add(new App(cn.flattenToString(), label == null ? ai.packageName : label.toString()));
        }
        apps = search(list, "");
    }
    private List<String> read(String key) {
        List<String> result = new ArrayList<>();
        try {
            JSONArray a = new JSONArray(prefs.getString(key, "[]"));
            int cap = key.equals("favorites") ? MAX_FAVORITES : key.equals("books") ? MAX_BOOKS : MAX_RECENT;
            for (int i = 0; i < Math.min(a.length(), cap); i++) {
                String value = a.optString(i, "");
                if (!value.isEmpty() && !result.contains(value)) result.add(value);
            }
        } catch (JSONException ignored) { }
        return result;
    }
    private void write(String key, List<String> list) {
        prefs.edit().putString(key, new JSONArray(list).toString()).apply();
    }
    private void go(Screen screen) {
        View focused = getCurrentFocus();
        if (focused != null) ((InputMethodManager)getSystemService(INPUT_METHOD_SERVICE))
                .hideSoftInputFromWindow(focused.getWindowToken(), 0);
        state = state.go(screen);
        render();
    }
    private GradientDrawable border(int fill) {
        GradientDrawable d = new GradientDrawable();
        d.setColor(fill); d.setStroke(dp(1), ink); return d;
    }
    private TextView text(String value, int size) {
        TextView v = new TextView(this);
        v.setText(value); v.setTextColor(ink); v.setTextSize(size);
        v.setTypeface(Typeface.create(font, Typeface.NORMAL));
        v.setPadding(dp(8), dp(6), dp(8), dp(6));
        return v;
    }
    private LinearLayout vertical() {
        LinearLayout v = new LinearLayout(this); v.setOrientation(LinearLayout.VERTICAL); return v;
    }
    private TextView button(String label, Runnable click) {
        android.widget.Button v = new android.widget.Button(this);
        v.setAllCaps(false); v.setText(label); v.setTextColor(ink); v.setTextSize(textSize);
        v.setTypeface(Typeface.create(font, Typeface.NORMAL)); v.setMinHeight(dp(48));
        v.setPadding(dp(8), dp(6), dp(8), dp(6));
        v.setBackground(border(paper)); v.setOnClickListener(w -> click.run());
        return v;
    }
    private void add(LinearLayout parent, View child) {
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(-1, -2);
        lp.bottomMargin = dp(6); parent.addView(child, lp);
    }
    private void heading(String label) { add(root, text(label, textSize + 4)); }
    private void render() {
        if (prefs == null) return;
        boolean dark = prefs.getBoolean("dark", false);
        ink = dark ? Color.WHITE : Color.BLACK;
        paper = dark ? Color.BLACK : Color.WHITE;
        int shade = prefs.getInt("background", 0);
        background = shade == 1 ? (dark ? 0xff222222 : 0xffeeeeee) : paper;
        font = prefs.getBoolean("serif", false) ? "serif" : "sans-serif";
        textSize = textSize(prefs.getInt("text", 20));
        iconSize = iconSize(prefs.getInt("icon", 40));
        int width = getResources().getConfiguration().screenWidthDp;
        columns = Math.min(columns(prefs.getInt("columns", 2)), Math.max(1, width / 130));
        ScrollView scroll = new ScrollView(this);
        scroll.setFillViewport(true); scroll.setBackgroundColor(background);
        root = vertical(); root.setPadding(dp(12), dp(8), dp(12), dp(8));
        root.setFocusableInTouchMode(true);
        scroll.addView(root); setContentView(scroll); root.requestFocus();
        heading(state.screen == Screen.HOME ? "Ooonana" : state.screen == Screen.APPS ? "All apps" :
                state.screen == Screen.FAVORITES ? "Favorites" : state.screen == Screen.BOOKS ? "Recent books" : "Launcher settings");
        if (state.screen != Screen.HOME) add(root, button("Home", () -> go(Screen.HOME)));
        switch (state.screen) {
            case HOME: home(); break;
            case APPS: case FAVORITES: drawer(); break;
            case BOOKS: books(); break;
            case SETTINGS: settings(); break;
        }
    }
    private void home() {
        add(root, button("All apps", () -> go(Screen.APPS)));
        add(root, button("Recent books", () -> go(Screen.BOOKS)));
        add(root, button("E Ink Center", () -> openPackage(CENTER)));
        add(root, button("Settings & shortcuts", () -> go(Screen.SETTINGS)));
        heading("Favorites");
        List<App> favorites = available(apps, read("favorites"));
        if (favorites.isEmpty()) add(root, text("Long-press an app in All apps to add a favorite.", textSize));
        // First eight on Home; all favorites accessible via the drawer's filter.
        appRows(root, page(favorites, 0), true);
        if (favorites.size() > PAGE_SIZE) add(root, button("All favorites", () -> go(Screen.FAVORITES)));
        heading("Recently opened here");
        List<App> recent = available(apps, read("recent"));
        if (recent.isEmpty()) add(root, text("Apps opened from this launcher appear here.", textSize));
        appRows(root, recent, false);
    }
    private void drawer() {
        EditText searchBox = new EditText(this);
        searchBox.setSingleLine(true); searchBox.setTextColor(ink); searchBox.setHintTextColor(ink);
        searchBox.setTextSize(textSize); searchBox.setHint("Search apps"); searchBox.setText(state.query);
        searchBox.setBackground(border(paper)); searchBox.setPadding(dp(10), dp(8), dp(10), dp(8));
        searchBox.setMinHeight(dp(48)); add(root, searchBox);
        add(root, button("Clear search", () -> searchBox.setText("")));
        results = vertical(); add(root, results); drawResults();
        searchBox.addTextChangedListener(new TextWatcher() {
            public void beforeTextChanged(CharSequence s, int start, int count, int after) {}
            public void onTextChanged(CharSequence s, int start, int before, int count) {
                state = state.search(s.toString()); drawResults();
            }
            public void afterTextChanged(Editable e) {}
        });
    }
    private void drawResults() {
        results.removeAllViews();
        List<App> filtered = search(state.screen == Screen.FAVORITES ? available(apps, read("favorites")) : apps, state.query);
        state = state.page(clamp(state.page, 0, pages(filtered.size()) - 1));
        if (filtered.isEmpty()) add(results, text("No matching applications.", textSize));
        appRows(results, page(filtered, state.page), true);
        if (pages(filtered.size()) > 1) {
            add(results, text("Page " + (state.page + 1) + " / " + pages(filtered.size()), textSize));
            if (state.page > 0) add(results, button("Previous", () -> { state = state.page(state.page - 1); drawResults(); }));
            if (state.page + 1 < pages(filtered.size())) add(results, button("Next", () -> { state = state.page(state.page + 1); drawResults(); }));
        }
    }
    private void appRows(LinearLayout parent, List<App> entries, boolean pin) {
        LinearLayout row = null;
        Set<String> favoriteIds = new HashSet<>(read("favorites"));
        for (int i = 0; i < entries.size(); i++) {
            App app = entries.get(i);
            if (i % columns == 0) {
                row = new LinearLayout(this); row.setOrientation(LinearLayout.HORIZONTAL); add(parent, row);
            }
            TextView tile = button((favoriteIds.contains(app.id) ? "\u2605 " : "") + app.label, () -> launch(app));
            tile.setMaxLines(3);
            tile.setEllipsize(android.text.TextUtils.TruncateAt.END);
            try {
                Drawable icon = getPackageManager().getActivityIcon(ComponentName.unflattenFromString(app.id)).mutate();
                ColorMatrix m = new ColorMatrix(); m.setSaturation(0);
                icon.setColorFilter(new ColorMatrixColorFilter(m));
                icon.setBounds(0, 0, dp(iconSize), dp(iconSize));
                tile.setCompoundDrawables(null, icon, null, null);
            } catch (PackageManager.NameNotFoundException | RuntimeException ignored) { }
            if (pin) tile.setOnLongClickListener(v -> {
                List<String> previous = read("favorites");
                List<String> next = favorite(previous, app.id);
                write("favorites", next);
                if (previous.equals(next)) toast("Favorites full; remove one first.");
                if (state.screen == Screen.APPS || state.screen == Screen.FAVORITES) drawResults(); else render();
                return true;
            });
            LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(0, -2, 1);
            lp.rightMargin = dp(4); row.addView(tile, lp);
        }
    }
    private void launch(App app) {
        ComponentName component = ComponentName.unflattenFromString(app.id);
        if (component == null) return;
        Intent i = new Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER)
                .setComponent(component).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_RESET_TASK_IF_NEEDED);
        if (open(i)) write("recent", touch(read("recent"), app.id, MAX_RECENT));
    }
    private boolean open(Intent i) {
        try {
            startActivity(i);
            return true;
        } catch (ActivityNotFoundException | SecurityException ex) {
            toast("Not available on this system.");
            return false;
        }
    }
    private void openPackage(String pkg) {
        Intent i = getPackageManager().getLaunchIntentForPackage(pkg);
        if (i == null) toast("Application not installed."); else open(i);
    }
    private void toast(String s) { Toast.makeText(this, s, Toast.LENGTH_SHORT).show(); }
    private void change(String key, int value) { prefs.edit().putInt(key, value).apply(); render(); }
    private void toggle(String key) { prefs.edit().putBoolean(key, !prefs.getBoolean(key, false)).apply(); render(); }
    private void settings() {
        add(root, button("Layout: " + columns(prefs.getInt("columns", 2)) + " columns", () -> change("columns", columns(prefs.getInt("columns", 2)) % 3 + 1)));
        add(root, button("Text size: " + textSize + " sp", () -> change("text", textSize >= 28 ? 16 : textSize + 2)));
        add(root, button("Icon size: " + iconSize + " dp", () -> change("icon", iconSize >= 64 ? 32 : iconSize + 8)));
        add(root, button("Theme: " + (prefs.getBoolean("dark", false) ? "Dark" : "Light"), () -> toggle("dark")));
        add(root, button("Static background: " + (prefs.getInt("background", 0) == 1 ? "Gray" : "Plain"), () -> change("background", prefs.getInt("background", 0) == 1 ? 0 : 1)));
        add(root, button("Font: " + font, () -> toggle("serif")));
        add(root, button("Android settings", () -> open(new Intent(Settings.ACTION_SETTINGS))));
        add(root, button("Wi-Fi settings", () -> open(new Intent(Settings.ACTION_WIFI_SETTINGS))));
        add(root, button("Home app / return to original", () -> open(new Intent(Settings.ACTION_HOME_SETTINGS))));
        add(root, button("Files", () -> openPackage("com.android.documentsui")));
        add(root, button("Clear recent apps", () -> { write("recent", Collections.emptyList()); toast("Cleared."); }));
        add(root, button("Clear recent books", this::clearBooks));
        add(root, text("Home app selection uses Android settings. The original launcher is not changed.", textSize));
    }
    private void books() {
        add(root, button("Open a book from Files", this::pickBook));
        List<String> ids = read("books");
        if (ids.isEmpty()) add(root, text("Books you select and open here will appear here.", textSize));
        for (String id : ids) {
            Uri uri = Uri.parse(id);
            add(root, button(prefs.getString("title:" + id, "Book"), () -> openBook(uri, false)));
            add(root, button("Remove from recent books", () -> {
                List<String> next = read("books"); next.remove(id); write("books", next); forgetBook(id); render();
            }));
        }
    }
    private void pickBook() {
        Intent i = new Intent(Intent.ACTION_OPEN_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE)
                .setType("*/*").putExtra(Intent.EXTRA_MIME_TYPES,
                        new String[]{"application/pdf", "application/epub+zip", "text/plain",
                                "application/x-mobipocket-ebook", "application/vnd.amazon.ebook"})
                .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION | Intent.FLAG_GRANT_PERSISTABLE_URI_PERMISSION);
        try { startActivityForResult(i, PICK_BOOK); }
        catch (ActivityNotFoundException | SecurityException ex) { toast("Document picker not available."); }
    }
    @Override protected void onActivityResult(int code, int result, Intent data) {
        super.onActivityResult(code, result, data);
        if (code != PICK_BOOK || result != RESULT_OK || data == null || data.getData() == null) return;
        Uri uri = data.getData();
        if (!"content".equals(uri.getScheme())) { toast("Unsupported document."); return; }
        boolean retained = false;
        if ((data.getFlags() & Intent.FLAG_GRANT_READ_URI_PERMISSION) != 0) {
            try { getContentResolver().takePersistableUriPermission(uri, Intent.FLAG_GRANT_READ_URI_PERMISSION); retained = true; }
            catch (SecurityException ignored) { }
        }
        openBook(uri, retained);
        if (retained && !read("books").contains(uri.toString())) forgetBook(uri.toString());
    }
    private boolean hasReadGrant(Uri uri) {
        for (UriPermission p : getContentResolver().getPersistedUriPermissions())
            if (p.isReadPermission() && p.getUri().equals(uri)) return true;
        return false;
    }
    private String title(Uri uri) {
        try (Cursor c = getContentResolver().query(uri, new String[]{OpenableColumns.DISPLAY_NAME}, null, null, null)) {
            if (c != null && c.moveToFirst() && !c.isNull(0)) {
                String s = c.getString(0);
                return s.substring(0, Math.min(160, s.length()));
            }
        } catch (RuntimeException ignored) { }
        return "Book";
    }
    private void openBook(Uri uri, boolean newlyRetained) {
        String id = uri.toString();
        if (!"content".equals(uri.getScheme())) return;
        if (!newlyRetained && read("books").contains(id) && !hasReadGrant(uri)) {
            toast("Access expired. Select the book again."); return;
        }
        String type;
        try { type = getContentResolver().getType(uri); }
        catch (RuntimeException ex) { toast("Book unavailable."); return; }
        Intent view = new Intent(Intent.ACTION_VIEW).setDataAndType(uri, type == null ? "application/octet-stream" : type)
                .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
        if (open(view) && hasReadGrant(uri)) {
            List<String> old = read("books"), next = touch(old, id, MAX_BOOKS);
            prefs.edit().putString("title:" + id, title(uri)).apply();
            write("books", next);
            for (String item : old) if (!next.contains(item)) forgetBook(item);
        }
    }
    private void forgetBook(String id) {
        try { getContentResolver().releasePersistableUriPermission(Uri.parse(id), Intent.FLAG_GRANT_READ_URI_PERMISSION); }
        catch (SecurityException | IllegalArgumentException ignored) { }
        prefs.edit().remove("title:" + id).apply();
    }
    private void clearBooks() {
        List<String> old = read("books"); write("books", Collections.emptyList());
        for (String item : old) forgetBook(item);
        toast("Recent books cleared.");
    }
}
