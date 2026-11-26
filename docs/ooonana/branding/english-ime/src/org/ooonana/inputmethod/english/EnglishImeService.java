// SPDX-License-Identifier: Apache-2.0
package org.ooonana.inputmethod.english;

import android.graphics.Color;
import android.graphics.drawable.GradientDrawable;
import android.inputmethodservice.InputMethodService;
import android.text.InputType;
import android.view.KeyEvent;
import android.view.View;
import android.view.inputmethod.EditorInfo;
import android.view.inputmethod.InputConnection;
import android.view.inputmethod.InputMethodManager;
import android.widget.Button;
import android.widget.LinearLayout;

/** Offline, nonprivileged English input. No editor-text reading, learning or logging. */
public final class EnglishImeService extends InputMethodService {
    private LinearLayout root;
    private boolean shifted, symbols, more, numeric, phone, signed, decimal, dateTime;
    private int action;

    @Override public View onCreateInputView() {
        root=new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setBackgroundColor(Color.WHITE);
        render();
        return root;
    }
    @Override public void onStartInput(EditorInfo info, boolean restarting) {
        super.onStartInput(info,restarting);
        int type=info.inputType & InputType.TYPE_MASK_CLASS;
        phone=type==InputType.TYPE_CLASS_PHONE;
        dateTime=type==InputType.TYPE_CLASS_DATETIME;
        numeric=phone || type==InputType.TYPE_CLASS_NUMBER || dateTime;
        signed=type==InputType.TYPE_CLASS_NUMBER && (info.inputType & InputType.TYPE_NUMBER_FLAG_SIGNED)!=0;
        decimal=type==InputType.TYPE_CLASS_NUMBER && (info.inputType & InputType.TYPE_NUMBER_FLAG_DECIMAL)!=0;
        shifted=false; symbols=false; more=false;
        action=(info.imeOptions & EditorInfo.IME_FLAG_NO_ENTER_ACTION)!=0
                ? EditorInfo.IME_ACTION_NONE : info.imeOptions & EditorInfo.IME_MASK_ACTION;
    }
    @Override public void onStartInputView(EditorInfo info, boolean restarting) {
        super.onStartInputView(info,restarting);
        render();
    }
    @Override public boolean onEvaluateFullscreenMode() { return false; }

    private int dp(int n) { return Math.round(n*getResources().getDisplayMetrics().density); }
    private String label(String key) {
        switch (key) {
            case KeyLayout.SHIFT: return shifted?"ABC":"Shift";
            case KeyLayout.DELETE: return "Del";
            case KeyLayout.SPACE: return "Space";
            case KeyLayout.MORE: return more?"123":"More";
            case KeyLayout.SWITCH: return "IME";
            case KeyLayout.ENTER:
                switch(action) {
                    case EditorInfo.IME_ACTION_GO: return "Go";
                    case EditorInfo.IME_ACTION_SEARCH: return "Search";
                    case EditorInfo.IME_ACTION_SEND: return "Send";
                    case EditorInfo.IME_ACTION_NEXT: return "Next";
                    case EditorInfo.IME_ACTION_DONE: return "Done";
                    case EditorInfo.IME_ACTION_PREVIOUS: return "Prev";
                    default: return "Enter";
                }
            default: return key;
        }
    }
    private void render() {
        if(root==null) return;
        root.removeAllViews();
        String[][] rows=dateTime?KeyLayout.dateTime():numeric?KeyLayout.numeric(phone,signed,decimal)
                :symbols?KeyLayout.symbols(more):KeyLayout.letters(shifted);
        for(String[] keys:rows) {
            LinearLayout row=new LinearLayout(this);
            row.setOrientation(LinearLayout.HORIZONTAL);
            for(String key:keys) {
                Button button=new Button(this);
                button.setAllCaps(false);
                button.setText(label(key));
                button.setTextSize(key.length()>1?14:20);
                button.setTextColor(Color.BLACK);
                button.setMinWidth(0); button.setMinimumWidth(0);
                button.setMinHeight(0); button.setMinimumHeight(0);
                button.setPadding(0,0,0,0);
                GradientDrawable bg=new GradientDrawable();
                bg.setColor(Color.WHITE); bg.setStroke(dp(1),Color.BLACK);
                button.setBackground(bg);
                button.setStateListAnimator(null);
                button.setSoundEffectsEnabled(false);
                button.setHapticFeedbackEnabled(false);
                LinearLayout.LayoutParams lp=new LinearLayout.LayoutParams(
                        0,dp(52),KeyLayout.SPACE.equals(key)?3f:1f);
                lp.setMargins(dp(1),dp(1),dp(1),dp(1));
                row.addView(button,lp);
                button.setOnClickListener(v -> press(key));
            }
            root.addView(row,new LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.MATCH_PARENT,LinearLayout.LayoutParams.WRAP_CONTENT));
        }
    }
    private void press(String key) {
        switch(key) {
            case KeyLayout.SHIFT: shifted=!shifted; render(); return;
            case KeyLayout.SYMBOLS: symbols=true; more=false; render(); return;
            case KeyLayout.MORE: more=!more; render(); return;
            case KeyLayout.LETTERS: symbols=false; more=false; shifted=false; render(); return;
            case KeyLayout.SWITCH:
                InputMethodManager imm=(InputMethodManager)getSystemService(INPUT_METHOD_SERVICE);
                if(imm!=null) imm.showInputMethodPicker();
                return;
            default: break;
        }
        InputConnection ic=getCurrentInputConnection();
        if(ic==null) return;
        if(KeyLayout.DELETE.equals(key)) {
            // Standard editor action supports the editor's selected text and
            // Unicode deletion without reading its contents in the IME.
            sendDownUpKeyEvents(KeyEvent.KEYCODE_DEL);
        } else if(KeyLayout.ENTER.equals(key)) {
            if(!sendDefaultEditorAction(true)) sendDownUpKeyEvents(KeyEvent.KEYCODE_ENTER);
        } else {
            ic.commitText(KeyLayout.SPACE.equals(key)?" ":key,1);
            if(shifted && !symbols && !numeric) { shifted=false; render(); }
        }
    }
}
