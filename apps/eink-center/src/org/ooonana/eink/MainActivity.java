// SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
// SPDX-License-Identifier: Apache-2.0
package org.ooonana.eink;

import android.app.Activity;
import android.os.Bundle;
import android.graphics.Color;
import android.text.InputType;
import android.view.View;
import android.view.WindowManager;
import android.widget.*;
import java.util.EnumMap;

public final class MainActivity extends Activity {
    private final DisplayBackend backend=new DisplayBackend.Unsupported();
    private final EnumMap<Policy.Field,View> inputs=new EnumMap<>(Policy.Field.class);
    private PolicyStore store;
    private Policy.Profile profile;
    private Policy current;
    private LinearLayout content;
    private TextView status, selected;
    private boolean updating;
    private int dp(int n) { return (int)(n*getResources().getDisplayMetrics().density+0.5f); }
    private TextView text(String s,int size) {
        TextView v=new TextView(this); v.setText(s); v.setTextSize(size); v.setTextColor(Color.BLACK);
        v.setPadding(0,dp(5),0,dp(5)); content.addView(v); return v;
    }
    private Button button(String s,Runnable action) {
        Button b=new Button(this); b.setText(s); b.setAllCaps(false); b.setOnClickListener(v->action.run()); content.addView(b); return b;
    }
    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        store=new PolicyStore(this); PolicyStore.State saved=store.load(); profile=saved.profile; current=saved.policy;
        ScrollView scroll=new ScrollView(this); scroll.setBackgroundColor(Color.WHITE);
        content=new LinearLayout(this); content.setOrientation(LinearLayout.VERTICAL);
        content.setPadding(dp(16),dp(12),dp(16),dp(20)); scroll.addView(content); setContentView(scroll);
        text("Ooonana E Ink Center",25);
        status=text(backend.status()+(saved.recovered?"\nInvalid saved settings; defaults loaded.":""),15);
        selected=text("",18);
        button("Quality",()->choose(Policy.Profile.QUALITY));
        button("Balanced (upstream defaults)",()->choose(Policy.Profile.BALANCED));
        button("Fast",()->choose(Policy.Profile.FAST));
        text("Custom settings — proposed, not active on panel",18);
        for(Policy.Field f:Policy.Field.values()) {
            if(f.isToggle()) {
                CheckBox box=new CheckBox(this); box.setText(f==Policy.Field.EXACT?"GC16 page waveform (off = GL16)":f.label);
                box.setOnCheckedChangeListener((v,b)->{if(!updating) selected.setText("Editing custom settings");});
                content.addView(box); inputs.put(f,box);
            } else {
                text(f.label+" ["+f.min+"–"+f.max+"]",15);
                EditText edit=new EditText(this); edit.setSingleLine(true); edit.setInputType(InputType.TYPE_CLASS_NUMBER);
                edit.setContentDescription(f.label); content.addView(edit); inputs.put(f,edit);
                edit.addTextChangedListener(new android.text.TextWatcher() {
                    public void beforeTextChanged(CharSequence s,int start,int count,int after) {}
                    public void onTextChanged(CharSequence s,int start,int before,int count) {if(!updating) selected.setText("Editing custom settings");}
                    public void afterTextChanged(android.text.Editable e) {}
                });
            }
        }
        button("Save custom profile locally",()->saveCustom());
        button("Restore upstream defaults locally",()->choose(Policy.Profile.BALANCED));
        Button apply=button("Apply to panel (unavailable)",()->{}); apply.setEnabled(backend.canApply());
        text("Frontlight — activity-only Android brightness request; hardware response unverified. No global setting is changed.",16);
        SeekBar light=new SeekBar(this); light.setMax(100); light.setProgress(50); content.addView(light);
        button("Preview brightness in this window",()->{
            WindowManager.LayoutParams a=getWindow().getAttributes();
            a.screenBrightness=light.getProgress()/100f; getWindow().setAttributes(a);
            status.setText(backend.status()+"\nWindow brightness requested; actual light not measured.");
        });
        button("Return brightness to system control",()->{restoreBrightness();status.setText(backend.status());});
        text("Manual full refresh, per-app profiles, automatic scroll override: unavailable pending compositor/service review.",15);
        populate();
    }
    private void restoreBrightness() {
        WindowManager.LayoutParams a=getWindow().getAttributes();
        a.screenBrightness=WindowManager.LayoutParams.BRIGHTNESS_OVERRIDE_NONE; getWindow().setAttributes(a);
    }
    @Override protected void onStop(){ restoreBrightness(); super.onStop(); }
    private void populate() {
        updating=true;
        for(Policy.Field f:Policy.Field.values()) {
            View v=inputs.get(f);
            if(v instanceof CheckBox) ((CheckBox)v).setChecked(current.get(f)==1);
            else { ((EditText)v).setError(null); ((EditText)v).setText(Integer.toString(current.get(f))); }
        }
        selected.setText("Desired profile: "+profile.name()); updating=false;
    }
    private void choose(Policy.Profile p) { persist(p,Policy.preset(p)); }
    private void saveCustom() {
        int[] values=new int[Policy.Field.values().length];
        for(Policy.Field f:Policy.Field.values()) {
            View v=inputs.get(f);
            if(v instanceof CheckBox) values[f.ordinal()]=((CheckBox)v).isChecked()?1:0;
            else {
                EditText e=(EditText)v;
                try {
                    String s=e.getText().toString();
                    if(!s.matches("0|[1-9][0-9]{0,3}")) throw new IllegalArgumentException();
                    int n=Integer.parseInt(s); f.wire(n); values[f.ordinal()]=n;
                } catch(IllegalArgumentException ex) { e.setError("Enter "+f.min+"–"+f.max); return; }
            }
        }
        persist(Policy.Profile.CUSTOM,new Policy(values));
    }
    private void persist(Policy.Profile p,Policy v) {
        if(!store.save(p,v)) {status.setText("Local save failed. "+backend.status()); return;}
        profile=p; current=v; populate(); status.setText("Saved locally. "+backend.status());
    }
}
