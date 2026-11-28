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
    private ServiceBackend backend;
    private BrightnessTransaction global;
    private Button apply, restorePanel, discardPanel;
    private boolean busy;
    private final java.util.concurrent.ExecutorService worker=java.util.concurrent.Executors.newSingleThreadExecutor();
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
        backend=new ServiceBackend(this,()->refreshBackend()); global=GlobalBrightness.create(this);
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
        Button connect=button("Connect approved EPDC service",()->confirm("Connect EPDC service?","Connect for this app session only. No settings will be written automatically.",()->backend.connect()));
        connect.setEnabled(ServiceBackend.connectionAvailable());
        button("Owner authorization and recovery",()->{try{backend.openOwner(this);}catch(Exception e){status.setText("Owner interface unavailable.");}}).setEnabled(ServiceBackend.connectionAvailable());
        if(!ServiceBackend.connectionAvailable())text("Panel controls are locked in this build. Saved profiles do not change the display.",15);
        button("Disconnect EPDC service",()->{if(!busy)backend.disconnect();}).setEnabled(ServiceBackend.connectionAvailable());
        apply=button("Apply saved profile to panel",()->confirm("Apply saved profile?","Writes all 11 EPDC properties through the approved service; hardware response is unverified.",()->runBackend(0)));
        restorePanel=button("Restore pre-apply panel settings",()->confirm("Restore panel settings?","Requests original raw property values from the service recovery record.",()->runBackend(1)));
        discardPanel=button("Discard stale panel recovery record",()->confirm("Discard stale record?","No property writes. Only verified old-boot or different-candidate recovery data will be removed.",()->runBackend(2)));
        refreshBackend();
        if(saved.recovered) status.setText(backend.status()+"\nInvalid saved settings; defaults loaded.");
        text("Frontlight — Android brightness requests only. Actual Kindle light response is not verified.",16);
        SeekBar light=new SeekBar(this); light.setMax(100); light.setProgress(50); content.addView(light);
        button("Preview brightness in this window",()->{
            WindowManager.LayoutParams a=getWindow().getAttributes();
            a.screenBrightness=Math.max(1,light.getProgress())/100f; getWindow().setAttributes(a);
            status.setText(backend.status()+"\nWindow brightness requested; actual light not measured.");
        });
        button("Return brightness to system control",()->{restoreBrightness();status.setText(backend.status());});
        text("Global frontlight — manual system brightness only. Requires Android special access; change persists until restored.",16);
        button("Grant modify-system-settings access",()->{
            try { startActivity(new android.content.Intent(android.provider.Settings.ACTION_MANAGE_WRITE_SETTINGS,
                    android.net.Uri.parse("package:"+getPackageName()))); }
            catch(android.content.ActivityNotFoundException e) { status.setText("System settings authorization UI unavailable."); }
        });
        button("Set global brightness",()->confirm("Change system brightness?","Stores one recovery record; restore before another change. The Android setting is read back, not physical light output.",()->brightnessAction(0,Math.max(1,Math.round(light.getProgress()*255f/100f)))));
        button("Restore previous global brightness",()->brightnessAction(1,0));
        button("Discard brightness recovery record",()->confirm("Discard recovery record?","Does not change the current brightness. The previous value will no longer be recoverable here.",()->brightnessAction(2,0)));
        text("Per-app desired profiles — manual selection only; no foreground monitoring or automatic apply.",16);
        EditText app=new EditText(this); app.setSingleLine(true); app.setHint("Package name, e.g. info.plateaukao.einkbro"); content.addView(app);
        button("Assign saved profile to package",()->appAction(app,0));
        button("Load package profile locally",()->appAction(app,1));
        button("Remove package assignment",()->appAction(app,2));
        text("Manual full refresh and automatic per-app switching remain unavailable pending authorized foreground/compositor integration.",15);
        populate();
    }
    private void refreshBackend() {
        if(apply!=null) apply.setEnabled(!busy&&backend.canApply());
        if(restorePanel!=null) restorePanel.setEnabled(!busy&&backend.canRestore());
        if(discardPanel!=null)discardPanel.setEnabled(!busy&&backend.canDiscard());
        if(status!=null) status.setText(backend.status()+(global.pending()?"\nGlobal brightness recovery record exists.":""));
    }
    private void confirm(String title,String message,Runnable action) {
        new android.app.AlertDialog.Builder(this).setTitle(title).setMessage(message).setNegativeButton("Cancel",null)
            .setPositiveButton("Confirm",(d,w)->action.run()).show();
    }
    private void runBackend(int op) {
        if(busy||!(op==0?backend.canApply():op==1?backend.canRestore():backend.canDiscard())) return;
        final Policy requested=current;
        busy=true; refreshBackend();
        worker.execute(()->{
            String result;
            try {
                if(op==0)backend.apply(requested);else if(op==1)backend.restore();else backend.discardStale();
                result=op==2?"Stale recovery record discarded; no property writes.":op==1?"Original property values read back; hardware response not verified.":"Requested property values read back; display adoption and hardware response not verified.";
            } catch(Exception e) { result="EPDC request failed: "+e.getMessage(); }
            final String message=result;
            runOnUiThread(()->{ if(!isDestroyed()){busy=false;refreshBackend();status.setText(message);} });
        });
    }
    private void brightnessAction(int action,int target) {
        try {
            if(action==0){restoreBrightness();global.apply(target);status.setText("System brightness setting read back; physical light unverified.");}
            else if(action==1){restoreBrightness();global.restore();status.setText("Previous system brightness setting read back.");}
            else {global.discard();status.setText("Recovery record discarded; brightness unchanged.");}
        } catch(Exception e){status.setText("Brightness request failed: "+e.getMessage());}
    }
    private void appAction(EditText app,int action) {
        try {
            String name=StateCodec.packageKey(app.getText().toString());
            if(action==0){if(!store.saveApp(name,profile,current)) throw new IllegalStateException("Save failed");status.setText("Package profile saved locally.");}
            else if(action==1){StateCodec.State v=store.loadApp(name);if(v==null)throw new IllegalStateException("No assignment");persist(v.profile,v.policy);}
            else {if(!store.removeApp(name))throw new IllegalStateException("Remove failed");status.setText("Package assignment removed.");}
        } catch(Exception e){status.setText("Package profile request failed: "+e.getMessage());}
    }
    @Override protected void onActivityResult(int request,int result,android.content.Intent data){super.onActivityResult(request,result,data);if(request==72&&!busy)backend.refresh();}
    @Override protected void onDestroy(){backend.destroy();worker.shutdown();super.onDestroy();}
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
