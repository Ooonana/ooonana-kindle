// SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
// SPDX-License-Identifier: Apache-2.0
package org.ooonana.eink;

import android.content.Intent;
import android.service.quicksettings.Tile;
import android.service.quicksettings.TileService;

/** Launcher tile, not a toggle; never writes panel settings. */
public final class CenterTile extends TileService {
    @Override public void onStartListening() {
        super.onStartListening();
        Tile tile=getQsTile();
        if(tile!=null) { tile.setLabel("E Ink Center"); tile.setState(Tile.STATE_INACTIVE); tile.updateTile(); }
    }
    @Override public void onClick() {
        super.onClick();
        unlockAndRun(()->startActivityAndCollapse(new Intent(this,MainActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)));
    }
}
