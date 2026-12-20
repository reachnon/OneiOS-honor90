package com.honor90.iosswitcher;

import android.service.quicksettings.Tile;
import android.service.quicksettings.TileService;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

public class SwitcherTileService extends TileService {
    private final ExecutorService bg = Executors.newSingleThreadExecutor();

    @Override
    public void onStartListening() {
        super.onStartListening();
        Tile tile = getQsTile();
        if (tile == null) {
            return;
        }
        tile.setLabel("Switch to iOS");
        tile.setState(Tile.STATE_INACTIVE);
        tile.updateTile();

        bg.execute(() -> {
            RootSwitchClient.Status st = RootSwitchClient.queryStatus(getApplicationContext());
            Tile t = getQsTile();
            if (t == null) {
                return;
            }
            if (st.rootOk && st.ikernelReady && st.runtimeReady) {
                t.setState(Tile.STATE_ACTIVE);
                t.setSubtitle(st.panelHz + " Hz · @" + st.renderScale + "x");
            } else {
                t.setState(Tile.STATE_UNAVAILABLE);
                t.setSubtitle(st.rootOk ? "Stage missing" : "Root needed");
            }
            t.updateTile();
        });
    }

    @Override
    public void onClick() {
        super.onClick();
        Tile tile = getQsTile();
        if (tile != null) {
            tile.setSubtitle("Switching…");
            tile.updateTile();
        }
        bg.execute(() -> RootSwitchClient.launchIos(getApplicationContext()));
    }

    @Override
    public void onDestroy() {
        bg.shutdownNow();
        super.onDestroy();
    }
}
