package app.vdtun.android;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.net.VpnService;
import android.os.Build;

/** After the app updated itself: bring the VPN back if it was on when the update started. */
public class UpdateReceiver extends BroadcastReceiver {
    @Override
    public void onReceive(Context c, Intent i) {
        if (!Intent.ACTION_MY_PACKAGE_REPLACED.equals(i.getAction())) return;
        boolean resume = VdService.prefs(c).getBoolean("resume_after_update", false);
        VdService.prefs(c).edit().remove("resume_after_update").apply();
        if (!resume || VpnService.prepare(c) != null) return;   // the VPN permission is kept across updates
        Intent s = new Intent(c, VdService.class).setAction(VdService.START);
        if (Build.VERSION.SDK_INT >= 26) c.startForegroundService(s);
        else c.startService(s);
    }
}
