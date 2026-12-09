package app.vdtun.android;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.PackageManager;
import android.content.pm.ServiceInfo;
import android.net.ConnectivityManager;
import android.net.LinkProperties;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.RouteInfo;
import android.net.VpnService;
import android.os.Build;
import android.os.Handler;
import android.os.Looper;
import android.os.ParcelFileDescriptor;
import android.os.SystemClock;
import android.telephony.TelephonyManager;
import android.util.Log;

import org.json.JSONObject;

import java.util.Locale;

import app.vdtun.vdtun.Vdtun;

/**
 * The VPN: starts the Go controller (our proxy + cores from nativeLibraryDir), then hands the TUN descriptor to
 * the Go network stack. The app leaves itself out of its own VPN, so the cores' sockets go to the real network.
 */
public class VdService extends VpnService {
    static final String START = "start", STOP = "stop", RESTART = "restart";
    static final String OFF = "off", STARTING = "starting", ON = "on";
    static volatile String state = OFF;
    static volatile String error = "";
    private static boolean inited;

    // Direct paths to Italy are faster but some providers break them. After the user turns them on (and after
    // each connect or network change with them on) we watch: if no direct path works within TRIAL_FAIL_S, or
    // connections keep freezing, or the network is flagged for freezing direct traffic, the option goes back off.
    static final String DIRECT_NONE = "", DIRECT_CHECKING = "checking", DIRECT_OK = "ok", DIRECT_AUTO_OFF = "auto_off";
    static volatile String directNote = DIRECT_NONE;
    private static final int TRIAL_FAIL_S = 35, TRIAL_OK_S = 60, TRIAL_MAX_FREEZES = 2;
    private static long trialStart;      // elapsedRealtime of the trial start, 0: no trial
    private static long trialFreezes;    // front freezes counter at the trial start
    private static boolean trialSawOK;
    private static String trialNet = "";
    private final Handler main = new Handler(Looper.getMainLooper());
    private final Runnable watchDirect = new Runnable() {
        @Override
        public void run() {
            checkDirect(VdService.this);
            if (ON.equals(state) || STARTING.equals(state)) main.postDelayed(this, 2000);
        }
    };

    /** The user flipped the option (from the screen). */
    static synchronized void setDirect(Context c, boolean on) {
        prefs(c).edit().putBoolean("allow_direct", on).apply();
        Vdtun.setAllowDirect(on);
        if (on && ON.equals(state)) beginTrial();
        else if (!on) {
            trialStart = 0;
            directNote = DIRECT_NONE;
        }
    }

    private static synchronized void beginTrial() {
        trialStart = SystemClock.elapsedRealtime();
        trialFreezes = -1;
        trialSawOK = false;
        directNote = DIRECT_CHECKING;
    }

    private static synchronized void checkDirect(Context c) {
        if (!ON.equals(state) || !prefs(c).getBoolean("allow_direct", false)) return;
        JSONObject s;
        try {
            s = new JSONObject(Vdtun.status());
        } catch (Exception e) {
            return;
        }
        if (!s.optBoolean("running")) return;
        String net = s.optString("net_id");
        if (!net.equals(trialNet)) {   // a new network: direct paths may behave differently here
            trialNet = net;
            beginTrial();
        }
        if (trialStart == 0) return;
        long el = (SystemClock.elapsedRealtime() - trialStart) / 1000;
        JSONObject fr = s.optJSONObject("front");
        long fz = fr == null ? 0 : fr.optLong("freezes_closed");
        if (trialFreezes < 0) trialFreezes = fz;
        int age = s.optInt("direct_ok_age_s", -1);
        if (age >= 0 && age <= el + 2) trialSawOK = true;
        boolean fail = s.optBoolean("threshold_network")
                || s.optInt("direct_paths") == 0
                || fz - trialFreezes >= TRIAL_MAX_FREEZES
                || (el >= TRIAL_FAIL_S && !trialSawOK);
        if (fail) {
            Log.w("VD-TUN", "direct paths turned off automatically after " + el + "s");
            prefs(c).edit().putBoolean("allow_direct", false).apply();
            Vdtun.setAllowDirect(false);
            trialStart = 0;
            directNote = DIRECT_AUTO_OFF;
        } else if (trialSawOK && el >= TRIAL_OK_S) {
            trialStart = 0;
            directNote = DIRECT_OK;
        }
    }

    private ConnectivityManager.NetworkCallback netCb;

    static synchronized void init(Context c) {
        if (inited) return;
        Vdtun.init(c.getFilesDir().getAbsolutePath(), c.getApplicationInfo().nativeLibraryDir);
        inited = true;
    }

    static SharedPreferences prefs(Context c) {
        return c.getSharedPreferences("vdtun", MODE_PRIVATE);
    }

    static String lang() {
        return "ru".equals(Locale.getDefault().getLanguage()) ? "ru" : "en";
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        String action = intent == null ? START : intent.getAction();
        if (STOP.equals(action)) {
            new Thread(this::shutdown).start();
            return START_NOT_STICKY;
        }
        foreground();
        if (RESTART.equals(action)) {
            new Thread(() -> { Vdtun.stop(); state = OFF; up(); }).start();
        } else if (OFF.equals(state)) {
            state = STARTING;
            new Thread(this::up).start();
        }
        return START_STICKY;
    }

    private void foreground() {
        NotificationManager nm = getSystemService(NotificationManager.class);
        Notification.Builder nb;
        if (Build.VERSION.SDK_INT >= 26) {
            nm.createNotificationChannel(new NotificationChannel("vpn", getString(R.string.notif_channel),
                    NotificationManager.IMPORTANCE_LOW));
            nb = new Notification.Builder(this, "vpn");
        } else {
            nb = new Notification.Builder(this);
        }
        PendingIntent open = PendingIntent.getActivity(this, 0, new Intent(this, MainActivity.class),
                PendingIntent.FLAG_IMMUTABLE);
        Notification n = nb.setSmallIcon(R.drawable.ic_stat).setContentTitle(getString(R.string.notif_on))
                .setContentIntent(open).setOngoing(true).build();
        if (Build.VERSION.SDK_INT >= 34) {
            startForeground(1, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE);
        } else {
            startForeground(1, n);
        }
    }

    private void up() {
        state = STARTING;
        error = "";
        init(this);
        Vdtun.setLang(lang());
        reportNow();
        watchNetwork();
        String e = Vdtun.start(prefs(this).getBoolean("allow_direct", false));
        if (!e.isEmpty()) {
            fail(e);
            return;
        }
        Builder b = new Builder().setSession("VD-TUN").setMtu(1500)
                .addAddress("172.19.0.1", 30).addRoute("0.0.0.0", 0).addDnsServer("172.19.0.2");
        try {
            // IPv6 goes into the tunnel too (and is refused there) instead of leaving around it
            b.addAddress("fd00:1919::1", 126).addRoute("::", 0);
        } catch (IllegalArgumentException ignored) {
        }
        try {
            b.addDisallowedApplication(getPackageName());
        } catch (PackageManager.NameNotFoundException ignored) {
        }
        if (Build.VERSION.SDK_INT >= 29) b.setMetered(false);
        ParcelFileDescriptor pfd = b.establish();
        if (pfd == null) {
            Vdtun.stop();
            fail("vpn");
            return;
        }
        String t = Vdtun.startTun(pfd.detachFd(), 1500);
        if (!t.isEmpty()) {
            Vdtun.stop();
            fail(t);
            return;
        }
        state = ON;
        trialNet = "";
        if (prefs(this).getBoolean("allow_direct", false)) beginTrial();
        main.removeCallbacks(watchDirect);
        main.post(watchDirect);
    }

    private void fail(String e) {
        Log.w("VD-TUN", "start failed: " + e);
        error = e;
        state = OFF;
        stopForeground(STOP_FOREGROUND_REMOVE);
        stopSelf();
    }

    private void shutdown() {
        Vdtun.stop();
        unwatch();
        state = OFF;
        stopForeground(STOP_FOREGROUND_REMOVE);
        stopSelf();
    }

    @Override
    public void onRevoke() {
        new Thread(this::shutdown).start();
    }

    @Override
    public void onDestroy() {
        if (!OFF.equals(state)) {
            Vdtun.stop();
            state = OFF;
        }
        unwatch();
        super.onDestroy();
    }

    // ---- network identity: learning is kept per network (Wi-Fi by its router, mobile by operator)

    private void watchNetwork() {
        if (netCb != null) return;
        ConnectivityManager cm = getSystemService(ConnectivityManager.class);
        netCb = new ConnectivityManager.NetworkCallback() {
            @Override
            public void onLinkPropertiesChanged(Network n, LinkProperties lp) {
                report(cm.getNetworkCapabilities(n), lp);
            }

            @Override
            public void onCapabilitiesChanged(Network n, NetworkCapabilities caps) {
                report(caps, cm.getLinkProperties(n));
            }
        };
        cm.registerDefaultNetworkCallback(netCb);
    }

    /** The callback reports asynchronously: tell the controller the network now, so it never starts as "unknown". */
    private void reportNow() {
        ConnectivityManager cm = getSystemService(ConnectivityManager.class);
        Network n = cm == null ? null : cm.getActiveNetwork();
        if (n != null) report(cm.getNetworkCapabilities(n), cm.getLinkProperties(n));
    }

    private void unwatch() {
        main.removeCallbacks(watchDirect);
        if (netCb == null) return;
        try {
            getSystemService(ConnectivityManager.class).unregisterNetworkCallback(netCb);
        } catch (IllegalArgumentException ignored) {
        }
        netCb = null;
    }

    private void report(NetworkCapabilities caps, LinkProperties lp) {
        if (caps == null) return;
        String id, label;
        if (caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)) {
            TelephonyManager tm = getSystemService(TelephonyManager.class);
            String op = tm == null ? "" : tm.getNetworkOperator();
            label = tm == null ? "mobile" : tm.getNetworkOperatorName();
            id = "cell|" + op;
            if (label == null || label.isEmpty()) label = "mobile " + op;
        } else {
            String gw = "", iface = lp == null ? "" : lp.getInterfaceName();
            if (lp != null) {
                for (RouteInfo r : lp.getRoutes()) {
                    if (r.isDefaultRoute() && r.getGateway() != null) gw = r.getGateway().getHostAddress();
                }
            }
            boolean wifi = caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI);
            label = wifi ? "Wi-Fi" : (iface == null ? "network" : iface);
            id = (wifi ? "wifi|" : "net|") + gw + "|" + (lp == null ? "" : lp.getDomains());
        }
        Vdtun.setNetwork(id, label);
    }
}
