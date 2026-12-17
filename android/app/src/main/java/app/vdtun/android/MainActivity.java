package app.vdtun.android;

import android.Manifest;
import android.animation.ObjectAnimator;
import android.animation.ValueAnimator;
import android.app.Activity;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.app.PendingIntent;
import android.content.Intent;
import android.content.pm.PackageInstaller;
import android.content.res.ColorStateList;
import android.content.res.Configuration;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.graphics.drawable.RippleDrawable;
import android.net.Uri;
import android.net.VpnService;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.os.SystemClock;
import android.provider.Settings;
import android.text.TextUtils;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.view.Window;
import android.view.WindowInsets;
import android.view.WindowInsetsController;
import android.widget.FrameLayout;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.Switch;
import android.widget.TextView;
import android.widget.Toast;

import org.json.JSONObject;

import java.io.File;
import java.io.FileInputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.util.Locale;

import app.vdtun.vdtun.Vdtun;

/**
 * One screen, top to bottom: title and profile, the round connect button with the state under it, traffic
 * (speed and totals), the administrator's message, the direct-paths option, profile actions.
 */
public class MainActivity extends Activity {
    // palette: light / dark picked at start from the system theme
    private int bg, card, ink, sub, line, idle, idleIcon;
    private static final int GREEN = 0xFF16A34A, GREEN_SOFT = 0x3316A34A, AMBER = 0xFFF59E0B, AMBER_SOFT = 0x33F59E0B,
            ORANGE = 0xFFE65100, RED = 0xFFDC2626;

    private float dp;
    private TextView profName, state, detail, timer, boost, downSpeed, downTotal, upSpeed, upTotal, note, directNote;
    private View ring, knob, trafficCard;
    private ImageView power;
    private Switch direct;
    private TextView paste, update;
    private ObjectAnimator pulse;
    private boolean syncingSwitch;
    private String shown = "";   // which look the button has now: off / starting / on

    // speed from the difference of the totals between two refreshes
    private long lastUp = -1, lastDown = -1, lastAt;
    private double upRate, downRate;

    // app update: the newer version on the profile's server ("" none), checked at most every 6 hours
    private static final String INSTALL_STATUS = "app.vdtun.INSTALL_STATUS";
    private static volatile String updVersion = "";
    private static volatile long updCheckedAt;
    private static volatile boolean updBusy;
    private static volatile String updState = "";   // "", downloading, installing, or the error to show
    private LinearLayout updCard;
    private TextView updText, updBtn;

    private final Handler ui = new Handler(Looper.getMainLooper());
    private final Runnable tick = new Runnable() {
        @Override
        public void run() {
            refresh();
            ui.postDelayed(this, 1000);
        }
    };

    @Override
    protected void onCreate(Bundle b) {
        requestWindowFeature(Window.FEATURE_NO_TITLE);
        super.onCreate(b);
        VdService.init(this);
        Vdtun.setLang(VdService.lang());
        dp = getResources().getDisplayMetrics().density;
        boolean dark = (getResources().getConfiguration().uiMode & Configuration.UI_MODE_NIGHT_MASK)
                == Configuration.UI_MODE_NIGHT_YES;
        bg = dark ? 0xFF0F1115 : 0xFFF3F5F9;
        card = dark ? 0xFF1A1D23 : 0xFFFFFFFF;
        ink = dark ? 0xFFF3F4F6 : 0xFF111827;
        sub = dark ? 0xFF9CA3AF : 0xFF6B7280;
        line = dark ? 0xFF2A2E36 : 0xFFE5E7EB;
        idle = dark ? 0xFF2A2E36 : 0xFFE4E7EC;
        idleIcon = dark ? 0xFF9CA3AF : 0xFF6B7280;
        setContentView(build());
        systemBars(dark);
        if (Build.VERSION.SDK_INT >= 33) requestPermissions(new String[]{Manifest.permission.POST_NOTIFICATIONS}, 2);
        handle(getIntent());
    }

    // ---------------------------------------------------------------- layout

    private View build() {
        int pad = px(20);
        LinearLayout col = new LinearLayout(this);
        col.setOrientation(LinearLayout.VERTICAL);
        col.setPadding(pad, px(12), pad, px(24));

        // header: name of the app, profile on the right
        LinearLayout header = row();
        header.setPadding(0, px(8), 0, px(8));
        TextView title = text(24, ink, true);
        title.setText(R.string.app);
        title.setLetterSpacing(0.02f);
        header.addView(title, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1));
        profName = text(13, sub, false);
        profName.setBackground(round(line, px(14)));
        profName.setPadding(px(12), px(6), px(12), px(6));
        profName.setMaxLines(1);
        profName.setEllipsize(TextUtils.TruncateAt.END);
        profName.setMaxWidth(px(170));
        header.addView(profName);
        col.addView(header);

        // a newer version of the app: a card with the button, under the header
        updCard = new LinearLayout(this);
        updCard.setOrientation(LinearLayout.VERTICAL);
        GradientDrawable ug = round(card, px(18));
        ug.setStroke(px(2), 0xFF2563EB);
        updCard.setBackground(ug);
        updCard.setPadding(px(18), px(14), px(18), px(14));
        updText = text(15, ink, true);
        updCard.addView(updText);
        updBtn = action(getString(R.string.upd_button));
        updBtn.setTextColor(Color.WHITE);
        updBtn.setBackground(new RippleDrawable(ColorStateList.valueOf(0x33FFFFFF), round(0xFF2563EB, px(14)), null));
        LinearLayout.LayoutParams ubl = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, px(46));
        ubl.topMargin = px(10);
        updCard.addView(updBtn, ubl);
        updBtn.setOnClickListener(v -> startUpdate());
        updCard.setVisibility(View.GONE);
        col.addView(updCard, matchWrap(px(6)));

        // the round button: a soft ring around a solid circle with the power sign
        FrameLayout btn = new FrameLayout(this);
        // a little smaller on narrow phones, so the whole screen fits without scrolling
        int ringSize = Math.min(px(216), Math.round(getResources().getDisplayMetrics().widthPixels * 0.52f));
        int knobSize = Math.round(ringSize * 0.76f);
        ring = new View(this);
        ring.setBackground(oval(idle));
        ring.setAlpha(0.45f);
        btn.addView(ring, new FrameLayout.LayoutParams(ringSize, ringSize, Gravity.CENTER));
        knob = new View(this);
        knob.setBackground(new RippleDrawable(ColorStateList.valueOf(0x33FFFFFF), oval(idle), oval(Color.WHITE)));
        knob.setElevation(px(6));
        knob.setClickable(true);
        knob.setFocusable(true);
        knob.setOnClickListener(v -> onToggle());
        btn.addView(knob, new FrameLayout.LayoutParams(knobSize, knobSize, Gravity.CENTER));
        power = new ImageView(this);
        power.setImageResource(R.drawable.ic_power);
        power.setElevation(px(7));
        power.setImageTintList(ColorStateList.valueOf(idleIcon));
        btn.addView(power, new FrameLayout.LayoutParams(px(64), px(64), Gravity.CENTER));
        LinearLayout.LayoutParams bl = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT,
                ringSize + px(16));
        bl.topMargin = px(4);
        col.addView(btn, bl);

        state = text(22, ink, true);
        state.setGravity(Gravity.CENTER);
        col.addView(state, matchWrap(px(8)));
        detail = text(14, sub, false);
        detail.setGravity(Gravity.CENTER);
        col.addView(detail, matchWrap(px(2)));
        // straight to Italy: an extra green light under the state
        boost = text(14, GREEN, true);
        boost.setText(R.string.boost_on);
        boost.setGravity(Gravity.CENTER);
        boost.setPadding(px(14), px(7), px(16), px(7));
        boost.setBackground(round((GREEN & 0x00FFFFFF) | 0x22000000, px(18)));
        GradientDrawable lamp = oval(GREEN);
        lamp.setSize(px(10), px(10));
        boost.setCompoundDrawablesRelativeWithIntrinsicBounds(lamp, null, null, null);
        boost.setCompoundDrawablePadding(px(8));
        boost.setVisibility(View.GONE);
        LinearLayout.LayoutParams bo = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT,
                ViewGroup.LayoutParams.WRAP_CONTENT);
        bo.gravity = Gravity.CENTER_HORIZONTAL;
        bo.topMargin = px(10);
        col.addView(boost, bo);
        timer = text(13, sub, false);
        timer.setGravity(Gravity.CENTER);
        timer.setFontFeatureSettings("tnum");   // digits of equal width: the timer does not wobble
        col.addView(timer, matchWrap(px(2)));

        // traffic: two halves, speed large, total small
        LinearLayout traffic = row();
        traffic.setBackground(round(card, px(18)));
        traffic.setPadding(px(18), px(16), px(18), px(16));
        TextView[] d = trafficHalf(traffic, "↓", getString(R.string.download), GREEN);
        View sep = new View(this);
        sep.setBackgroundColor(line);
        LinearLayout.LayoutParams sl = new LinearLayout.LayoutParams(px(1), ViewGroup.LayoutParams.MATCH_PARENT);
        sl.setMargins(px(12), 0, px(12), 0);
        traffic.addView(sep, sl);
        TextView[] u = trafficHalf(traffic, "↑", getString(R.string.upload), 0xFF3B82F6);
        downSpeed = d[0];
        downTotal = d[1];
        upSpeed = u[0];
        upTotal = u[1];
        trafficCard = traffic;
        col.addView(traffic, matchWrap(px(20)));

        // the administrator's message
        note = text(14, ORANGE, true);
        note.setBackground(round((ORANGE & 0x00FFFFFF) | 0x1F000000, px(14)));
        note.setPadding(px(16), px(12), px(16), px(12));
        col.addView(note, matchWrap(px(12)));

        // direct paths: switch, plain explanation, the result of the check
        LinearLayout dc = new LinearLayout(this);
        dc.setOrientation(LinearLayout.VERTICAL);
        dc.setBackground(round(card, px(18)));
        dc.setPadding(px(18), px(14), px(14), px(16));
        LinearLayout dh = row();
        // title with the "faster" badge under it, the switch on the right: fits narrow phones too
        LinearLayout dl = new LinearLayout(this);
        dl.setOrientation(LinearLayout.VERTICAL);
        TextView dt = text(16, ink, true);
        dt.setText(R.string.direct);
        dl.addView(dt);
        TextView badge = text(11, GREEN, true);
        badge.setText(getString(R.string.direct_badge).toUpperCase(Locale.ROOT));
        badge.setBackground(round(GREEN_SOFT, px(8)));
        badge.setPadding(px(8), px(2), px(8), px(2));
        LinearLayout.LayoutParams bp = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT,
                ViewGroup.LayoutParams.WRAP_CONTENT);
        bp.topMargin = px(6);
        dl.addView(badge, bp);
        dh.addView(dl, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1));
        direct = new Switch(this);
        direct.setChecked(VdService.directAuto(this));
        tintSwitch(direct);
        direct.setOnCheckedChangeListener((v, on) -> {
            if (!syncingSwitch) VdService.setDirect(this, on);
            refresh();
        });
        dh.addView(direct);
        dc.addView(dh);
        TextView tip = text(13, sub, false);
        tip.setText(R.string.direct_tip);
        tip.setLineSpacing(0, 1.15f);
        dc.addView(tip, matchWrap(px(6)));
        directNote = text(13, sub, true);
        dc.addView(directNote, matchWrap(px(8)));
        col.addView(dc, matchWrap(px(12)));

        // profile actions
        LinearLayout acts = row();
        paste = action(getString(R.string.paste_short));
        update = action(getString(R.string.update_short));
        LinearLayout.LayoutParams al = new LinearLayout.LayoutParams(0, px(48), 1);
        acts.addView(paste, al);
        LinearLayout.LayoutParams ar = new LinearLayout.LayoutParams(0, px(48), 1);
        ar.leftMargin = px(10);
        acts.addView(update, ar);
        col.addView(acts, matchWrap(px(12)));

        paste.setOnClickListener(v -> {
            ClipboardManager cm = getSystemService(ClipboardManager.class);
            ClipData c = cm == null ? null : cm.getPrimaryClip();
            String s = c == null || c.getItemCount() == 0 ? "" : String.valueOf(c.getItemAt(0).coerceToText(this));
            importLink(s);
        });
        update.setOnClickListener(v -> {
            new Thread(Vdtun::refreshNow).start();
            toast(getString(R.string.update_profile));
        });

        // advanced settings, closed until tapped: the anonymous summary (on unless turned off; the choice lives in the
        // core's state folder)
        TextView adv = text(14, sub, true);
        adv.setGravity(Gravity.CENTER);
        adv.setPadding(0, px(14), 0, px(14));
        adv.setBackground(new RippleDrawable(ColorStateList.valueOf(line), null, round(Color.WHITE, px(14))));
        adv.setText(getString(R.string.advanced) + " ▾");
        col.addView(adv, matchWrap(px(8)));
        LinearLayout sc = new LinearLayout(this);
        sc.setOrientation(LinearLayout.VERTICAL);
        sc.setBackground(round(card, px(18)));
        sc.setPadding(px(18), px(14), px(14), px(16));
        LinearLayout sh = row();
        TextView st = text(16, ink, true);
        st.setText(R.string.stats);
        sh.addView(st, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1));
        Switch stats = new Switch(this);
        stats.setChecked(Vdtun.shareStats());
        tintSwitch(stats);
        stats.setOnCheckedChangeListener((v, on) -> Vdtun.setShareStats(on));
        sh.addView(stats);
        sc.addView(sh);
        TextView stip = text(13, sub, false);
        stip.setText(R.string.stats_tip);
        stip.setLineSpacing(0, 1.15f);
        sc.addView(stip, matchWrap(px(6)));
        sc.setVisibility(View.GONE);
        col.addView(sc, matchWrap(px(4)));
        adv.setOnClickListener(v -> {
            boolean open = sc.getVisibility() != View.VISIBLE;
            sc.setVisibility(open ? View.VISIBLE : View.GONE);
            adv.setText(getString(R.string.advanced) + (open ? " ▴" : " ▾"));
            if (open) sc.post(() -> sc.requestRectangleOnScreen(new android.graphics.Rect(0, 0, sc.getWidth(), sc.getHeight())));
        });

        ScrollView sv = new ScrollView(this);
        sv.setFillViewport(true);
        sv.setBackgroundColor(bg);
        sv.addView(col);
        // edge to edge (Android 15+ always): keep content clear of the status and navigation bars
        sv.setOnApplyWindowInsetsListener((v, in) -> {
            int top, bottom;
            if (Build.VERSION.SDK_INT >= 30) {
                android.graphics.Insets i = in.getInsets(WindowInsets.Type.systemBars() | WindowInsets.Type.displayCutout());
                top = i.top;
                bottom = i.bottom;
            } else {
                top = in.getSystemWindowInsetTop();
                bottom = in.getSystemWindowInsetBottom();
            }
            v.setPadding(0, top, 0, bottom);
            return in;
        });
        sv.setClipToPadding(false);
        return sv;
    }

    @SuppressWarnings("deprecation")
    private void systemBars(boolean dark) {
        Window w = getWindow();
        w.setStatusBarColor(bg);
        w.setNavigationBarColor(bg);
        if (Build.VERSION.SDK_INT >= 30) {
            WindowInsetsController c = w.getInsetsController();
            if (c != null) {
                int m = WindowInsetsController.APPEARANCE_LIGHT_STATUS_BARS
                        | WindowInsetsController.APPEARANCE_LIGHT_NAVIGATION_BARS;
                c.setSystemBarsAppearance(dark ? 0 : m, m);
            }
        } else if (!dark) {
            int f = View.SYSTEM_UI_FLAG_LIGHT_STATUS_BAR;
            if (Build.VERSION.SDK_INT >= 26) f |= View.SYSTEM_UI_FLAG_LIGHT_NAVIGATION_BAR;
            w.getDecorView().setSystemUiVisibility(f);
        }
    }

    private TextView[] trafficHalf(LinearLayout parent, String arrow, String label, int color) {
        LinearLayout h = new LinearLayout(this);
        h.setOrientation(LinearLayout.VERTICAL);
        TextView l = text(13, sub, false);
        l.setText(arrow + "  " + label);
        l.setTextColor(color);
        h.addView(l);
        TextView speed = text(22, ink, true);
        h.addView(speed, matchWrap(px(4)));
        TextView total = text(12, sub, false);
        h.addView(total, matchWrap(px(2)));
        parent.addView(h, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1));
        return new TextView[]{speed, total};
    }

    private TextView action(String label) {
        TextView t = text(15, ink, true);
        t.setText(label);
        t.setGravity(Gravity.CENTER);
        t.setMaxLines(1);
        t.setEllipsize(TextUtils.TruncateAt.END);
        GradientDrawable g = round(card, px(14));
        g.setStroke(px(1), line);
        t.setBackground(new RippleDrawable(ColorStateList.valueOf(line), g, null));
        t.setClickable(true);
        t.setFocusable(true);
        return t;
    }

    private void tintSwitch(Switch s) {
        int[][] st = {{android.R.attr.state_checked}, {}};
        s.setThumbTintList(new ColorStateList(st, new int[]{GREEN, 0xFFFFFFFF}));
        s.setTrackTintList(new ColorStateList(st, new int[]{0x8016A34A, idle}));
    }

    private LinearLayout row() {
        LinearLayout r = new LinearLayout(this);
        r.setOrientation(LinearLayout.HORIZONTAL);
        r.setGravity(Gravity.CENTER_VERTICAL);
        return r;
    }

    private LinearLayout.LayoutParams matchWrap(int top) {
        LinearLayout.LayoutParams p = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT);
        p.topMargin = top;
        return p;
    }

    private TextView text(int sp, int color, boolean bold) {
        TextView t = new TextView(this);
        t.setTextSize(sp);
        t.setTextColor(color);
        t.setIncludeFontPadding(true);
        if (bold) t.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
        return t;
    }

    private GradientDrawable round(int color, int radius) {
        GradientDrawable g = new GradientDrawable();
        g.setColor(color);
        g.setCornerRadius(radius);
        return g;
    }

    private GradientDrawable oval(int color) {
        GradientDrawable g = new GradientDrawable();
        g.setShape(GradientDrawable.OVAL);
        g.setColor(color);
        return g;
    }

    private int px(float v) {
        return Math.round(v * dp);
    }

    // ---------------------------------------------------------------- actions

    @Override
    protected void onNewIntent(Intent i) {
        super.onNewIntent(i);
        handle(i);
    }

    private void handle(Intent i) {
        if (i != null && INSTALL_STATUS.equals(i.getAction())) {
            installStatus(i);
            return;
        }
        Uri u = i == null ? null : i.getData();
        if (u != null && "vdtun".equals(u.getScheme())) importLink(u.toString());
    }

    @Override
    protected void onResume() {
        super.onResume();
        ui.post(tick);
        updateCard();   // a new window: the offer found earlier stays visible
        checkUpdate();
    }

    @Override
    protected void onPause() {
        ui.removeCallbacks(tick);
        super.onPause();
    }

    private void importLink(String s) {
        new Thread(() -> {
            String e = Vdtun.import_(s.trim());
            ui.post(() -> {
                if (e.isEmpty()) {
                    toast(getString(R.string.profile_added, ""));
                    if (!VdService.OFF.equals(VdService.state)) service(VdService.RESTART);
                } else {
                    toast(getString(R.string.failed, e.contains("not a VD-TUN") ? getString(R.string.no_link) : e));
                }
                refresh();
            });
        }).start();
    }

    private void onToggle() {
        if (!Vdtun.hasProfile()) {
            toast(getString(R.string.no_profile_how));
            return;
        }
        if (!VdService.OFF.equals(VdService.state)) {
            service(VdService.STOP);
            return;
        }
        Intent ask = VpnService.prepare(this);
        if (ask != null) {
            startActivityForResult(ask, 1);
        } else {
            service(VdService.START);
        }
    }

    @Override
    protected void onActivityResult(int req, int res, Intent data) {
        if (req == 1) {
            if (res == RESULT_OK) service(VdService.START);
            else toast(getString(R.string.vpn_denied));
        }
    }

    private void service(String action) {
        Intent i = new Intent(this, VdService.class).setAction(action);
        if (Build.VERSION.SDK_INT >= 26 && !VdService.STOP.equals(action)) startForegroundService(i);
        else startService(i);
        ui.postDelayed(this::refresh, 300);
    }

    // ---------------------------------------------------------------- app update

    private void checkUpdate() {
        if (updBusy || SystemClock.elapsedRealtime() - updCheckedAt < 6 * 3600_000L && updCheckedAt != 0) return;
        updCheckedAt = SystemClock.elapsedRealtime();
        new Thread(() -> {
            init();
            String v = Vdtun.checkUpdate();
            updVersion = v;
            ui.post(this::updateCard);
        }).start();
    }

    private void init() {
        VdService.init(this);
    }

    private void updateCard() {
        if (updCard == null) return;
        boolean show = !updVersion.isEmpty();
        updCard.setVisibility(show ? View.VISIBLE : View.GONE);
        if (!show) return;
        if ("downloading".equals(updState)) {
            updText.setText(getString(R.string.upd_downloading, Vdtun.updateProgress()));
        } else if ("installing".equals(updState)) {
            updText.setText(R.string.upd_installing);
        } else if (!updState.isEmpty()) {
            updText.setText(getString(R.string.upd_failed, updState));
        } else {
            updText.setText(getString(R.string.upd_available, updVersion));
        }
        updBtn.setVisibility(updBusy ? View.GONE : View.VISIBLE);
    }

    private void startUpdate() {
        if (updBusy || updVersion.isEmpty()) return;
        if (Build.VERSION.SDK_INT >= 26 && !getPackageManager().canRequestPackageInstalls()) {
            // once: the system's switch "allow installing apps from this source"
            toast(getString(R.string.upd_allow));
            startActivity(new Intent(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES, Uri.parse("package:" + getPackageName())));
            return;
        }
        updBusy = true;
        updState = "downloading";
        updateCard();
        File f = new File(new File(getCacheDir(), "update"), "VD-TUN.apk");
        new Thread(() -> {
            f.getParentFile().mkdirs();
            String e = Vdtun.downloadUpdate(f.getAbsolutePath());
            if (e.isEmpty()) {
                updState = "installing";
                ui.post(this::updateCard);
                try {
                    install(f);
                    return;   // the system asks the user; installStatus() follows
                } catch (Exception x) {
                    e = String.valueOf(x.getMessage());
                }
            }
            String err = e;
            ui.post(() -> {
                updBusy = false;
                updState = err;
                updateCard();
            });
        }).start();
    }

    /** Hands the verified APK to the system installer (same signing key: it replaces this app). */
    private void install(File f) throws Exception {
        PackageInstaller pi = getPackageManager().getPackageInstaller();
        PackageInstaller.SessionParams sp = new PackageInstaller.SessionParams(
                PackageInstaller.SessionParams.MODE_FULL_INSTALL);
        sp.setAppPackageName(getPackageName());
        int id = pi.createSession(sp);
        try (PackageInstaller.Session s = pi.openSession(id)) {
            try (InputStream in = new FileInputStream(f); OutputStream out = s.openWrite("vdtun.apk", 0, f.length())) {
                byte[] buf = new byte[256 * 1024];
                int n;
                while ((n = in.read(buf)) > 0) out.write(buf, 0, n);
                s.fsync(out);
            }
            // the VPN comes back after the update if it is on now (UpdateReceiver)
            VdService.prefs(this).edit().putBoolean("resume_after_update", !VdService.OFF.equals(VdService.state)).apply();
            int fl = PendingIntent.FLAG_UPDATE_CURRENT | (Build.VERSION.SDK_INT >= 31 ? PendingIntent.FLAG_MUTABLE : 0);
            PendingIntent pend = PendingIntent.getActivity(this, 7,
                    new Intent(this, MainActivity.class).setAction(INSTALL_STATUS), fl);
            s.commit(pend.getIntentSender());
        }
        f.delete();
    }

    private void installStatus(Intent i) {
        int st = i.getIntExtra(PackageInstaller.EXTRA_STATUS, PackageInstaller.STATUS_FAILURE);
        if (st == PackageInstaller.STATUS_PENDING_USER_ACTION) {
            Intent confirm = Build.VERSION.SDK_INT >= 33 ? i.getParcelableExtra(Intent.EXTRA_INTENT, Intent.class)
                    : i.getParcelableExtra(Intent.EXTRA_INTENT);
            if (confirm != null) startActivity(confirm);
            return;
        }
        updBusy = false;
        if (st != PackageInstaller.STATUS_SUCCESS) {
            VdService.prefs(this).edit().remove("resume_after_update").apply();
            String m = i.getStringExtra(PackageInstaller.EXTRA_STATUS_MESSAGE);
            updState = st == PackageInstaller.STATUS_FAILURE_ABORTED ? getString(R.string.upd_cancelled)
                    : (m == null ? String.valueOf(st) : m);
        }
        updateCard();
    }

    private void toast(String s) {
        Toast.makeText(this, s, Toast.LENGTH_LONG).show();
    }

    // ---------------------------------------------------------------- state

    /** off / starting / on: colour of the button and its ring, the pulse while connecting. */
    private void look(String l) {
        if (l.equals(shown)) return;
        shown = l;
        int fill = "on".equals(l) ? GREEN : "starting".equals(l) ? AMBER : idle;
        int halo = "on".equals(l) ? GREEN_SOFT : "starting".equals(l) ? AMBER_SOFT : idle;
        knob.setBackground(new RippleDrawable(ColorStateList.valueOf(0x33FFFFFF), oval(fill), oval(Color.WHITE)));
        ring.setBackground(oval(halo));
        ring.setAlpha("off".equals(l) ? 0.45f : 1f);
        power.setImageTintList(ColorStateList.valueOf("off".equals(l) ? idleIcon : Color.WHITE));
        if (pulse != null) {
            pulse.cancel();
            pulse = null;
            ring.setScaleX(1f);
            ring.setScaleY(1f);
        }
        if ("starting".equals(l)) {
            pulse = ObjectAnimator.ofPropertyValuesHolder(ring,
                    android.animation.PropertyValuesHolder.ofFloat(View.SCALE_X, 0.86f, 1f),
                    android.animation.PropertyValuesHolder.ofFloat(View.SCALE_Y, 0.86f, 1f));
            pulse.setDuration(900);
            pulse.setRepeatMode(ValueAnimator.REVERSE);
            pulse.setRepeatCount(ValueAnimator.INFINITE);
            pulse.start();
        }
    }

    private void refresh() {
        boolean has = Vdtun.hasProfile();
        String st = VdService.state;
        update.setEnabled(VdService.ON.equals(st));
        update.setAlpha(VdService.ON.equals(st) ? 1f : 0.45f);
        knob.setContentDescription(getString(VdService.OFF.equals(st) ? R.string.connect : R.string.disconnect));
        note.setVisibility(View.GONE);

        JSONObject s = null;
        try {
            s = new JSONObject(Vdtun.status());
        } catch (Exception ignored) {
        }
        directLine(s);
        boolean fast = VdService.ON.equals(st) && s != null && s.optBoolean("running")
                && s.optInt("healthy") > 0 && "on".equals(s.optString("boost"));
        boost.setVisibility(fast ? View.VISIBLE : View.GONE);
        if (updBusy) updateCard();
        if (s != null && s.optBoolean("running")) {
            String p = s.optString("profile");
            int healthy = s.optInt("healthy");
            profName.setText(s.optString("user"));
            profName.setVisibility(View.VISIBLE);
            String net = s.optString("network");
            if (net.isEmpty() || "unknown".equals(net)) net = getString(R.string.connected);
            if (!"active".equals(p)) {
                look("off");
                state.setText("suspended".equals(p) ? R.string.suspended : R.string.revoked);
                state.setTextColor(RED);
                detail.setText(R.string.tap_disconnect);
            } else if (VdService.STARTING.equals(st)) {
                look("starting");
                state.setText(R.string.connecting);
                state.setTextColor(ink);
                detail.setText("");
            } else if (healthy == 0) {
                look("starting");
                state.setText(R.string.no_paths);
                state.setTextColor(ink);
                detail.setText(net);
            } else {
                look("on");
                state.setText(R.string.connected);
                state.setTextColor(GREEN);
                detail.setText(getString(R.string.paths_line, net, healthy));
            }
            int up = s.optInt("uptime_s");
            timer.setText(getString(R.string.session, clock(up)));
            timer.setVisibility(View.VISIBLE);
            JSONObject tun = s.optJSONObject("tun");
            traffic(tun == null ? 0 : tun.optLong("up"), tun == null ? 0 : tun.optLong("down"));
            trafficCard.setVisibility(View.VISIBLE);
            String n = s.optString("notice");
            if (!n.isEmpty()) {
                note.setText(n);
                note.setVisibility(View.VISIBLE);
            }
            return;
        }
        lastUp = lastDown = -1;
        upRate = downRate = 0;
        timer.setVisibility(View.GONE);
        trafficCard.setVisibility(View.GONE);
        state.setTextColor(ink);
        if (!has) {
            look("off");
            profName.setVisibility(View.GONE);
            state.setText(R.string.no_profile);
            detail.setText(R.string.no_profile_how);
        } else {
            boolean starting = VdService.STARTING.equals(st);
            look(starting ? "starting" : "off");
            profName.setVisibility(profName.getText().length() > 0 ? View.VISIBLE : View.GONE);
            state.setText(starting ? R.string.connecting : R.string.off);
            if (!VdService.error.isEmpty() && !starting) {
                detail.setText(getString(R.string.failed, VdService.error));
            } else {
                detail.setText(starting ? "" : getString(R.string.tap_connect));
            }
        }
    }

    /** The direct path's state in this network, from the core (s: its status, null when not running). */
    private void directLine(JSONObject s) {
        String st = s == null || !s.optBoolean("running") ? "" : s.optString("direct_state");
        if (!direct.isChecked()) st = "off";
        switch (st) {
            case "ok":
                directNote.setText(R.string.direct_ok);
                directNote.setTextColor(GREEN);
                break;
            case "down":
                directNote.setText(R.string.direct_down);
                directNote.setTextColor(ORANGE);
                break;
            case "checking":
                directNote.setText(R.string.direct_checking);
                directNote.setTextColor(AMBER);
                break;
            case "off":
                directNote.setText(R.string.direct_off);
                directNote.setTextColor(0xFF6B7280);
                break;
            default:
                directNote.setText("");
        }
        directNote.setVisibility(directNote.getText().length() == 0 ? View.GONE : View.VISIBLE);
    }

    private void traffic(long up, long down) {
        long now = SystemClock.elapsedRealtime();
        if (lastUp >= 0 && now > lastAt && up >= lastUp && down >= lastDown) {
            double sec = (now - lastAt) / 1000.0;
            // a little smoothing so the number does not jump every second
            upRate = upRate * 0.4 + (up - lastUp) / sec * 0.6;
            downRate = downRate * 0.4 + (down - lastDown) / sec * 0.6;
        }
        lastUp = up;
        lastDown = down;
        lastAt = now;
        downSpeed.setText(size(downRate) + "/" + secUnit());
        upSpeed.setText(size(upRate) + "/" + secUnit());
        downTotal.setText(getString(R.string.total, size(down)));
        upTotal.setText(getString(R.string.total, size(up)));
    }

    private boolean ru() {
        return "ru".equals(VdService.lang());
    }

    private String secUnit() {
        return ru() ? "с" : "s";
    }

    private String size(double b) {
        String[] u = ru() ? new String[]{"Б", "КБ", "МБ", "ГБ", "ТБ"} : new String[]{"B", "KB", "MB", "GB", "TB"};
        int i = 0;
        while (b >= 1024 && i < u.length - 1) {
            b /= 1024;
            i++;
        }
        String f = i == 0 || b >= 100 ? "%.0f %s" : b >= 10 ? "%.1f %s" : "%.2f %s";
        return String.format(Locale.getDefault(), f, b, u[i]);
    }

    private static String clock(int s) {
        int h = s / 3600, m = s / 60 % 60, x = s % 60;
        return h > 0 ? String.format(Locale.ROOT, "%d:%02d:%02d", h, m, x) : String.format(Locale.ROOT, "%02d:%02d", m, x);
    }
}
