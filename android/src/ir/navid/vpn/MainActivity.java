package ir.navid.vpn;

import android.app.Activity;
import android.content.Intent;
import android.content.SharedPreferences;
import android.graphics.Color;
import android.graphics.Typeface;
import android.net.VpnService;
import android.os.Build;
import android.os.Bundle;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.text.Editable;
import android.text.InputType;
import android.text.TextWatcher;
import android.util.Base64;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.widget.BaseAdapter;
import android.widget.Button;
import android.widget.EditText;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.ListView;
import android.widget.ProgressBar;
import android.widget.TextView;
import android.widget.Toast;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.util.ArrayList;
import java.util.List;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

/**
 * Navid VPN — only the My IP Hider servers panel: login/register/recover,
 * server list with search + ping test, connect/disconnect. Persian UI.
 */
public class MainActivity extends Activity {
    private static final int REQ_VPN = 1001;
    private static final int BG = Color.parseColor("#0B1220");
    private static final int CARD = Color.parseColor("#16213A");
    private static final int ACCENT = Color.parseColor("#2563EB");
    private static final int TEXT = Color.parseColor("#E5EDF9");
    private static final int MUTED = Color.parseColor("#94A3B8");
    private static final int GREEN = Color.parseColor("#22C55E");
    private static final int RED = Color.parseColor("#EF4444");
    private static final int GOLD = Color.parseColor("#F59E0B");

    private SharedPreferences prefs;
    private String email, password;
    private int validDays;
    private List<Gateway> servers = new ArrayList<>();
    private List<Gateway> shown = new ArrayList<>();
    private Gateway selected;
    private boolean premiumLocked;
    private ServerAdapter adapter;

    private LinearLayout root;
    private TextView statusView;
    private ProgressBar progress;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        getWindow().getDecorView().setLayoutDirection(View.LAYOUT_DIRECTION_RTL);
        prefs = getSharedPreferences("navidvpn", MODE_PRIVATE);
        email = prefs.getString("email", null);
        password = loadPassword();
        validDays = prefs.getInt("validDays", 0);
        NavidVpnService.stateListener = () -> runOnUiThread(this::refreshStatus);
        if (email != null && password != null) {
            showServers();
            autoLoginAndLoad();
        } else {
            showLogin();
        }
    }

    @Override
    protected void onResume() {
        super.onResume();
        refreshStatus();
        if (adapter != null) adapter.notifyDataSetChanged();
    }

    // ---------- UI helpers ----------
    private TextView tv(String text, float size, int color, boolean bold) {
        TextView t = new TextView(this);
        t.setText(text);
        t.setTextSize(size);
        t.setTextColor(color);
        if (bold) t.setTypeface(Typeface.DEFAULT_BOLD);
        return t;
    }

    private Button btn(String text, int bg) {
        Button b = new Button(this);
        b.setText(text);
        b.setTextColor(Color.WHITE);
        b.setBackgroundColor(bg);
        b.setAllCaps(false);
        return b;
    }

    private EditText input(String hint, boolean isPassword, boolean isEmail) {
        EditText e = new EditText(this);
        e.setHint(hint);
        e.setHintTextColor(MUTED);
        e.setTextColor(TEXT);
        e.setBackgroundColor(CARD);
        e.setPadding(28, 28, 28, 28);
        int type = InputType.TYPE_CLASS_TEXT;
        if (isPassword) type |= InputType.TYPE_TEXT_VARIATION_PASSWORD;
        if (isEmail) type |= InputType.TYPE_TEXT_VARIATION_EMAIL_ADDRESS;
        e.setInputType(type);
        if (isEmail || isPassword) {
            e.setTextDirection(View.TEXT_DIRECTION_LTR);
            e.setGravity(Gravity.END | Gravity.CENTER_VERTICAL);
        }
        return e;
    }

    private LinearLayout.LayoutParams lp(int w, int h, int topMargin) {
        LinearLayout.LayoutParams p = new LinearLayout.LayoutParams(w, h);
        p.topMargin = topMargin;
        return p;
    }

    private void setRoot(LinearLayout content) {
        root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setBackgroundColor(BG);
        root.setPadding(36, 36, 36, 36);
        LinearLayout titleRow = new LinearLayout(this);
        titleRow.setOrientation(LinearLayout.HORIZONTAL);
        titleRow.setGravity(Gravity.CENTER_VERTICAL);
        ImageView logo = new ImageView(this);
        logo.setImageResource(R.drawable.ic_launcher);
        int logoSize = (int) (52 * getResources().getDisplayMetrics().density);
        LinearLayout.LayoutParams logoLp = new LinearLayout.LayoutParams(logoSize, logoSize);
        logoLp.setMarginEnd(16);
        titleRow.addView(logo, logoLp);
        titleRow.addView(tv("Navid VPN", 26, TEXT, true));
        root.addView(titleRow);
        root.addView(tv("سرورهای My IP Hider", 15, MUTED, false), lp(-1, -2, 4));
        statusView = tv("", 14, GREEN, true);
        root.addView(statusView, lp(-1, -2, 14));
        progress = new ProgressBar(this);
        progress.setVisibility(View.GONE);
        root.addView(progress, lp(-2, -2, 8));
        root.addView(content, lp(-1, 0, 16));
        ((LinearLayout.LayoutParams) content.getLayoutParams()).weight = 1;
        setContentView(root);
        refreshStatus();
    }

    private void refreshStatus() {
        if (statusView == null) return;
        if (NavidVpnService.connecting) {
            statusView.setTextColor(MUTED);
            statusView.setText("◌ در حال اتصال…");
        } else if (NavidVpnService.running) {
            statusView.setTextColor(GREEN);
            statusView.setText("● متصل — " + NavidVpnService.connectedTitle);
        } else if (NavidVpnService.lastError != null) {
            statusView.setTextColor(RED);
            statusView.setText(NavidVpnService.lastError);
        } else {
            statusView.setTextColor(MUTED);
            statusView.setText("○ قطع — سرور را انتخاب و وصل شو");
        }
    }

    private void busy(boolean on) {
        if (progress != null) progress.setVisibility(on ? View.VISIBLE : View.GONE);
    }

    private void toast(String msg) { Toast.makeText(this, msg, Toast.LENGTH_LONG).show(); }

    // ---------- Login screen ----------
    private void showLogin() {
        LinearLayout c = new LinearLayout(this);
        c.setOrientation(LinearLayout.VERTICAL);
        EditText emailIn = input("ایمیل", false, true);
        EditText passIn = input("رمز عبور", true, false);
        if (email != null) emailIn.setText(email);
        c.addView(emailIn, lp(-1, -2, 8));
        c.addView(passIn, lp(-1, -2, 16));
        Button login = btn("ورود", ACCENT);
        Button register = btn("ثبت‌نام با ایمیل خودم", CARD);
        Button recover = btn("بازیابی رمز", CARD);
        c.addView(login, lp(-1, -2, 24));
        c.addView(register, lp(-1, -2, 12));
        c.addView(recover, lp(-1, -2, 12));
        c.addView(tv("با همان ایمیل و رمزی وارد شو که در اکستنشن My IP Hider داری.", 13, MUTED, false),
                lp(-1, -2, 20));
        login.setOnClickListener(v -> doAuth(emailIn, passIn, false));
        register.setOnClickListener(v -> doAuth(emailIn, passIn, true));
        recover.setOnClickListener(v -> {
            String em = emailIn.getText().toString().trim();
            if (em.isEmpty()) { toast("اول ایمیل را وارد کن"); return; }
            busy(true);
            new Thread(() -> {
                String err = Api.recover(em);
                runOnUiThread(() -> {
                    busy(false);
                    toast(err == null ? "رمز بازیابی به ایمیلت ارسال شد" : err);
                });
            }).start();
        });
        setRoot(c);
    }

    private void doAuth(EditText emailIn, EditText passIn, boolean register) {
        String em = emailIn.getText().toString().trim();
        String pw = passIn.getText().toString();
        if (em.isEmpty() || pw.isEmpty()) { toast("ایمیل و رمز را وارد کن"); return; }
        busy(true);
        new Thread(() -> {
            Api.Account a = register ? Api.register(em, pw) : Api.login(em, pw);
            runOnUiThread(() -> {
                busy(false);
                if (!a.ok) { toast(a.error); return; }
                email = em; password = pw; validDays = a.validDays;
                saveSession();
                if (register) toast("حساب ساخته شد؛ اگر ایمیل تأیید آمد، تأییدش کن.");
                showServers();
                loadServers();
            });
        }).start();
    }

    private void autoLoginAndLoad() {
        busy(true);
        new Thread(() -> {
            Api.Account a = Api.login(email, password);
            runOnUiThread(() -> {
                busy(false);
                if (a.ok) { validDays = a.validDays; saveSession(); updateHeader(); }
                loadServers();
            });
        }).start();
    }

    // ---------- Servers screen ----------
    private TextView headerView;

    private void showServers() {
        LinearLayout c = new LinearLayout(this);
        c.setOrientation(LinearLayout.VERTICAL);
        headerView = tv("", 14, TEXT, false);
        c.addView(headerView, lp(-1, -2, 0));
        EditText search = input("جستجوی کشور یا شهر… (مثلاً Germany یا Netherlands)", false, false);
        c.addView(search, lp(-1, -2, 14));
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        Button pingAll = btn("تست پینگ همه", CARD);
        Button refresh = btn("به‌روزرسانی سرورها", CARD);
        Button disconnect = btn("قطع اتصال", RED);
        row.addView(pingAll, new LinearLayout.LayoutParams(0, -2, 1));
        row.addView(refresh, new LinearLayout.LayoutParams(0, -2, 1));
        row.addView(disconnect, new LinearLayout.LayoutParams(0, -2, 1));
        c.addView(row, lp(-1, -2, 12));
        ListView list = new ListView(this);
        list.setDividerHeight(10);
        adapter = new ServerAdapter();
        list.setAdapter(adapter);
        c.addView(list, lp(-1, 0, 12));
        ((LinearLayout.LayoutParams) list.getLayoutParams()).weight = 1;
        Button logout = btn("خروج از حساب", CARD);
        c.addView(logout, lp(-1, -2, 12));

        search.addTextChangedListener(new TextWatcher() {
            public void beforeTextChanged(CharSequence s, int a, int b, int d) { }
            public void onTextChanged(CharSequence s, int a, int b, int d) { applyFilter(s.toString()); }
            public void afterTextChanged(Editable s) { }
        });
        pingAll.setOnClickListener(v -> {
            if (shown.isEmpty()) return;
            toast("در حال تست پینگ…");
            List<Gateway> targets = new ArrayList<>(shown);
            new Thread(() -> Ping.pingAll(targets, new Ping.Progress() {
                public void onResult(Gateway g) { runOnUiThread(() -> adapter.notifyDataSetChanged()); }
                public void onDone(int fastest) {
                    runOnUiThread(() -> {
                        adapter.notifyDataSetChanged();
                        if (fastest >= 0) {
                            Gateway g = targets.get(fastest);
                            toast("سریع‌ترین: " + g.title() + " — " + g.pingMs + " ms");
                        } else toast("هیچ سروری پاسخ نداد");
                    });
                }
            })).start();
        });
        refresh.setOnClickListener(v -> loadServers());
        disconnect.setOnClickListener(v -> {
            Intent i = new Intent(this, NavidVpnService.class).setAction(NavidVpnService.ACTION_STOP);
            startService(i);
            NavidVpnService.running = false;
            NavidVpnService.connectedTitle = null;
            refreshStatus();
            if (adapter != null) adapter.notifyDataSetChanged();
        });
        logout.setOnClickListener(v -> {
            if (NavidVpnService.running) disconnect.performClick();
            prefs.edit().clear().apply();
            email = null; password = null; servers.clear(); shown.clear(); selected = null;
            showLogin();
        });
        setRoot(c);
        updateHeader();
        applyFilter("");
    }

    private void updateHeader() {
        if (headerView == null) return;
        String days = validDays > 0 ? validDays + " روز اشتراک مانده" : "اشتراک تمام شده (فقط رایگان)";
        headerView.setText(email + "  •  " + days);
    }

    private void applyFilter(String q) {
        shown = new ArrayList<>();
        String needle = q.trim().toLowerCase();
        for (Gateway g : servers) {
            if (needle.isEmpty() || g.title().toLowerCase().contains(needle)
                    || g.connectHost().toLowerCase().contains(needle)) shown.add(g);
        }
        if (adapter != null) adapter.notifyDataSetChanged();
    }

    private void loadServers() {
        busy(true);
        new Thread(() -> {
            Api.Gateways g = Api.fetchGateways(email);
            runOnUiThread(() -> {
                busy(false);
                if (!g.ok) { toast(g.error); return; }
                servers = g.servers;
                premiumLocked = g.premiumLocked;
                applyFilter("");
                toast(servers.size() + " سرور دریافت شد");
            });
        }).start();
    }

    private void connect(Gateway g) {
        if (!g.isFree && premiumLocked) { toast("این سرور VIP است و اشتراکت تمام شده"); return; }
        selected = g;
        Intent prep = VpnService.prepare(this);
        if (prep != null) {
            startActivityForResult(prep, REQ_VPN);
        } else {
            startVpn(g);
        }
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode == REQ_VPN) {
            if (resultCode == RESULT_OK && selected != null) startVpn(selected);
            else toast("مجوز VPN داده نشد");
        }
    }

    private void startVpn(Gateway g) {
        if (Build.VERSION.SDK_INT >= 33) {
            requestPermissions(new String[]{"android.permission.POST_NOTIFICATIONS"}, 7);
        }
        Intent i = new Intent(this, NavidVpnService.class)
                .setAction(NavidVpnService.ACTION_START)
                .putExtra("host", g.connectHost())
                .putExtra("port", g.connectPort())
                .putExtra("tls", g.useTls())
                .putExtra("email", email)
                .putExtra("password", password)
                .putExtra("fallbackHost", g.host)
                .putExtra("fallbackPort", g.port)
                .putExtra("title", g.title());
        if (Build.VERSION.SDK_INT >= 26) startForegroundService(i);
        else startService(i);
        toast("در حال اتصال به " + g.title() + "…");
    }

    private class ServerAdapter extends BaseAdapter {
        public int getCount() { return shown.size(); }
        public Object getItem(int i) { return shown.get(i); }
        public long getItemId(int i) { return i; }
        public View getView(int i, View convert, ViewGroup parent) {
            Gateway g = shown.get(i);
            LinearLayout row = new LinearLayout(MainActivity.this);
            row.setOrientation(LinearLayout.HORIZONTAL);
            row.setBackgroundColor(CARD);
            row.setPadding(24, 20, 24, 20);
            row.setGravity(Gravity.CENTER_VERTICAL);
            LinearLayout texts = new LinearLayout(MainActivity.this);
            texts.setOrientation(LinearLayout.VERTICAL);
            texts.addView(tv(g.flag() + "  " + g.title(), 16, TEXT, true));
            String ping = g.pingMs == null ? "پینگ: —"
                    : g.pingMs < 0 ? "پینگ: پاسخ نداد" : "پینگ: " + g.pingMs + " ms";
            int pingColor = g.pingMs == null ? MUTED
                    : g.pingMs < 0 ? RED : g.pingMs < 150 ? GREEN : g.pingMs < 350 ? GOLD : RED;
            TextView sub = tv(g.connectHost() + ":" + g.connectPort() + "  •  " + ping, 13, pingColor, false);
            sub.setTextDirection(View.TEXT_DIRECTION_LTR);
            sub.setGravity(Gravity.END);
            texts.addView(sub);
            row.addView(texts, new LinearLayout.LayoutParams(0, -2, 1));
            TextView badge = tv(g.isFree ? "رایگان" : "VIP", 13, g.isFree ? GREEN : GOLD, true);
            badge.setPadding(16, 0, 16, 0);
            row.addView(badge);
            boolean isConnected = NavidVpnService.running
                    && g.title().equals(NavidVpnService.connectedTitle);
            Button b = btn(isConnected ? "متصل" : "اتصال", isConnected ? GREEN : ACCENT);
            b.setOnClickListener(v -> { if (!isConnected) connect(g); });
            row.addView(b);
            row.setOnClickListener(v -> {
                g.pingMs = null;
                adapter.notifyDataSetChanged();
                new Thread(() -> {
                    g.pingMs = Ping.tcpPing(g.connectHost(), g.connectPort(), 3000);
                    runOnUiThread(() -> adapter.notifyDataSetChanged());
                }).start();
            });
            return row;
        }
    }

    // ---------- Session storage (password encrypted with AndroidKeyStore) ----------
    private void saveSession() {
        SharedPreferences.Editor e = prefs.edit()
                .putString("email", email).putInt("validDays", validDays);
        try {
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, key());
            byte[] iv = cipher.getIV();
            byte[] enc = cipher.doFinal(password.getBytes(StandardCharsets.UTF_8));
            e.putString("pw_iv", Base64.encodeToString(iv, Base64.NO_WRAP));
            e.putString("pw", Base64.encodeToString(enc, Base64.NO_WRAP));
        } catch (Exception ignored) { }
        e.apply();
    }

    private String loadPassword() {
        try {
            String iv = prefs.getString("pw_iv", null);
            String enc = prefs.getString("pw", null);
            if (iv == null || enc == null) return null;
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, key(),
                    new GCMParameterSpec(128, Base64.decode(iv, Base64.NO_WRAP)));
            return new String(cipher.doFinal(Base64.decode(enc, Base64.NO_WRAP)),
                    StandardCharsets.UTF_8);
        } catch (Exception e) { return null; }
    }

    private SecretKey key() throws Exception {
        KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
        ks.load(null);
        if (!ks.containsAlias("navidvpn")) {
            KeyGenerator kg = KeyGenerator.getInstance(
                    KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore");
            kg.init(new KeyGenParameterSpec.Builder("navidvpn",
                    KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                    .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                    .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                    .build());
            return kg.generateKey();
        }
        return ((KeyStore.SecretKeyEntry) ks.getEntry("navidvpn", null)).getSecretKey();
    }
}
