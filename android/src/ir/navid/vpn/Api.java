package ir.navid.vpn;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * My IP Hider service API, same as the official extension / Windows v2:
 * POST https://my-safe-net.com/misc/proxylistpro/action  (op, email, password, source=FHV)
 * Pure Java (HttpURLConnection) so it is unit-testable on the JVM.
 */
public final class Api {
    private static final String SERVICE_URL = "https://my-safe-net.com/misc/proxylistpro/action";
    private static final int TIMEOUT_MS = 25000;

    public static final class Account {
        public boolean ok; public String error; public int errorCode;
        public int validDays; public int totalDays;
    }
    public static final class Gateways {
        public boolean ok; public String error; public boolean premiumLocked;
        public List<Gateway> servers;
    }

    private static final Map<String, String> AUTH_ERRORS = new HashMap<>();
    private static final Map<String, String> REGISTER_ERRORS = new HashMap<>();
    static {
        AUTH_ERRORS.put("-1", "رمز عبور اشتباه است. اگر رمز را فراموش کرده‌ای از «بازیابی رمز» استفاده کن.");
        AUTH_ERRORS.put("-2", "حساب هنوز تأیید نشده است؛ با پشتیبانی My IP Hider تماس بگیر.");
        AUTH_ERRORS.put("-3", "حساب غیرفعال شده است؛ با پشتیبانی My IP Hider تماس بگیر.");
        AUTH_ERRORS.put("-4", "تلاش‌های ورود زیاد بوده؛ ۹۰ ثانیه صبر کن و دوباره امتحان کن.");
        AUTH_ERRORS.put("-5", "خطای داخلی سرور My IP Hider؛ کمی بعد دوباره امتحان کن.");
        AUTH_ERRORS.put("-6", "چنین حسابی وجود ندارد؛ اول با همین ایمیل ثبت‌نام کن.");
        REGISTER_ERRORS.put("-1", "ایمیل معتبر نیست؛ آدرس ایمیل را درست وارد کن.");
        REGISTER_ERRORS.put("-2", "ساخت حساب ممکن نشد؛ کمی بعد دوباره امتحان کن یا با پشتیبانی تماس بگیر.");
        REGISTER_ERRORS.put("-3", "این ایمیل قبلاً ثبت شده است؛ وارد شو یا رمز را بازیابی کن.");
    }

    static String request(Map<String, String> fields) throws Exception {
        StringBuilder body = new StringBuilder();
        Map<String, String> all = new HashMap<>(fields);
        all.put("source", "FHV");
        for (Map.Entry<String, String> e : all.entrySet()) {
            if (body.length() > 0) body.append('&');
            body.append(URLEncoder.encode(e.getKey(), "UTF-8")).append('=')
                .append(URLEncoder.encode(e.getValue(), "UTF-8"));
        }
        HttpURLConnection c = (HttpURLConnection) new URL(SERVICE_URL).openConnection();
        c.setRequestMethod("POST");
        c.setConnectTimeout(TIMEOUT_MS);
        c.setReadTimeout(TIMEOUT_MS);
        c.setDoOutput(true);
        c.setRequestProperty("Content-Type", "application/x-www-form-urlencoded");
        c.setRequestProperty("User-Agent",
                "Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Mobile Safari/537.36");
        try (OutputStream os = c.getOutputStream()) {
            os.write(body.toString().getBytes(StandardCharsets.UTF_8));
        }
        int code = c.getResponseCode();
        StringBuilder sb = new StringBuilder();
        try (BufferedReader r = new BufferedReader(new InputStreamReader(
                code >= 400 ? c.getErrorStream() : c.getInputStream(), StandardCharsets.UTF_8))) {
            String line;
            while ((line = r.readLine()) != null) sb.append(line).append('\n');
        }
        String text = sb.toString().trim();
        if (code >= 400) throw new Exception("HTTP " + code);
        if (text.isEmpty()) throw new Exception("empty");
        return text;
    }

    private static Map<String, String> fields(String op, String email, String password) {
        Map<String, String> m = new HashMap<>();
        m.put("op", op);
        if (email != null) m.put("email", email.trim());
        if (password != null) m.put("password", password);
        return m;
    }

    private static String netError() {
        return "اتصال به سرور My IP Hider برقرار نشد. اینترنت را چک کن و دوباره امتحان کن.";
    }

    public static Account login(String email, String password) {
        Account a = new Account();
        try {
            String text = request(fields("check", email, password));
            if (text.startsWith("OK")) {
                String[] p = text.split(":");
                a.ok = true;
                a.validDays = p.length > 1 ? parseInt(p[1]) : 0;
                a.totalDays = p.length > 2 ? parseInt(p[2]) : 0;
            } else {
                String code = text.contains(":") ? text.split(":")[1] : "-777";
                a.errorCode = parseInt(code);
                a.error = AUTH_ERRORS.containsKey(code) ? AUTH_ERRORS.get(code)
                        : "خطای ناشناخته از سرور My IP Hider؛ کمی بعد دوباره امتحان کن.";
            }
        } catch (Exception e) { a.error = netError(); }
        return a;
    }

    public static Account register(String email, String password) {
        Account a = new Account();
        try {
            String text = request(fields("add", email, password));
            if (!text.startsWith("OK")) {
                String code = text.contains(":") ? text.split(":")[1] : "-777";
                a.errorCode = parseInt(code);
                a.error = REGISTER_ERRORS.containsKey(code) ? REGISTER_ERRORS.get(code)
                        : "خطای ناشناخته از سرور My IP Hider؛ کمی بعد دوباره امتحان کن.";
                return a;
            }
            return login(email, password);
        } catch (Exception e) { a.error = netError(); return a; }
    }

    /** @return null on success, Persian error otherwise */
    public static String recover(String email) {
        try {
            String text = request(fields("recover", email, null));
            if (text.startsWith("ER")) return "چنین ایمیلی در My IP Hider ثبت نشده است.";
            return null;
        } catch (Exception e) { return netError(); }
    }

    public static Gateways fetchGateways(String email) {
        Gateways g = new Gateways();
        try {
            String paid = request(fields("listpaid", email, null));
            List<Gateway> premium = new java.util.ArrayList<>();
            if (paid.startsWith("ER")) {
                String code = paid.contains(":") ? paid.split(":")[1] : "";
                if ("-2".equals(code)) g.premiumLocked = true;
                else if ("-1".equals(code)) { g.error = "ایمیل معتبر نیست؛ دوباره وارد شو."; return g; }
                else { g.error = "گرفتن لیست سرورها ناموفق بود؛ کمی بعد دوباره امتحان کن."; return g; }
            } else {
                premium = Gateway.parseLines(paid, false);
            }
            List<Gateway> free = new java.util.ArrayList<>();
            try {
                String freeText = request(fields("listfree", null, null));
                if (!freeText.startsWith("ER")) free = Gateway.parseLines(freeText, true);
            } catch (Exception ignored) { }
            g.servers = Gateway.mergeSorted(free, premium);
            if (g.servers.isEmpty()) {
                g.error = "سروری از My IP Hider دریافت نشد؛ اشتراک یا اتصال اینترنت را چک کن.";
                return g;
            }
            g.ok = true;
            return g;
        } catch (Exception e) { g.error = netError(); return g; }
    }

    private static int parseInt(String s) {
        try { return Integer.parseInt(s.trim()); } catch (Exception e) { return 0; }
    }
}
