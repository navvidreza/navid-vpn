package ir.navid.vpn;

import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.List;

/** One My IP Hider gateway server. Pure Java (unit-testable on JVM). */
public final class Gateway {
    public final String countryCode;
    public final String countryName;
    public final String cityName;
    public final String host;        // IP host from list
    public final int port;
    public final String domainHost;  // nullable; domain gateway = HTTPS proxy (TLS to proxy)
    public final int domainPort;
    public final boolean isFree;
    public volatile Long pingMs;     // null = untested, -1 = failed

    public Gateway(String cc, String country, String city, String host, int port,
                   String domainHost, int domainPort, boolean isFree) {
        this.countryCode = cc; this.countryName = country; this.cityName = city;
        this.host = host; this.port = port;
        this.domainHost = domainHost; this.domainPort = domainPort;
        this.isFree = isFree;
    }

    public String id() { return (isFree ? "free-" : "vip-") + host + ":" + port; }
    /** Host actually connected to (domain gateway preferred, like the extension). */
    public String connectHost() { return domainHost != null ? domainHost : host; }
    public int connectPort() { return domainHost != null ? domainPort : port; }
    /** Domain gateways are HTTPS proxies: TLS to the proxy itself. */
    public boolean useTls() { return domainHost != null; }
    public String title() {
        return cityName != null && !cityName.isEmpty() ? countryName + ", " + cityName : countryName;
    }
    public String flag() {
        if (countryCode == null || countryCode.length() != 2) return "🌐";
        String cc = countryCode.toUpperCase();
        int a = Character.codePointAt(cc, 0), b = Character.codePointAt(cc, 1);
        if (a < 'A' || a > 'Z' || b < 'A' || b > 'Z') return "🌐";
        return new String(Character.toChars(0x1F1E6 + a - 'A'))
             + new String(Character.toChars(0x1F1E6 + b - 'A'));
    }

    /** Parse listpaid/listfree lines: cc|Country, City|ip:port|domain:port */
    public static List<Gateway> parseLines(String text, boolean isFree) {
        List<Gateway> out = new ArrayList<>();
        if (text == null) return out;
        for (String raw : text.split("\\r?\\n")) {
            String line = raw.trim();
            if (line.isEmpty()) continue;
            String[] parts = line.split("\\|", -1);
            if (parts.length < 3) continue;
            String[] cc = parts[1].split(", ", 2);
            String[] hp = parts[2].split(":", 2);
            if (hp.length < 2 || hp[0].isEmpty()) continue;
            int port;
            try { port = Integer.parseInt(hp[1].trim()); } catch (NumberFormatException e) { continue; }
            String domainHost = null; int domainPort = 0;
            if (parts.length >= 4 && !parts[3].trim().isEmpty()) {
                String[] dp = parts[3].trim().split(":", 2);
                if (dp.length == 2 && !dp[0].isEmpty()) {
                    try { domainPort = Integer.parseInt(dp[1].trim()); domainHost = dp[0]; }
                    catch (NumberFormatException ignored) { }
                }
            }
            out.add(new Gateway(parts[0].trim().toLowerCase(), cc[0].trim(),
                    cc.length > 1 ? cc[1].trim() : "", hp[0].trim(), port,
                    domainHost, domainPort, isFree));
        }
        return out;
    }

    public static List<Gateway> mergeSorted(List<Gateway> free, List<Gateway> premium) {
        List<Gateway> all = new ArrayList<>(free);
        all.addAll(premium);
        Collections.sort(all, Comparator.comparing((Gateway g) -> g.countryName + g.cityName));
        return all;
    }
}
