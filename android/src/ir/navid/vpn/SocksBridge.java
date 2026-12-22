package ir.navid.vpn;

import java.io.BufferedInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import javax.net.ssl.SNIHostName;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;

/**
 * Local SOCKS5 server (127.0.0.1) that forwards to the My IP Hider HTTP(S) proxy.
 * hev-socks5-tunnel sends TUN traffic here; TCP goes via HTTP CONNECT with
 * Basic auth (username=email, password=account password). Domain gateways use
 * TLS to the proxy itself (HTTPS proxy), exactly like the extension.
 * UDP: only DNS (port 53) is relayed, as DNS-over-TCP through the proxy;
 * other UDP is dropped (HTTP proxies cannot carry UDP).
 * Pure Java; socket protection (VpnService.protect) is injected.
 */
public final class SocksBridge {
    public interface Protector { boolean protect(Socket s); boolean protect(DatagramSocket s); }
    public static final Protector NO_PROTECT = new Protector() {
        public boolean protect(Socket s) { return true; }
        public boolean protect(DatagramSocket s) { return true; }
    };

    /** Proxy failure carrying the HTTP status (0 = transport/TLS/DNS failure). */
    public static final class ProxyException extends IOException {
        public final int status;
        public ProxyException(int status, String message) { super(message); this.status = status; }
        public ProxyException(int status, String message, Throwable cause) {
            super(message, cause); this.status = status;
        }
    }

    /** Diagnostic text for any throwable; never returns "null". */
    public static String describe(Throwable e) {
        if (e == null) return "خطای نامشخص";
        StringBuilder sb = new StringBuilder();
        Throwable cur = e;
        int depth = 0;
        while (cur != null && depth < 4) {
            if (depth > 0) sb.append(" ← ");
            sb.append(cur.getClass().getSimpleName());
            String m = cur.getMessage();
            if (m != null && !m.trim().isEmpty() && !"null".equals(m.trim()))
                sb.append(": ").append(m.trim());
            cur = cur.getCause();
            depth++;
        }
        return sb.toString();
    }

    private final String proxyHost; private final int proxyPort; private final boolean proxyTls;
    private String fallbackHost; private int fallbackPort;
    private volatile boolean primaryBad = false;
    // DoH endpoint (package-private so JVM tests can point it at a fake).
    static String dohHost = "1.1.1.1"; static int dohPort = 443;
    static String dohSni = "cloudflare-dns.com"; public static boolean dohTls = true;
    private final String authHeader;
    private final Protector protector;
    private ServerSocket server;
    private ExecutorService pool;
    private volatile boolean running;
    public int listenPort;

    public SocksBridge(String proxyHost, int proxyPort, boolean proxyTls,
                       String email, String password, Protector protector) {
        this.proxyHost = proxyHost; this.proxyPort = proxyPort; this.proxyTls = proxyTls;
        this.authHeader = "Basic " + Base64.getEncoder().encodeToString(
                (email + ":" + password).getBytes(StandardCharsets.UTF_8));
        this.protector = protector != null ? protector : NO_PROTECT;
    }

    /** Plain-HTTP IP gateway to retry when the TLS domain gateway fails. */
    public void setFallback(String host, int port) { fallbackHost = host; fallbackPort = port; }

    public synchronized void start() throws IOException {
        server = new ServerSocket();
        server.setReuseAddress(true);
        server.bind(new InetSocketAddress("127.0.0.1", 0));
        listenPort = server.getLocalPort();
        pool = Executors.newCachedThreadPool(r -> {
            Thread t = new Thread(r, "socks-bridge"); t.setDaemon(true); return t;
        });
        running = true;
        Thread accept = new Thread(() -> {
            while (running) {
                try {
                    Socket c = server.accept();
                    pool.execute(() -> handle(c));
                } catch (IOException e) {
                    if (running) { /* transient */ }
                }
            }
        }, "socks-accept");
        accept.setDaemon(true);
        accept.start();
    }

    public synchronized void stop() {
        running = false;
        try { if (server != null) server.close(); } catch (IOException ignored) { }
        if (pool != null) pool.shutdownNow();
    }

    private boolean fallbackUsable() {
        return fallbackHost != null && fallbackPort > 0
                && !(fallbackHost.equals(proxyHost) && fallbackPort == proxyPort && !proxyTls);
    }

    /** Open a TCP stream to targetHost:targetPort through the upstream proxy. */
    public Socket connectUpstream(String targetHost, int targetPort) throws IOException {
        return connectUpstream(targetHost, targetPort, 15000);
    }

    public Socket connectUpstream(String targetHost, int targetPort, int timeoutMs)
            throws IOException {
        if (!fallbackUsable())
            return connectVia(proxyHost, proxyPort, proxyTls, targetHost, targetPort, timeoutMs);
        // Try the currently preferred gateway first, then the other one.
        // Only switch preference when the other gateway actually succeeds,
        // so one transient/probe failure does not poison the primary.
        IOException firstError;
        if (!primaryBad) {
            try { return connectVia(proxyHost, proxyPort, proxyTls, targetHost, targetPort, timeoutMs); }
            catch (IOException e) { firstError = e; }
            try {
                Socket s = connectVia(fallbackHost, fallbackPort, false, targetHost, targetPort, timeoutMs);
                primaryBad = true;
                return s;
            } catch (IOException e2) { throw combine(firstError, e2); }
        } else {
            try { return connectVia(fallbackHost, fallbackPort, false, targetHost, targetPort, timeoutMs); }
            catch (IOException e) { firstError = e; }
            try {
                Socket s = connectVia(proxyHost, proxyPort, proxyTls, targetHost, targetPort, timeoutMs);
                primaryBad = false;
                return s;
            } catch (IOException e2) { throw combine(firstError, e2); }
        }
    }

    private static ProxyException combine(IOException a, IOException b) {
        int sa = a instanceof ProxyException ? ((ProxyException) a).status : 0;
        int sb = b instanceof ProxyException ? ((ProxyException) b).status : 0;
        int status = (sa == 407 || sb == 407) ? 407 : (sa != 0 ? sa : sb);
        return new ProxyException(status,
                "هر دو درگاه ناموفق — درگاه اول: " + describe(a)
                        + " | درگاه دوم: " + describe(b), b);
    }

    /**
     * Verify proxy + auth before claiming Connected. Tries several targets
     * (hostname first: some proxies reject CONNECT to a bare IP) through
     * both gateways. A proxy HTTP response proving the gateway+auth were
     * reached but the probe target failed upstream (502/503/504) does not
     * block connecting; 407 (auth) / 403 (forbidden) and pure transport
     * failures do. MUST be called off the Android main thread.
     */
    public void verify() throws IOException {
        String[] targets = {"cloudflare-dns.com", "www.google.com", "1.1.1.1"};
        List<IOException> failures = new ArrayList<>();
        for (String t : targets) {
            try {
                Socket s = connectUpstream(t, 443, 8000);
                s.close();
                return;
            } catch (IOException e) {
                failures.add(e);
                int st = e instanceof ProxyException ? ((ProxyException) e).status : 0;
                if (st == 407 || st == 403) break; // auth/forbidden: more probes won't help
            }
        }
        String error = verifyError(failures);
        if (error != null) throw new ProxyException(
                failures.isEmpty() ? 0
                        : (failures.get(failures.size() - 1) instanceof ProxyException
                                ? ((ProxyException) failures.get(failures.size() - 1)).status : 0),
                error);
    }

    /**
     * Pure verdict for verify(): null = do not block (some probe reached the
     * proxy and only the probe target failed upstream), else Persian error
     * text with full diagnostics. Unit-testable.
     */
    public static String verifyError(List<IOException> failures) {
        boolean proxyReachedTargetFailed = false;
        StringBuilder detail = new StringBuilder();
        for (IOException e : failures) {
            int st = e instanceof ProxyException ? ((ProxyException) e).status : 0;
            if (st == 502 || st == 503 || st == 504) proxyReachedTargetFailed = true;
            if (detail.length() > 0) detail.append(" | ");
            detail.append(describe(e));
        }
        boolean authOrForbidden = false;
        for (IOException e : failures) {
            int st = e instanceof ProxyException ? ((ProxyException) e).status : 0;
            if (st == 407 || st == 403) authOrForbidden = true;
        }
        if (proxyReachedTargetFailed && !authOrForbidden) return null;
        if (authOrForbidden)
            return "پروکسی احراز هویت را رد کرد (اشتراک یا رمز) — " + detail;
        return "به سرور پروکسی وصل نشد — " + detail;
    }

    private Socket connectVia(String gwHost, int gwPort, boolean gwTls,
                              String targetHost, int targetPort, int timeoutMs)
            throws IOException {
        String gw = gwHost + ":" + gwPort + (gwTls ? " (TLS)" : " (plain)");
        Socket raw = new Socket();
        protector.protect(raw);
        Socket s = raw;
        try {
            raw.connect(new InetSocketAddress(gwHost, gwPort), timeoutMs);
            raw.setTcpNoDelay(true);
            raw.setSoTimeout(timeoutMs);
            if (gwTls) {
                SSLSocketFactory f = (SSLSocketFactory) SSLSocketFactory.getDefault();
                SSLSocket tls = (SSLSocket) f.createSocket(raw, gwHost, gwPort, true);
                SSLParameters p = tls.getSSLParameters();
                try { p.setServerNames(java.util.Collections.singletonList(new SNIHostName(gwHost))); }
                catch (Exception ignored) { }
                p.setEndpointIdentificationAlgorithm("HTTPS");
                tls.setSSLParameters(p);
                tls.startHandshake();
                s = tls;
            }
            String target = targetHost.contains(":") && !targetHost.startsWith("[")
                    ? "[" + targetHost + "]" : targetHost;
            String req = "CONNECT " + target + ":" + targetPort + " HTTP/1.1\r\n"
                    + "Host: " + target + ":" + targetPort + "\r\n"
                    + "Proxy-Authorization: " + authHeader + "\r\n"
                    + "Proxy-Connection: Keep-Alive\r\n\r\n";
            OutputStream out = s.getOutputStream();
            out.write(req.getBytes(StandardCharsets.US_ASCII));
            out.flush();
            String statusLine = readHeaders(s.getInputStream());
            int code = parseStatusCode(statusLine);
            if (code != 200) {
                throw new ProxyException(code, "CONNECT " + target + ":" + targetPort
                        + " از درگاه " + gw + " رد شد: "
                        + (statusLine == null || statusLine.isEmpty()
                                ? "پروکسی پاسخی نداد (اتصال بسته شد)" : statusLine));
            }
            s.setSoTimeout(0);
            return s;
        } catch (ProxyException e) {
            try { s.close(); } catch (IOException ignored) { }
            throw e;
        } catch (IOException | RuntimeException e) {
            try { s.close(); } catch (IOException ignored) { }
            throw new ProxyException(0, "درگاه " + gw + " ← " + targetHost + ":" + targetPort
                    + " : " + describe(e), e);
        }
    }

    public static int parseStatusCode(String statusLine) {
        if (statusLine == null) return 0;
        String[] parts = statusLine.trim().split("\\s+");
        if (parts.length >= 2) {
            try { return Integer.parseInt(parts[1]); } catch (NumberFormatException ignored) { }
        }
        return 0;
    }

    /** Read HTTP response headers byte-wise so no tunneled bytes are consumed. */
    private static String readHeaders(InputStream in) throws IOException {
        ByteArrayOutputStream buf = new ByteArrayOutputStream();
        int state = 0; // progress matching \r\n\r\n
        int b;
        while ((b = in.read()) != -1) {
            buf.write(b);
            if (buf.size() > 16384) throw new IOException("proxy headers too large");
            if ((state == 0 || state == 2) && b == '\r') state++;
            else if ((state == 1 || state == 3) && b == '\n') { state++; if (state == 4) break; }
            else state = (b == '\r') ? 1 : 0;
        }
        String text = buf.toString("US-ASCII");
        int nl = text.indexOf("\r\n");
        return nl >= 0 ? text.substring(0, nl) : text.trim();
    }

    private void handle(Socket client) {
        try {
            client.setSoTimeout(30000);
            DataInputStream in = new DataInputStream(new BufferedInputStream(client.getInputStream()));
            OutputStream out = client.getOutputStream();
            int ver = in.readUnsignedByte();
            int nMethods = in.readUnsignedByte();
            byte[] methods = new byte[nMethods];
            in.readFully(methods);
            if (ver != 5) { client.close(); return; }
            out.write(new byte[]{5, 0});
            out.flush();
            int v2 = in.readUnsignedByte();
            int cmd = in.readUnsignedByte();
            in.readUnsignedByte(); // rsv
            int atyp = in.readUnsignedByte();
            String host = readAddress(in, atyp);
            int port = in.readUnsignedShort();
            if (v2 != 5 || host == null) { reply(out, 1); client.close(); return; }
            if (cmd == 1) { // CONNECT
                if (host.contains(":")) { reply(out, 5); client.close(); return; } // IPv6: fail fast, apps fall back to IPv4
                Socket upstream;
                try { upstream = connectUpstream(host, port); }
                catch (IOException e) { reply(out, 5); client.close(); return; }
                reply(out, 0);
                client.setSoTimeout(0);
                relay(client, upstream);
            } else if (cmd == 3) { // UDP ASSOCIATE
                handleUdpAssociate(client, in, out);
            } else {
                reply(out, 7);
                client.close();
            }
        } catch (IOException ignored) {
            try { client.close(); } catch (IOException ignored2) { }
        }
    }

    private static String readAddress(DataInputStream in, int atyp) throws IOException {
        switch (atyp) {
            case 1: {
                byte[] b = new byte[4]; in.readFully(b);
                return InetAddress.getByAddress(b).getHostAddress();
            }
            case 3: {
                int len = in.readUnsignedByte();
                byte[] b = new byte[len]; in.readFully(b);
                return new String(b, StandardCharsets.UTF_8);
            }
            case 4: {
                byte[] b = new byte[16]; in.readFully(b);
                return InetAddress.getByAddress(b).getHostAddress();
            }
            default: return null;
        }
    }

    private static void reply(OutputStream out, int code) throws IOException {
        out.write(new byte[]{5, (byte) code, 0, 1, 127, 0, 0, 1, 0, 0});
        out.flush();
    }

    private void relay(Socket a, Socket b) {
        Thread t = new Thread(() -> pump(a, b), "relay-up");
        t.setDaemon(true); t.start();
        pump(b, a);
        try { a.close(); } catch (IOException ignored) { }
        try { b.close(); } catch (IOException ignored) { }
    }

    private static void pump(Socket from, Socket to) {
        byte[] buf = new byte[16384];
        try {
            InputStream in = from.getInputStream();
            OutputStream out = to.getOutputStream();
            int n;
            while ((n = in.read(buf)) != -1) { out.write(buf, 0, n); out.flush(); }
        } catch (IOException ignored) { }
        try { to.shutdownOutput(); } catch (IOException ignored) { }
    }

    /** UDP associate: relay DNS (port 53) as DNS-over-TCP via the proxy. */
    private void handleUdpAssociate(Socket control, DataInputStream controlIn, OutputStream controlOut)
            throws IOException {
        DatagramSocket udp = new DatagramSocket(new InetSocketAddress("127.0.0.1", 0));
        protector.protect(udp);
        int p = udp.getLocalPort();
        controlOut.write(new byte[]{5, 0, 0, 1, 127, 0, 0, 1, (byte) (p >> 8), (byte) p});
        controlOut.flush();
        // Keep session alive until control connection closes.
        Thread watcher = new Thread(() -> {
            try { while (controlIn.read() != -1) { } } catch (IOException ignored) { }
            udp.close();
        }, "udp-watch");
        watcher.setDaemon(true); watcher.start();

        byte[] buf = new byte[4096];
        try {
            while (!udp.isClosed()) {
                DatagramPacket pkt = new DatagramPacket(buf, buf.length);
                udp.receive(pkt);
                byte[] data = pkt.getData();
                int len = pkt.getLength();
                if (len < 10) continue;
                int atyp = data[3] & 0xFF;
                int off; String dstHost; int dstPort;
                if (atyp == 1) {
                    dstHost = (data[4] & 0xFF) + "." + (data[5] & 0xFF) + "."
                            + (data[6] & 0xFF) + "." + (data[7] & 0xFF);
                    off = 8;
                } else if (atyp == 4) {
                    byte[] b = new byte[16]; System.arraycopy(data, 4, b, 0, 16);
                    dstHost = InetAddress.getByAddress(b).getHostAddress();
                    off = 20;
                } else if (atyp == 3) {
                    int dl = data[4] & 0xFF;
                    dstHost = new String(data, 5, dl, StandardCharsets.UTF_8);
                    off = 5 + dl;
                } else continue;
                if (len < off + 2) continue;
                dstPort = ((data[off] & 0xFF) << 8) | (data[off + 1] & 0xFF);
                off += 2;
                if (dstPort != 53) continue; // non-DNS UDP cannot go through HTTP proxy
                int qLen = len - off;
                try {
                    byte[] query = new byte[qLen];
                    System.arraycopy(data, off, query, 0, qLen);
                    byte[] resp = dohQuery(query);
                    byte[] outPkt = new byte[off + resp.length];
                    System.arraycopy(data, 0, outPkt, 0, off);
                    System.arraycopy(resp, 0, outPkt, off, resp.length);
                    udp.send(new DatagramPacket(outPkt, outPkt.length,
                            pkt.getAddress(), pkt.getPort()));
                } catch (IOException ignored) { }
            }
        } catch (IOException ignored) {
        } finally {
            udp.close();
            try { control.close(); } catch (IOException ignored) { }
        }
    }

    /**
     * DNS-over-HTTPS through the proxy (CONNECT dohHost:443). HTTP proxies
     * reject CONNECT to port 53, so DNS-over-TCP to 1.1.1.1:53 blackholes —
     * the same root cause as the Windows build. DoH on 443 goes through.
     */
    byte[] dohQuery(byte[] query) throws IOException {
        Socket s = connectUpstream(dohHost, dohPort);
        try {
            s.setSoTimeout(10000);
            Socket stream = s;
            if (dohTls) {
                SSLSocketFactory f = (SSLSocketFactory) SSLSocketFactory.getDefault();
                SSLSocket tls = (SSLSocket) f.createSocket(s, dohSni, dohPort, true);
                SSLParameters p = tls.getSSLParameters();
                try { p.setServerNames(java.util.Collections.singletonList(new SNIHostName(dohSni))); }
                catch (Exception ignored) { }
                p.setEndpointIdentificationAlgorithm("HTTPS");
                tls.setSSLParameters(p);
                tls.startHandshake();
                stream = tls;
            }
            OutputStream out = stream.getOutputStream();
            String head = "POST /dns-query HTTP/1.1\r\nHost: " + dohSni + "\r\n"
                    + "Content-Type: application/dns-message\r\n"
                    + "Accept: application/dns-message\r\n"
                    + "Content-Length: " + query.length + "\r\nConnection: close\r\n\r\n";
            out.write(head.getBytes(StandardCharsets.US_ASCII));
            out.write(query);
            out.flush();
            return readHttpBody(stream.getInputStream());
        } finally {
            try { s.close(); } catch (IOException ignored) { }
        }
    }

    /** Read an HTTP/1.1 response body (Content-Length or chunked). */
    public static byte[] readHttpBody(InputStream in) throws IOException {
        ByteArrayOutputStream headBuf = new ByteArrayOutputStream();
        int state = 0, b;
        while ((b = in.read()) != -1) {
            headBuf.write(b);
            if (headBuf.size() > 16384) throw new IOException("headers too large");
            if ((state == 0 || state == 2) && b == '\r') state++;
            else if ((state == 1 || state == 3) && b == '\n') { state++; if (state == 4) break; }
            else state = (b == '\r') ? 1 : 0;
        }
        String head = headBuf.toString("US-ASCII");
        if (!head.contains(" 200")) throw new IOException("DoH failed: " + head.split("\r\n")[0]);
        String lower = head.toLowerCase();
        ByteArrayOutputStream body = new ByteArrayOutputStream();
        if (lower.contains("transfer-encoding: chunked")) {
            while (true) {
                String line = readLine(in);
                int size = Integer.parseInt(line.trim().split(";")[0], 16);
                if (size == 0) { readLine(in); break; }
                byte[] chunk = new byte[size];
                int read = 0;
                while (read < size) { int n = in.read(chunk, read, size - read); if (n < 0) throw new IOException("eof"); read += n; }
                body.write(chunk);
                readLine(in); // trailing CRLF
            }
        } else {
            int len = -1;
            for (String line : lower.split("\r\n"))
                if (line.startsWith("content-length:")) len = Integer.parseInt(line.substring(15).trim());
            byte[] buf = new byte[4096];
            int n;
            while ((n = in.read(buf)) != -1) {
                body.write(buf, 0, n);
                if (len >= 0 && body.size() >= len) break;
            }
        }
        if (body.size() == 0) throw new IOException("empty DoH response");
        return body.toByteArray();
    }

    private static String readLine(InputStream in) throws IOException {
        ByteArrayOutputStream buf = new ByteArrayOutputStream();
        int b;
        while ((b = in.read()) != -1) {
            if (b == '\n') break;
            if (b != '\r') buf.write(b);
        }
        return buf.toString("US-ASCII");
    }
}
