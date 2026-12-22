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
import java.util.Base64;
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

    private final String proxyHost; private final int proxyPort; private final boolean proxyTls;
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

    /** Open a TCP stream to targetHost:targetPort through the upstream proxy. */
    public Socket connectUpstream(String targetHost, int targetPort) throws IOException {
        Socket raw = new Socket();
        protector.protect(raw);
        raw.connect(new InetSocketAddress(proxyHost, proxyPort), 15000);
        raw.setTcpNoDelay(true);
        Socket s = raw;
        if (proxyTls) {
            SSLSocketFactory f = (SSLSocketFactory) SSLSocketFactory.getDefault();
            SSLSocket tls = (SSLSocket) f.createSocket(raw, proxyHost, proxyPort, true);
            SSLParameters p = tls.getSSLParameters();
            try { p.setServerNames(java.util.Collections.singletonList(new SNIHostName(proxyHost))); }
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
        String status = readHeaders(s.getInputStream());
        if (status == null || !status.contains(" 200")) {
            try { s.close(); } catch (IOException ignored) { }
            throw new IOException("proxy CONNECT failed: " + status);
        }
        return s;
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
        Socket dnsTcp = null;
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
                    if (dnsTcp == null || dnsTcp.isClosed()) {
                        dnsTcp = connectUpstream(dstHost, 53);
                        dnsTcp.setSoTimeout(10000);
                    }
                    OutputStream dout = dnsTcp.getOutputStream();
                    dout.write((qLen >> 8) & 0xFF); dout.write(qLen & 0xFF);
                    dout.write(data, off, qLen); dout.flush();
                    InputStream din = dnsTcp.getInputStream();
                    int hi = din.read(), lo = din.read();
                    if (hi < 0 || lo < 0) throw new IOException("dns eof");
                    int rLen = (hi << 8) | lo;
                    byte[] resp = new byte[rLen];
                    int read = 0;
                    while (read < rLen) {
                        int n = din.read(resp, read, rLen - read);
                        if (n < 0) throw new IOException("dns eof");
                        read += n;
                    }
                    // Wrap: reuse request header (rsv/frag/atyp/addr/port) + response
                    byte[] outPkt = new byte[off + rLen];
                    System.arraycopy(data, 0, outPkt, 0, off);
                    System.arraycopy(resp, 0, outPkt, off, rLen);
                    udp.send(new DatagramPacket(outPkt, outPkt.length,
                            pkt.getAddress(), pkt.getPort()));
                } catch (IOException e) {
                    if (dnsTcp != null) { try { dnsTcp.close(); } catch (IOException ignored) { } dnsTcp = null; }
                }
            }
        } catch (IOException ignored) {
        } finally {
            if (dnsTcp != null) try { dnsTcp.close(); } catch (IOException ignored) { }
            udp.close();
            try { control.close(); } catch (IOException ignored) { }
        }
    }
}
