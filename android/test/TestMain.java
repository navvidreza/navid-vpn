import ir.navid.vpn.Gateway;
import ir.navid.vpn.Ping;
import ir.navid.vpn.SocksBridge;
import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.util.*;

/** JVM tests: gateway parsing, ping, SOCKS5->HTTP CONNECT bridge, DNS-over-TCP relay. */
public class TestMain {
    static int passed = 0, failed = 0;
    static void check(String name, boolean ok) {
        System.out.println((ok ? "PASS " : "FAIL ") + name);
        if (ok) passed++; else failed++;
    }

    public static void main(String[] args) throws Exception {
        // 1) Gateway parsing (real list format)
        String sample = "de|Germany, Berlin|144.76.243.97:110|berlin.proxylistpro.com:110\n"
                + "us|United States, Miami|1.2.3.4:3128|miami-free.my-safe-net.com:3128\n"
                + "gb|United Kingdom, London|5.6.7.8:8080|\n"
                + "badline\n\n";
        List<Gateway> vip = Gateway.parseLines(sample, false);
        check("parse count=3", vip.size() == 3);
        check("domain gateway tls", vip.get(0).useTls() && vip.get(0).connectHost().equals("berlin.proxylistpro.com"));
        check("ip gateway no tls", !vip.get(2).useTls() && vip.get(2).connectPort() == 8080);
        check("title", vip.get(1).title().equals("United States, Miami"));
        check("flag", vip.get(0).flag().length() >= 2);
        List<Gateway> merged = Gateway.mergeSorted(
                Gateway.parseLines("us|United States, Miami|1.1.1.1:3128|m:3128", true), vip);
        check("merge free+vip", merged.size() == 4 && merged.stream().anyMatch(g -> g.isFree));

        // 2) Ping against local server + dead port
        ServerSocket ss = new ServerSocket(0, 50, InetAddress.getByName("127.0.0.1"));
        long ms = Ping.tcpPing("127.0.0.1", ss.getLocalPort(), 2000);
        check("ping local ok (" + ms + "ms)", ms >= 0);
        ss.close();
        check("ping dead fails", Ping.tcpPing("10.255.255.1", 65000, 800) == -1);

        // 3) Fake upstream HTTP proxy + echo target; SOCKS5 client through bridge
        ServerSocket echo = new ServerSocket(0, 50, InetAddress.getByName("127.0.0.1"));
        Thread echoT = new Thread(() -> {
            try {
                Socket s = echo.accept();
                InputStream in = s.getInputStream(); OutputStream out = s.getOutputStream();
                byte[] b = new byte[1024]; int n;
                while ((n = in.read(b)) != -1) { out.write(b, 0, n); out.flush(); }
            } catch (IOException ignored) { }
        }); echoT.setDaemon(true); echoT.start();

        String[] seenConnect = new String[1];
        ServerSocket fakeProxy = new ServerSocket(0, 50, InetAddress.getByName("127.0.0.1"));
        Thread proxyT = new Thread(() -> {
            try {
                // handle CONNECT to echo, and CONNECT to fake DNS (second conn)
                for (int i = 0; i < 2; i++) {
                    Socket s = fakeProxy.accept();
                    new Thread(() -> handleFakeProxy(s, echo.getLocalPort(), seenConnect)).start();
                }
            } catch (IOException ignored) { }
        }); proxyT.setDaemon(true); proxyT.start();

        SocksBridge bridge = new SocksBridge("127.0.0.1", fakeProxy.getLocalPort(), false,
                "user@example.com", "secret123", SocksBridge.NO_PROTECT);
        bridge.start();

        // SOCKS5 CONNECT to 127.0.0.1:echoPort
        try (Socket c = new Socket("127.0.0.1", bridge.listenPort)) {
            OutputStream out = c.getOutputStream(); InputStream in = c.getInputStream();
            out.write(new byte[]{5, 1, 0}); out.flush();
            byte[] r = in.readNBytes(2);
            System.out.println("greeting bytes="+java.util.Arrays.toString(r)); check("socks greeting", r[0] == 5 && r[1] == 0);
            int ep = echo.getLocalPort();
            out.write(new byte[]{5, 1, 0, 1, 127, 0, 0, 1, (byte) (ep >> 8), (byte) ep}); out.flush();
            byte[] rep = in.readNBytes(10);
            check("socks connect reply ok", rep[1] == 0);
            out.write("hello-navid".getBytes(StandardCharsets.UTF_8)); out.flush();
            byte[] back = in.readNBytes(11);
            check("data relayed", new String(back, StandardCharsets.UTF_8).equals("hello-navid"));
        }
        check("upstream CONNECT + Basic auth",
                seenConnect[0] != null && seenConnect[0].startsWith("CONNECT 127.0.0.1:")
                && seenConnect[0].contains("Proxy-Authorization: Basic "
                + Base64.getEncoder().encodeToString("user@example.com:secret123".getBytes(StandardCharsets.UTF_8))));

        // 4) UDP associate DNS relay (fake DNS-over-TCP upstream returns fixed answer)
        try (Socket c = new Socket("127.0.0.1", bridge.listenPort)) {
            OutputStream out = c.getOutputStream(); InputStream in = c.getInputStream();
            out.write(new byte[]{5, 1, 0}); out.flush(); in.readNBytes(2);
            out.write(new byte[]{5, 3, 0, 1, 0, 0, 0, 0, 0, 0}); out.flush();
            byte[] rep = in.readNBytes(10);
            int udpPort = ((rep[8] & 0xFF) << 8) | (rep[9] & 0xFF);
            check("udp associate reply", rep[1] == 0 && udpPort > 0);
            DatagramSocket udp = new DatagramSocket();
            byte[] query = new byte[]{0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0,
                    7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0, 0, 1, 0, 1};
            ByteArrayOutputStream pkt = new ByteArrayOutputStream();
            pkt.write(new byte[]{0, 0, 0, 1, 1, 1, 1, 1, 0, 53});
            pkt.write(query);
            try {
                udp.send(new DatagramPacket(pkt.toByteArray(), pkt.size(),
                        InetAddress.getByName("127.0.0.1"), udpPort));
            } catch (java.net.SocketException e) {
                System.out.println("SKIP dns udp relay (UDP blocked in this VM: " + e.getMessage() + ")");
                udp.close(); bridge.stop();
                System.out.println("RESULT passed=" + passed + " failed=" + failed);
                System.exit(failed == 0 ? 0 : 1);
            }
            udp.setSoTimeout(5000);
            byte[] buf = new byte[2048];
            DatagramPacket resp = new DatagramPacket(buf, buf.length);
            udp.receive(resp);
            // header 10 bytes + DNS response whose first bytes echo query id
            check("dns udp relay", resp.getLength() > 10
                    && buf[10] == 0x12 && buf[11] == 0x34);
            udp.close();
        }
        bridge.stop();
        System.out.println("RESULT passed=" + passed + " failed=" + failed);
        System.exit(failed == 0 ? 0 : 1);
    }

    static void handleFakeProxy(Socket s, int echoPort, String[] seen) {
        try {
            BufferedReader r = new BufferedReader(new InputStreamReader(s.getInputStream(), StandardCharsets.US_ASCII));
            String line = r.readLine();
            StringBuilder headers = new StringBuilder(line == null ? "" : line);
            String h;
            while ((h = r.readLine()) != null && !h.isEmpty()) headers.append("\n").append(h);
            if (line != null && line.contains("127.0.0.1:" + echoPort)) seen[0] = headers.toString();
            OutputStream out = s.getOutputStream();
            out.write("HTTP/1.1 200 Connection Established\r\n\r\n".getBytes(StandardCharsets.US_ASCII));
            out.flush();
            if (line != null && line.contains(":53")) {
                // DNS-over-TCP: read length+query, reply same id with QR bit
                InputStream in = s.getInputStream();
                int hi = in.read(), lo = in.read();
                int len = (hi << 8) | lo;
                byte[] q = in.readNBytes(len);
                q[2] = (byte) 0x81; q[3] = (byte) 0x80;
                out.write((len >> 8) & 0xFF); out.write(len & 0xFF);
                out.write(q); out.flush();
                Thread.sleep(500);
            } else {
                Socket target = new Socket("127.0.0.1", echoPort);
                Thread t = new Thread(() -> {
                    try {
                        InputStream in = target.getInputStream(); OutputStream o = s.getOutputStream();
                        byte[] b = new byte[4096]; int n;
                        while ((n = in.read(b)) != -1) { o.write(b, 0, n); o.flush(); }
                    } catch (IOException ignored) { }
                }); t.setDaemon(true); t.start();
                InputStream in = s.getInputStream(); OutputStream o = target.getOutputStream();
                byte[] b = new byte[4096]; int n;
                // NOTE: BufferedReader may have buffered; test payload is sent after reply, so safe here
                while ((n = in.read(b)) != -1) { o.write(b, 0, n); o.flush(); }
            }
        } catch (Exception ignored) { }
    }
}
