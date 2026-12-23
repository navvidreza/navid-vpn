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

        // 1b) DoH response parsing (chunked + content-length)
        byte[] dnsResp = {0x12, 0x34, (byte) 0x81, (byte) 0x80, 0, 1, 0, 0};
        String chunked = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n8\r\n";
        ByteArrayOutputStream cb = new ByteArrayOutputStream();
        cb.write(chunked.getBytes(StandardCharsets.US_ASCII)); cb.write(dnsResp);
        cb.write("\r\n0\r\n\r\n".getBytes(StandardCharsets.US_ASCII));
        check("doh chunked parse", Arrays.equals(SocksBridge.readHttpBody(new ByteArrayInputStream(cb.toByteArray())), dnsResp));
        ByteArrayOutputStream lb = new ByteArrayOutputStream();
        lb.write("HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\n".getBytes(StandardCharsets.US_ASCII));
        lb.write(dnsResp);
        check("doh content-length parse", Arrays.equals(SocksBridge.readHttpBody(new ByteArrayInputStream(lb.toByteArray())), dnsResp));

        // 1c) Error diagnostics never show "null" (v5.0 NetworkOnMainThread bug)
        check("describe null-message exception",
                SocksBridge.describe(new RuntimeException((String) null)).equals("RuntimeException"));
        check("describe with cause",
                SocksBridge.describe(new java.io.IOException("outer",
                        new java.net.ConnectException("refused"))).contains("ConnectException: refused"));
        check("parse status 407", SocksBridge.parseStatusCode("HTTP/1.1 407 Proxy Authentication Required") == 407);
        check("parse status null", SocksBridge.parseStatusCode(null) == 0);
        check("parse status garbage", SocksBridge.parseStatusCode("hello") == 0);
        // verify verdicts: 502-only = proxy reached, target failed -> do not block
        check("verify 502 does not block", SocksBridge.verifyError(java.util.Arrays.asList(
                new SocksBridge.ProxyException(502, "bad gateway"))) == null);
        check("verify 407 blocks with auth text", SocksBridge.verifyError(java.util.Arrays.asList(
                new SocksBridge.ProxyException(407, "auth"))) != null
                && SocksBridge.verifyError(java.util.Arrays.asList(
                        new SocksBridge.ProxyException(407, "auth"))).contains("احراز هویت"));
        check("verify transport failure blocks", SocksBridge.verifyError(java.util.Arrays.asList(
                new SocksBridge.ProxyException(0, "timeout"))) != null);
        check("verify 502+407 blocks", SocksBridge.verifyError(java.util.Arrays.asList(
                new SocksBridge.ProxyException(502, "x"),
                new SocksBridge.ProxyException(407, "y"))) != null);


        // 1d) QUIC fail-fast: hev source-address header parse + ICMP unreachable
        byte[] udpHdr = {0, 0, 0, 0x11,
                (byte) 198, 18, 0, 1, (byte) 0xC0, 0x01,          // src 198.18.0.1:49153
                8, 8, 8, 8, 0x01, (byte) 0xBB,                    // dst 8.8.8.8:443
                1, 2, 3};
        SocksBridge.UdpHeader h = SocksBridge.parseUdpHeader(udpHdr, udpHdr.length);
        check("parse src-addr udp header", h != null && h.srcPort == 49153
                && h.dstPort == 443 && h.headerLen == 16
                && h.srcIp[0] == (byte) 198 && h.dstIp[0] == 8);
        byte[] icmp = SocksBridge.buildIcmpPortUnreachable(h.srcIp, h.srcPort, h.dstIp, h.dstPort);
        check("icmp v4 type/code", icmp.length == 56 && icmp[20] == 3 && icmp[21] == 3);
        check("icmp v4 outer src=dst", icmp[12] == 8 && icmp[16] == (byte) 198);
        check("icmp v4 quoted ports", ((icmp[48] & 0xFF) << 8 | (icmp[49] & 0xFF)) == 49153
                && ((icmp[50] & 0xFF) << 8 | (icmp[51] & 0xFF)) == 443);
        check("icmp v4 checksums valid", SocksBridge.checksum(icmp, 0, 20) == 0
                && SocksBridge.checksum(icmp, 20, 36) == 0
                && SocksBridge.checksum(icmp, 28, 20) == 0);
        byte[] src6 = InetAddress.getByName("fd00::1").getAddress();
        byte[] dst6 = InetAddress.getByName("2001:4860:4860::8888").getAddress();
        byte[] icmp6 = SocksBridge.buildIcmpPortUnreachable(src6, 50000, dst6, 443);
        check("icmp v6 type/code", icmp6.length == 96 && icmp6[40] == 1 && icmp6[41] == 4);
        byte[] pseudo = new byte[96];
        System.arraycopy(icmp6, 8, pseudo, 0, 32);
        pseudo[34] = 0; pseudo[35] = 56; pseudo[39] = 58;
        System.arraycopy(icmp6, 40, pseudo, 40, 56);
        check("icmp v6 checksum valid", SocksBridge.checksum(pseudo, 0, 96) == 0);
        check("parse plain udp header", SocksBridge.parseUdpHeader(
                new byte[]{0,0,0,1,1,1,1,1,0,53,9}, 11).dstPort == 53);
        check("parse garbage udp header", SocksBridge.parseUdpHeader(new byte[]{1,2}, 2) == null);
        // v7.0 regression: DNS reply must use plain atyp 1 header, never echo 0x11
        byte[] dnsReq = {0,0,0,0x11,(byte)198,18,0,1,0x30,0x39,1,1,1,1,0,53,9,9};
        SocksBridge.UdpHeader dh = SocksBridge.parseUdpHeader(dnsReq, dnsReq.length);
        byte[] rh = SocksBridge.buildUdpResponseHeader(dh);
        check("dns reply plain header", rh.length == 10 && rh[3] == 1
                && rh[4] == 1 && rh[7] == 1 && rh[8] == 0 && rh[9] == 53);

        // DNS filter: AAAA/HTTPS/SVCB -> empty NOERROR, A untouched
        java.util.function.IntFunction<byte[]> mkQuery = qtype -> {
            byte[] q = new byte[12 + 13 + 4 + 11]; // hdr + www.youtube.com + type/class + EDNS OPT
            q[0] = 0x12; q[1] = 0x34; q[2] = 0x01; // RD
            q[5] = 1; q[11] = 1; // QDCOUNT=1 ARCOUNT=1
            byte[] name = {3,'w','w','w',7,'y','o','u','t','u','b','e',3,'c','o','m',0};
            System.arraycopy(name, 0, q, 12, name.length);
            int t = 12 + name.length;
            q[t] = (byte) (qtype >> 8); q[t + 1] = (byte) qtype; q[t + 3] = 1;
            q[t + 4] = 0; q[t + 5] = 0; q[t + 6] = 41; // OPT
            return q;
        };
        check("dns qtype A", SocksBridge.dnsQtype(mkQuery.apply(1)) == 1);
        check("dns qtype AAAA", SocksBridge.dnsQtype(mkQuery.apply(28)) == 28);
        check("dns qtype HTTPS", SocksBridge.dnsQtype(mkQuery.apply(65)) == 65);
        check("dns A not filtered", SocksBridge.filteredDnsResponse(mkQuery.apply(1)) == null);
        byte[] fr = SocksBridge.filteredDnsResponse(mkQuery.apply(28));
        check("dns AAAA empty NOERROR", fr != null && fr.length == 12 + 17 + 4
                && fr[0] == 0x12 && fr[1] == 0x34
                && (fr[2] & 0x80) != 0 && (fr[2] & 0x01) != 0 // QR + RD kept
                && (fr[3] & 0x80) != 0 && (fr[3] & 0x0F) == 0 // RA, NOERROR
                && fr[5] == 1 && fr[7] == 0 && fr[9] == 0 && fr[11] == 0);
        check("dns HTTPS filtered", SocksBridge.filteredDnsResponse(mkQuery.apply(65)) != null);
        check("dns SVCB filtered", SocksBridge.filteredDnsResponse(mkQuery.apply(64)) != null);
        check("dns garbage not filtered", SocksBridge.filteredDnsResponse(new byte[]{1,2,3}) == null
                && SocksBridge.dnsQtype(new byte[]{1,2,3}) == -1);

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

        SocksBridge.dohTls = false; // fake DoH over plain HTTP through fake proxy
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
            InputStream in = s.getInputStream();
            String head = readHead(in);
            String line = head.split("\r\n")[0];
            if (line.contains("127.0.0.1:" + echoPort)) seen[0] = head;
            OutputStream out = s.getOutputStream();
            out.write("HTTP/1.1 200 Connection Established\r\n\r\n".getBytes(StandardCharsets.US_ASCII));
            out.flush();
            if (line.contains(":443")) {
                // Fake DoH: read POST head + body, reply chunked DNS response (QR bit set)
                String post = readHead(in);
                int len = 0;
                for (String l : post.toLowerCase().split("\r\n"))
                    if (l.startsWith("content-length:")) len = Integer.parseInt(l.substring(15).trim());
                byte[] q = in.readNBytes(len);
                q[2] = (byte) 0x81; q[3] = (byte) 0x80;
                out.write(("HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\n"
                        + "Transfer-Encoding: chunked\r\n\r\n"
                        + Integer.toHexString(q.length) + "\r\n").getBytes(StandardCharsets.US_ASCII));
                out.write(q);
                out.write("\r\n0\r\n\r\n".getBytes(StandardCharsets.US_ASCII));
                out.flush();
                Thread.sleep(300);
            } else {
                Socket target = new Socket("127.0.0.1", echoPort);
                Thread t = new Thread(() -> {
                    try {
                        InputStream tin = target.getInputStream(); OutputStream o = s.getOutputStream();
                        byte[] b = new byte[4096]; int n;
                        while ((n = tin.read(b)) != -1) { o.write(b, 0, n); o.flush(); }
                    } catch (IOException ignored) { }
                }); t.setDaemon(true); t.start();
                OutputStream o = target.getOutputStream();
                byte[] b = new byte[4096]; int n;
                while ((n = in.read(b)) != -1) { o.write(b, 0, n); o.flush(); }
            }
        } catch (Exception ignored) { }
    }

    static String readHead(InputStream in) throws IOException {
        ByteArrayOutputStream buf = new ByteArrayOutputStream();
        int state = 0, b;
        while ((b = in.read()) != -1) {
            buf.write(b);
            if ((state == 0 || state == 2) && b == '\r') state++;
            else if ((state == 1 || state == 3) && b == '\n') { state++; if (state == 4) break; }
            else state = (b == '\r') ? 1 : 0;
        }
        return buf.toString(StandardCharsets.US_ASCII);
    }
}
