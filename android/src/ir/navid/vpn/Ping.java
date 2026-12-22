package ir.navid.vpn;

import java.net.InetSocketAddress;
import java.net.Socket;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

/** TCP-connect latency test per gateway (same idea as Windows v3). Pure Java. */
public final class Ping {
    public interface Progress { void onResult(Gateway g); void onDone(int fastestIndex); }

    /** @return latency ms, or -1 on failure/timeout */
    public static long tcpPing(String host, int port, int timeoutMs) {
        long start = System.nanoTime();
        try (Socket s = new Socket()) {
            s.connect(new InetSocketAddress(host, port), timeoutMs);
            return Math.max(1, (System.nanoTime() - start) / 1_000_000);
        } catch (Exception e) {
            return -1;
        }
    }

    public static void pingAll(List<Gateway> servers, Progress progress) {
        ExecutorService pool = Executors.newFixedThreadPool(12);
        AtomicInteger remaining = new AtomicInteger(servers.size());
        if (servers.isEmpty()) { progress.onDone(-1); return; }
        for (Gateway g : servers) {
            pool.execute(() -> {
                g.pingMs = tcpPing(g.connectHost(), g.connectPort(), 3000);
                progress.onResult(g);
                if (remaining.decrementAndGet() == 0) {
                    pool.shutdown();
                    int best = -1; long bestMs = Long.MAX_VALUE;
                    for (int i = 0; i < servers.size(); i++) {
                        Long ms = servers.get(i).pingMs;
                        if (ms != null && ms >= 0 && ms < bestMs) { bestMs = ms; best = i; }
                    }
                    progress.onDone(best);
                }
            });
        }
        pool.shutdown();
        try { pool.awaitTermination(60, TimeUnit.SECONDS); } catch (InterruptedException ignored) { }
    }
}
