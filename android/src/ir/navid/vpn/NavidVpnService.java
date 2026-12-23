package ir.navid.vpn;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.net.VpnService;
import android.os.Build;
import android.os.ParcelFileDescriptor;
import hev.htproxy.TProxyService;
import java.io.File;
import java.io.FileOutputStream;
import java.io.FileWriter;
import java.net.DatagramSocket;
import java.net.Socket;

/**
 * Android VpnService: TUN (hev-socks5-tunnel) -> local SOCKS5 bridge ->
 * My IP Hider HTTP(S) proxy. Only the servers panel feature set, nothing else.
 */
public class NavidVpnService extends VpnService {
    public static final String ACTION_START = "ir.navid.vpn.START";
    public static final String ACTION_STOP = "ir.navid.vpn.STOP";
    public static volatile boolean running = false;
    public static volatile boolean connecting = false;
    public static volatile String connectedTitle = null;
    public static volatile String lastError = null;
    public static volatile Runnable stateListener = null;

    private volatile ParcelFileDescriptor tunFd;
    private volatile SocksBridge bridge;
    private volatile int generation = 0;

    private static void notifyState() {
        Runnable r = stateListener;
        if (r != null) r.run();
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        if (intent != null && ACTION_STOP.equals(intent.getAction())) {
            generation++;
            connecting = false;
            stopTunnel();
            stopSelf();
            notifyState();
            return START_NOT_STICKY;
        }
        if (intent == null) return START_NOT_STICKY;
        String host = intent.getStringExtra("host");
        int port = intent.getIntExtra("port", 3128);
        boolean tls = intent.getBooleanExtra("tls", false);
        String email = intent.getStringExtra("email");
        String password = intent.getStringExtra("password");
        String title = intent.getStringExtra("title");
        String fbHost = intent.getStringExtra("fallbackHost");
        int fbPort = intent.getIntExtra("fallbackPort", 0);
        // startForeground must happen promptly on the main thread; the
        // network work (bridge.verify() socket connect + DNS) MUST NOT:
        // Android throws NetworkOnMainThreadException (message == null)
        // for socket/DNS operations on the main thread, which is exactly
        // the «اتصال برقرار نشد: null» failure Navid saw in v5.0.
        startForeground(1, buildNotification(title));
        final int gen = ++generation;
        connecting = true;
        lastError = null;
        notifyState();
        Thread worker = new Thread(() -> {
            try {
                startTunnel(gen, host, port, tls, email, password, fbHost, fbPort);
                if (gen != generation) { stopTunnel(); return; }
                running = true;
                connecting = false;
                connectedTitle = title;
                lastError = null;
            } catch (Exception e) {
                if (gen != generation) return;
                lastError = "اتصال برقرار نشد: " + SocksBridge.describe(e);
                running = false;
                connecting = false;
                connectedTitle = null;
                stopTunnel();
                stopSelf();
            }
            notifyState();
        }, "vpn-connect");
        worker.setDaemon(true);
        worker.start();
        return START_STICKY;
    }

    private void startTunnel(int gen, String host, int port, boolean tls, String email,
                             String password, String fbHost, int fbPort)
            throws Exception {
        stopTunnel();
        bridge = new SocksBridge(host, port, tls, email, password, new SocksBridge.Protector() {
            public boolean protect(Socket s) { return NavidVpnService.this.protect(s); }
            public boolean protect(DatagramSocket s) { return NavidVpnService.this.protect(s); }
        });
        if (fbHost != null && fbPort > 0
                && !(fbHost.equals(host) && fbPort == port && !tls))
            bridge.setFallback(fbHost, fbPort);
        bridge.start();
        bridge.verify(); // fail loudly instead of Connected-with-no-internet (worker thread!)
        if (gen != generation) throw new Exception("اتصال لغو شد");

        Builder builder = new Builder();
        builder.setSession("Navid VPN");
        builder.setMtu(1400);
        builder.addAddress("198.18.0.1", 32);
        builder.addRoute("0.0.0.0", 0);
        builder.addAddress("fd00::1", 128);
        builder.addRoute("::", 0);
        builder.addDnsServer("1.1.1.1");
        builder.addDnsServer("8.8.8.8");
        try { builder.addDisallowedApplication(getPackageName()); }
        catch (PackageManager.NameNotFoundException ignored) { }
        if (Build.VERSION.SDK_INT >= 29) builder.setMetered(false);
        tunFd = builder.establish();
        if (tunFd == null) throw new Exception("مجوز VPN داده نشد");
        // Let the bridge inject ICMP port-unreachable for non-DNS UDP
        // (QUIC) so Chrome falls back to TCP instead of erroring.
        final FileOutputStream tunOut =
                new FileOutputStream(tunFd.getFileDescriptor());
        bridge.setPacketSink(packet -> {
            synchronized (tunOut) { tunOut.write(packet); tunOut.flush(); }
        });
        if (gen != generation) throw new Exception("اتصال لغو شد");

        File conf = new File(getFilesDir(), "hev.yml");
        try (FileWriter w = new FileWriter(conf)) {
            w.write("tunnel:\n  mtu: 1400\n  ipv4: 198.18.0.1\n  ipv6: 'fd00::1'\n"
                    + "socks5:\n  port: " + bridge.listenPort + "\n  address: 127.0.0.1\n"
                    + "  udp: 'udp'\n  source-address: true\n"
                    + "misc:\n  log-level: warn\n  connect-timeout: 10000\n");
        }
        boolean ok = TProxyService.TProxyStartService(conf.getAbsolutePath(), tunFd.getFd());
        if (!ok) throw new Exception("موتور تونل شروع نشد");
    }

    private void stopTunnel() {
        try { TProxyService.TProxyStopService(); } catch (Throwable ignored) { }
        if (bridge != null) { bridge.stop(); bridge = null; }
        if (tunFd != null) {
            try { tunFd.close(); } catch (Exception ignored) { }
            tunFd = null;
        }
        running = false;
        connectedTitle = null;
    }

    @Override
    public void onRevoke() {
        generation++;
        connecting = false;
        stopTunnel();
        notifyState();
        stopSelf();
    }

    @Override
    public void onDestroy() {
        generation++;
        connecting = false;
        stopTunnel();
        notifyState();
        super.onDestroy();
    }

    private Notification buildNotification(String title) {
        NotificationManager nm = getSystemService(NotificationManager.class);
        if (Build.VERSION.SDK_INT >= 26) {
            nm.createNotificationChannel(new NotificationChannel(
                    "navidvpn", "Navid VPN", NotificationManager.IMPORTANCE_LOW));
        }
        Intent open = new Intent(this, MainActivity.class);
        PendingIntent pi = PendingIntent.getActivity(this, 0, open,
                PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);
        Notification.Builder b = Build.VERSION.SDK_INT >= 26
                ? new Notification.Builder(this, "navidvpn")
                : new Notification.Builder(this);
        return b.setContentTitle("Navid VPN متصل است")
                .setContentText(title != null ? title : "")
                .setSmallIcon(R.drawable.ic_stat_vpn)
                .setContentIntent(pi)
                .setOngoing(true)
                .build();
    }
}
