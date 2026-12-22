# Navid VPN

**Navid VPN** (v3, formerly "IP Hider Tunnel") is a Windows desktop application that routes **all Windows system traffic** through the **My IP Hider** gateway servers. The UI is intentionally minimal: sign in with your own My IP Hider email, see subscription days remaining, ping-test the servers (TCP connect time, per-server or all at once, fastest highlighted, optional sort by ping), pick a server, and connect/disconnect. Kill switch and DNS leak protection are always on internally; there is no manual proxy form or extra pages.

Instead of relying on a browser-only PAC script, it uses the **sing-box** core with a **Wintun** virtual TUN adapter (`auto_route` + `strict_route`), enforces **DNS leak protection**, preserves **LAN/private network access**, and implements a **fail-closed Kill Switch**.

---

## Architecture Overview

```text
+-------------------------------------------------------------------+
|                     Windows Applications                          |
|         (Chrome, Discord, Terminal, Games, System Updates)        |
+---------------------------------+---------------------------------+
                                  |
                                  v
+-------------------------------------------------------------------+
|                 Wintun Virtual Adapter (NavidVPNTun)               |
|         sing-box TUN inbound (auto_route=true, strict_route=true) |
+---------------------------------+---------------------------------+
                                  |
          +-----------------------+-----------------------+
          | Rule 1: DNS (port 53) | Rule 2: Private/LAN   | Rule 3: Final
          v                       v                       v
  [dns_out -> tcp://1.1.1.1]  [direct_out]         [proxy_out]
  Detoured via proxy_out      192.168.0.0/16       HTTP CONNECT or SOCKS5
  (Zero DNS leak!)            10.0.0.0/8           with Username/Password
                              172.16.0.0/12               |
                                  |                       |
                                  +-----------+-----------+
                                              |
                                              v
                            Physical NIC (auto_detect_interface)
                                              |
             +--------------------------------+--------------------------------+
             | If proxy drops unexpectedly while Kill Switch is armed:         |
             | 1) sing-box route.final has NO direct_out fallback              |
             | 2) Electron engages Windows Firewall (netsh) public-IP block    |
             |    keeping ONLY LAN, loopback, and proxy IP reachable           |
             +-----------------------------------------------------------------+
```

### Key Security & Networking Guarantees

1. **System-Wide Wintun TUN (`auto_route` + `strict_route`)**:
   - Captures all IPv4/IPv6 system traffic at Layer 3.
   - `auto_detect_interface: true` binds outbound proxy sockets directly to the physical NIC to prevent routing loops.
2. **Zero DNS Leak**:
   - Rule 1 intercepts all `protocol: dns` and `port: 53` traffic **before** LAN bypass rules (preventing leaks even when Windows still points DNS at `192.168.1.1`).
   - Queries are resolved via `tcp://1.1.1.1` (or `8.8.8.8` / `9.9.9.9`) detoured through `proxy_out`. Using TCP DNS guarantees compatibility over both **HTTP CONNECT** and **SOCKS5** proxies.
   - Only the proxy server's own domain (if non-IP) and `.local`/`.lan` suffixes use `dns_local` to bootstrap the tunnel.
3. **LAN / Private Range Bypass**:
   - `ip_is_private: true` routes `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.0.0/16`, multicast, and optional custom CIDRs directly via `direct_out`.
4. **Two-Layer Fail-Closed Kill Switch**:
   - **Core Layer**: `route.final` points strictly to `proxy_out` (never falls back to `direct_out`). In HTTP proxy mode, non-DNS UDP (such as QUIC/WebRTC) is blocked so browsers cannot bypass the proxy over UDP.
   - **OS Firewall Layer**: `desktop/killSwitch.ts` monitors proxy reachability and `sing-box.exe` process health. If the proxy drops unexpectedly while connected, it creates `NavidVPNTunnel_KillSwitch_Block_IPv4` / `IPv6` rules via `netsh advfirewall` blocking all public internet traffic while keeping LAN and the proxy IP reachable until you click **Disconnect**.
5. **Encrypted Credential Storage**:
   - Passwords are never hardcoded or saved in plaintext. On Windows, `desktop/secureStorage.ts` encrypts the proxy password using Electron `safeStorage` (**Windows DPAPI**). Temporary `runtime-config.json` is deleted as soon as the tunnel stops.

---

## Project Structure

```text
├── shared/
│   ├── types.ts                 # Shared IPC & settings interfaces
│   └── singboxConfig.ts         # sing-box JSON generator, validator & PAC parser
├── src/                         # React + Vite + Tailwind GUI
│   ├── App.tsx
│   ├── lib/runtimeBridge.ts     # Electron IPC / Web Preview abstraction
│   └── components/
│       ├── Sidebar.tsx
│       ├── TunnelDashboard.tsx  # Connect/Disconnect, PAC importer, Before/After IP
│       ├── LogViewer.tsx        # Live log stream with filter & search
│       ├── ConfigInspector.tsx  # Live JSON inspector & exporter
│       └── PersianGuide.tsx     # In-app Persian RTL instructions
└── desktop/                     # Windows Electron main process & builder
    ├── main.ts                  # Window lifecycle, UAC check, IPC handlers
    ├── preload.ts               # Context-isolated bridge
    ├── singboxManager.ts        # sing-box.exe process & proxy heartbeat manager
    ├── killSwitch.ts            # Windows Firewall (netsh) fail-closed rules
    ├── secureStorage.ts         # Windows DPAPI safeStorage persistence
    ├── ipChecker.ts             # Public IP check & HTTP/SOCKS5 auth tester
    ├── electron-builder.yml     # NSIS installer & Portable .exe config (requireAdministrator)
    └── scripts/download-singbox.mjs
```

---

## How to Build & Run on Windows

### Prerequisites
- Windows 10 or Windows 11 (x64)
- [Node.js 20+](https://nodejs.org/)

### Step-by-step Build Commands

```bash
# 1. Install UI dependencies and build the React frontend
npm install
npm run build

# 2. Install Electron & builder dependencies
cd desktop
npm install

# 3. Download official sing-box.exe and wintun.dll into desktop/resources/bin/
npm run fetch:core

# 4. Run in development mode (open PowerShell/Terminal as Administrator!)
npm run dev

# 5. Build Windows NSIS installer and Portable .exe into desktop/release/
npm run build:win
```

---

## راهنمای کامل فارسی (پیدا کردن اطلاعات افزونه، اجرا با Admin و ساخت فایل exe)

### ۱. پیدا کردن آدرس پروکسی، پورت، نام کاربری و رمز عبور از افزونه My IP Hider

افزونه کروم **My IP Hider** ترافیک مرورگر را از طریق یک اسکریپت PAC به یک سرور پروکسی HTTP یا SOCKS5 همراه با احراز هویت (Username / Password) هدایت می‌کند. برای استخراج این اطلاعات:

1. ابتدا در مرورگر کروم به افزونه **My IP Hider** متصل شوید و سرور/کشور دلخواه را فعال کنید.
2. وارد آدرس `chrome://extensions` شوید و گزینه **Developer mode** (در بالا سمت راست) را روشن کنید.
3. در کارت مربوط به افزونه **My IP Hider** روی لینک آبی **`service worker`** (یا `background page`) کلیک کنید تا پنجره DevTools باز شود.
4. در تب **Console** دستور زیر را اجرا کنید تا تنظیمات پروکسی و محتوای فایل PAC نمایش داده شود:
   ```js
   chrome.proxy.settings.get({}, (cfg) => console.log(JSON.stringify(cfg, null, 2)));
   ```
5. در خروجی، مقدار `pacScript.data` یا `rules.singleProxy` را بررسی کنید؛ معمولاً عبارتی شبیه به `PROXY 185.x.x.x:8080` یا `SOCKS5 host.domain.com:1080` می‌بینید. همین خط را می‌توانید مستقیم در دکمه **Import from PAC / URL** داخل برنامه وارد کنید تا نوع پروکسی، Host و Port پر شود.
6. برای پیدا کردن **Username** و **Password**:
   - در همان پنجره DevTools، در تب Console دستور زیر را اجرا کنید تا داده‌های ذخیره‌شده افزونه نمایش داده شود:
     ```js
     chrome.storage.local.get(null, (data) => console.log(data));
     ```
   - یا کلیدهای `Ctrl + Shift + F` را در DevTools بزنید و عبارت `onAuthRequired` یا `authCredentials` را جستجو کنید.
   - همچنین در تب **Network** هنگام باز کردن یک سایت HTTP، اگر هدر `Proxy-Authorization: Basic ...` را دیدید، رشته Base64 بعد از `Basic` را با دستور `atob("...")` در Console رمزگشایی کنید تا `username:password` نمایش داده شود.

### ۲. نحوه اجرای برنامه با دسترسی Administrator در ویندوز

ساخت اینترفیس مجازی **Wintun**، تغییر جدول Route ویندوز (`auto_route` / `strict_route`) و اعمال فایروال **Kill Switch** نیازمند دسترسی مدیر سیستم (Administrator) است:

- **در فایل نصبی / اجرایی نهایی (`.exe`):** فایل `desktop/electron-builder.yml` مقدار `requestedExecutionLevel: requireAdministrator` دارد؛ بنابراین ویندوز هنگام اجرای برنامه به صورت خودکار پنجره UAC را برای تایید دسترسی Admin نمایش می‌دهد.
- **در حالت توسعه (`npm run dev`):** ترمینال PowerShell یا CMD را با راست‌کلیک و انتخاب **Run as administrator** باز کنید و سپس `npm run dev` را اجرا کنید. اگر فراموش کنید، دکمه **Relaunch as Administrator** در منوی کناری برنامه ظاهر می‌شود.

### ۳. تست و اتصال

1. نوع پروکسی (**HTTP / HTTPS** یا **SOCKS5**)، **Host**، **Port**، **Username** و **Password** را وارد کنید.
2. روی **Test Proxy Auth** کلیک کنید تا برنامه قبل از تغییر مسیر ترافیک ویندوز، صحت اتصال و نام کاربری/رمز عبور و IP خروجی را آزمایش کند.
3. روی **Save Settings** کلیک کنید (رمز عبور با **Windows DPAPI** رمزنگاری می‌شود).
4. پس از ثبت **Baseline IP**، روی **Connect Tunnel** کلیک کنید و با **Check IP Now** تغییر IP عمومی کل سیستم ویندوز را تایید کنید.
