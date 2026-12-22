<div align="center">

<img src="windows/src/assets/logo.png" width="96" alt="لوگوی Navid VPN" />

# Navid VPN

**کلاینت VPN برای ویندوز و اندروید — اتصال کل سیستم به سرورهای My IP Hider**

[![Windows](https://img.shields.io/badge/Windows-Electron%20%2B%20sing--box-2563EB)](#نسخه-ویندوز)
[![Android](https://img.shields.io/badge/Android-VpnService-3DDC84)](#نسخه-اندروید)
[![License](https://img.shields.io/badge/License-Apache--2.0-blue)](LICENSE)

</div>

<div dir="rtl">

---

## این برنامه چیست؟

سرویس My IP Hider به‌صورت افزونه مرورگر عرضه می‌شود؛ یعنی فقط ترافیک مرورگر شما از سرورهایش عبور می‌کند. **Navid VPN** یک کلاینت مستقل و غیررسمی برای همان سرویس است: با حساب کاربری خودتان وارد می‌شوید، یک سرور انتخاب می‌کنید و **کل ترافیک سیستم** — همه برنامه‌ها، نه فقط مرورگر — از همان سرور عبور می‌کند.

> **توضیح شفاف:** این برنامه هیچ سرور اختصاصی ندارد و برای شما حساب کاربری نمی‌سازد. برای استفاده به حساب My IP Hider خودتان نیاز دارید (سرورهای رایگان، یا اشتراک برای سرورهای VIP). ورود و ثبت‌نام فقط با ایمیل واقعی خودتان انجام می‌شود؛ هیچ قابلیت ساخت حساب رندوم یا جعلی وجود ندارد.

## ویژگی‌ها

- 🌍 **لیست واقعی سرورها** — سرورهای رایگان و VIP با کشور و شهر، جست‌وجو و به‌روزرسانی
- ⚡ **تست پینگ** — پینگ جداگانه هر سرور، «تست پینگ همه»، انتخاب سریع‌ترین سرور و مرتب‌سازی بر اساس پینگ
- 🔐 **ذخیره امن اطلاعات ورود** — در ویندوز با DPAPI و در اندروید با Android Keystore (AES-GCM)؛ ورود خودکار در اجرای بعدی
- 🛡️ **Kill Switch و جلوگیری از نشت DNS** — در ویندوز با قوانین فایروال و DNS-over-HTTPS داخل تونل
- 🇮🇷 **رابط کاربری فارسی و راست‌چین** در هر دو نسخه، با لوگو و چیدمان یکسان
- 🧩 **ساده و بدون اضافه‌کاری** — وارد شو، سرور را انتخاب کن، وصل شو. همین.

<!-- اسکرین‌شات: docs/screenshot-windows.png و docs/screenshot-android.png را اضافه کنید و این بخش را فعال کنید
<p align="center">
  <img src="docs/screenshot-windows.png" width="640" alt="Navid VPN در ویندوز" />
  <img src="docs/screenshot-android.png" width="240" alt="Navid VPN در اندروید" />
</p>
-->

## نسخه ویندوز

رابط کاربری با Electron و تونل‌سازی با [sing-box](https://github.com/SagerNet/sing-box) و آداپتور TUN (Wintun با `auto_route`) انجام می‌شود و سرور انتخاب‌شده به‌عنوان خروجی پروکسی HTTP/HTTPS استفاده می‌شود. برای ساخت آداپتور TUN، مسیرها و قوانین فایروال، اجرا با دسترسی Administrator لازم است.

### ساخت نسخه ویندوز

```powershell
cd windows
npm install
npm run build            # ساخت رابط کاربری React
cd desktop
npm install
npm run fetch:core       # دانلود sing-box.exe و wintun.dll در resources/bin
npm run build:win        # ساخت نصاب NSIS با electron-builder
```

## نسخه اندروید

برنامه بومی جاوا: `VpnService` اندروید + موتور TUN متن‌باز [hev-socks5-tunnel](https://github.com/heiher/hev-socks5-tunnel) (داخل `android/jni/` با مجوز MIT) + یک پل SOCKS5 محلی که ترافیک را با HTTP CONNECT و احراز هویت Basic (نام کاربری = ایمیل شما) به سرور می‌فرستد؛ سرورهای دامنه‌ای مثل خود افزونه، با TLS به پروکسی وصل می‌شوند. UDP فقط برای DNS پشتیبانی می‌شود، چون پروکسی HTTP نمی‌تواند بقیه UDP را عبور دهد.

پیش‌نیاز ساخت: JDK 17، اندروید SDK (پلتفرم 34) و NDK:

```bash
cd android
ndk-build NDK_PROJECT_PATH=. APP_BUILD_SCRIPT=jni/Android.mk \
  APP_BUILD_SCRIPT=jni/Application.mk \
  APP_ABI="arm64-v8a armeabi-v7a x86_64" APP_PLATFORM=android-26
./build.sh
```

### تست‌های منطقی

تست تجزیه سرورها، پینگ و پل SOCKS5 به HTTP CONNECT:

```bash
cd android
javac -d build/test-classes src/ir/navid/vpn/{Gateway,Api,Ping,SocksBridge}.java test/TestMain.java
java -Djava.net.preferIPv4Stack=true -cp build/test-classes TestMain
```

## تکنولوژی‌ها

| پلتفرم | تکنولوژی |
|---|---|
| ویندوز | Electron، React 19، TypeScript، Vite، Tailwind CSS، sing-box + Wintun |
| اندروید | Java، Android VpnService، hev-socks5-tunnel (C)، Android Keystore |

## ساختار ریپو

```
windows/   برنامه Electron (رابط کاربری در src/، پروسه اصلی در desktop/ و پیکربندی sing-box)
android/   برنامه بومی اندروید (src/، res/، jni/ = hev-socks5-tunnel و test/)
```

## سلب مسئولیت

Navid VPN وابسته به My IP Hider / ProxyListPro نیست. همه سرورها متعلق به آن سرویس‌اند و تابع قوانین خودش هستند. از حساب کاربری خودتان استفاده کنید و قوانین سرویس را رعایت کنید.

## مجوز

[Apache-2.0](LICENSE). کامپوننت‌های شخص ثالث مجوز خودشان را دارند: hev-socks5-tunnel با مجوز MIT (فایل `android/jni/LICENSE`) و sing-box و Wintun هنگام ساخت دانلود می‌شوند و داخل این ریپو نیستند.

</div>

---

## English summary

**Navid VPN** is an unofficial, system-wide VPN client for Windows (Electron + sing-box TUN/Wintun) and Android (native `VpnService` + hev-socks5-tunnel) for the My IP Hider service. Sign in with your own account, test server pings, pick the fastest gateway, and tunnel all system traffic — not just the browser. Persian RTL UI, kill switch, DNS-leak protection, and secure credential storage (DPAPI / Android Keystore). It has no servers of its own and creates no accounts; you need your own My IP Hider account.

---

<div dir="rtl" align="center">

ساخته‌شده توسط [نویدرضا نصیری](https://github.com/navvidreza) ⭐ اگر به کارت آمد، به ریپو استار بده!

</div>
