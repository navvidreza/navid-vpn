# Navid VPN — Android

نسخه اندروید Navid VPN: فقط بخش سرورهای My IP Hider (ورود/ثبت‌نام دستی با ایمیل خود کاربر،
لیست سرورهای رایگان/VIP، جستجو، تست پینگ هر سرور و «تست پینگ همه»، اتصال/قطع کل سیستم).
هیچ قابلیت اضافه‌ای ندارد و ایمیل رندوم/فیک ساخته نمی‌شود.

## معماری
- `VpnService` اندروید + موتور TUN متن‌باز hev-socks5-tunnel (در `jni/`)
- پل SOCKS5 محلی (`SocksBridge.java`) که ترافیک را با HTTP CONNECT و احراز هویت Basic
  (نام کاربری = ایمیل، رمز = رمز حساب) به پروکسی My IP Hider می‌فرستد؛
  گیت‌وی‌های دامنه‌دار با TLS به خود پروکسی وصل می‌شوند (HTTPS proxy، مثل اکستنشن).
- UDP فقط برای DNS پشتیبانی می‌شود (DNS-over-TCP از داخل پروکسی)؛ بقیه UDP رد می‌شود
  چون پروکسی HTTP نمی‌تواند UDP حمل کند.
- رمز حساب با AndroidKeyStore (AES-GCM) رمزنگاری و ذخیره می‌شود؛ ورود خودکار در اجرای بعدی.

## ساخت
نیازمند JDK 17 و Android SDK (platform 34 + build-tools) و NDK برای بخش native:
```
ndk-build NDK_PROJECT_PATH=. APP_BUILD_SCRIPT=jni/Android.mk NDK_APPLICATION_MK=jni/Application.mk APP_ABI="arm64-v8a armeabi-v7a x86_64" APP_PLATFORM=android-26
./build.sh   # خروجی: ~/workspace/your_files/Navid-VPN.apk
```

## تست
```
javac -d build/test-classes src/ir/navid/vpn/{Gateway,Api,Ping,SocksBridge}.java test/TestMain.java
java -Djava.net.preferIPv4Stack=true -cp build/test-classes TestMain
```
تست‌ها: پارس لیست سرورها، پینگ TCP، پل SOCKS5→HTTP CONNECT با احراز هویت و رله داده،
پاسخ UDP ASSOCIATE. (رله DNS روی UDP در VM سازنده به‌علت مسدود بودن UDP قابل تست نبود.)
