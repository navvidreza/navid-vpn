#!/bin/bash
# Manual APK build (no Gradle): aapt2 -> javac -> d8 -> zipalign -> apksigner
set -euo pipefail
cd "$(dirname "$0")"
export JAVA_HOME="${JAVA_HOME:-/usr/lib/jvm/java-17-openjdk}"
export PATH="$JAVA_HOME/bin:$PATH"
SDK="${ANDROID_SDK:-$HOME/Android/Sdk}"
BT="$SDK/build-tools/android-14"
AJAR="$SDK/platforms/android-34/android.jar"
OUT=build
rm -rf "$OUT/apk" && mkdir -p "$OUT/apk" "$OUT/gen" "$OUT/classes"

echo "== aapt2 compile/link =="
"$BT/aapt2" compile --dir res -o "$OUT/apk/res.zip"
"$BT/aapt2" link -o "$OUT/apk/base.apk" -I "$AJAR" \
  --manifest AndroidManifest.xml --java "$OUT/gen" \
  --min-sdk-version 26 --target-sdk-version 34 --version-code 6 --version-name 6.0 \
  "$OUT/apk/res.zip"

echo "== javac =="
find src "$OUT/gen" -name '*.java' > "$OUT/sources.txt"
"$JAVA_HOME/bin/javac" -encoding UTF-8 -source 17 -target 17 \
  -cp "$AJAR" -d "$OUT/classes" @"$OUT/sources.txt"

echo "== d8 =="
"$BT/d8" --lib "$AJAR" --min-api 26 --output "$OUT/apk" \
  $(find "$OUT/classes" -name '*.class')

echo "== package =="
cd "$OUT/apk"
zip -q base.apk classes.dex
for abi in arm64-v8a armeabi-v7a x86_64; do
  mkdir -p "lib/$abi"
  cp "../../libs/$abi/libhev-socks5-tunnel.so" "lib/$abi/"
  zip -q base.apk "lib/$abi/libhev-socks5-tunnel.so"
done
cd ../..
"$BT/zipalign" -f 4 "$OUT/apk/base.apk" "$OUT/apk/aligned.apk"

echo "== sign (debug key) =="
KS="$OUT/debug.keystore"
if [ ! -f "$KS" ]; then
  "$JAVA_HOME/bin/keytool" -genkeypair -keystore "$KS" -storepass android -keypass android \
    -alias navidvpn -keyalg RSA -keysize 2048 -validity 10000 \
    -dname "CN=Navid VPN,O=Navid,C=IR" >/dev/null 2>&1
fi
mkdir -p .
"$BT/apksigner" sign --ks "$KS" --ks-pass pass:android --key-pass pass:android \
  --out ./Navid-VPN.apk "$OUT/apk/aligned.apk"
"$BT/apksigner" verify --verbose ./Navid-VPN.apk | head -5
"$BT/aapt2" dump badging ./Navid-VPN.apk | head -8
ls -la ./Navid-VPN.apk
