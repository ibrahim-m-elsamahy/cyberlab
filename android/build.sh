#!/usr/bin/env bash
# Build CyberLab_Phone_v1.4.apk by hand (no Gradle).
# Tools live in ~/workspace/tools (Temurin JDK 17 + Android platform 35 / build-tools 35).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")" && pwd)"
TOOLS="$HOME/workspace/tools"
export JAVA_HOME="$TOOLS/jdk17"
export PATH="$JAVA_HOME/bin:$PATH"
export JAVA_TOOL_OPTIONS="-Xmx512m"

ANDROID_JAR="$TOOLS/android-sdk/platforms/android-35/android.jar"
BT="$TOOLS/android-sdk/build-tools/35.0.0"
SRC="$HOME/workspace/your_files/cyberlab/CyberLabPhone"
OUT_APK="$HOME/workspace/your_files/cyberlab/CyberLab_Phone_v1.4.apk"

cd "$ROOT"
rm -rf build
mkdir -p build/classes build/dex build/compiled

# Refresh web assets from the phone source so the APK always carries the latest copy.
mkdir -p assets/css assets/js
cp "$SRC/index.html" assets/
cp "$SRC/css/styles.css" assets/css/
cp "$SRC/js/logic.js" assets/js/
cp "$SRC/js/app.js" assets/js/
cp "$SRC/manifest.json" assets/
cp "$SRC/icon.svg" assets/

echo "== javac =="
javac -encoding UTF-8 -source 8 -target 8 -bootclasspath "$ANDROID_JAR" -d build/classes \
  src/com/ibrahim/cyberlab/MainActivity.java

echo "== d8 =="
"$BT/d8" --lib "$ANDROID_JAR" --min-api 26 --output build/dex \
  $(find build/classes -name '*.class')

echo "== aapt2 compile =="
"$BT/aapt2" compile --dir res -o build/compiled/res.zip

echo "== aapt2 link =="
"$BT/aapt2" link -o build/unsigned.apk \
  -I "$ANDROID_JAR" \
  --manifest AndroidManifest.xml \
  -A assets \
  build/compiled/res.zip

echo "== add classes.dex (stored) =="
(cd build/dex && zip -q -0 ../unsigned.apk classes.dex)

echo "== zipalign =="
"$BT/zipalign" -f -p 4 build/unsigned.apk build/aligned.apk

if [ ! -f debug.keystore ]; then
  echo "== generate debug keystore (kept for future updates) =="
  keytool -genkeypair -keystore debug.keystore -alias androiddebugkey \
    -keyalg RSA -keysize 2048 -validity 10000 \
    -storepass android -keypass android \
    -dname "CN=Android Debug,O=Android,C=US" >/dev/null 2>&1
fi

echo "== apksigner sign =="
"$BT/apksigner" sign --ks debug.keystore \
  --ks-pass pass:android --key-pass pass:android \
  --out "$OUT_APK" build/aligned.apk

echo "Built: $OUT_APK"
ls -lh "$OUT_APK"
