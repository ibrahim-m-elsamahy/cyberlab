#!/usr/bin/env bash
# Build CyberLab Phone APK v1.7 by hand (no Gradle).
# The signing keystore is intentionally outside this public repo.
# Required env:
#   CYBERLAB_KEYSTORE=/path/to/existing.keystore
#   CYBERLAB_KEYSTORE_PASS=...
# Optional env: CYBERLAB_TOOLS, CYBERLAB_OUT_APK
set -euo pipefail

ROOT="$(cd "$(dirname "$0")" && pwd)"
REPO="$(cd "$ROOT/.." && pwd)"
TOOLS="${CYBERLAB_TOOLS:-$HOME/workspace/tools}"
export JAVA_HOME="$TOOLS/jdk17"
export PATH="$JAVA_HOME/bin:$PATH"
export JAVA_TOOL_OPTIONS="-Xmx512m"

ANDROID_JAR="$TOOLS/android-sdk/platforms/android-35/android.jar"
BT="$TOOLS/android-sdk/build-tools/35.0.0"
OUT_APK="${CYBERLAB_OUT_APK:-$HOME/workspace/your_files/cyberlab/CyberLab_Phone_v1.7.apk}"
KEYSTORE="${CYBERLAB_KEYSTORE:-$HOME/workspace/cyberlab-android/debug.keystore}"

if [ ! -f "$KEYSTORE" ]; then
  echo "Signing keystore missing: $KEYSTORE" >&2
  echo "Refusing to generate a new signer; updates would not install over existing CyberLab." >&2
  exit 1
fi
if [ -z "${CYBERLAB_KEYSTORE_PASS:-}" ]; then
  echo "Set CYBERLAB_KEYSTORE_PASS in the environment." >&2
  exit 1
fi

cd "$ROOT"
rm -rf build assets
mkdir -p build/classes build/dex build/compiled assets/css assets/js
cp "$REPO/index.html" assets/
cp "$REPO/css/styles.css" assets/css/
cp "$REPO/js/logic.js" assets/js/
cp "$REPO/js/app.js" assets/js/
cp "$REPO/manifest.json" assets/
cp "$REPO/icon.svg" assets/

echo "== javac =="
javac -encoding UTF-8 -source 8 -target 8 -bootclasspath "$ANDROID_JAR" \
  -d build/classes src/com/ibrahim/cyberlab/MainActivity.java

echo "== d8 =="
"$BT/d8" --lib "$ANDROID_JAR" --min-api 26 --output build/dex \
  $(find build/classes -name '*.class')

echo "== aapt2 compile/link =="
"$BT/aapt2" compile --dir res -o build/compiled/res.zip
"$BT/aapt2" link -o build/unsigned.apk \
  -I "$ANDROID_JAR" \
  --manifest AndroidManifest.xml \
  -A assets \
  build/compiled/res.zip

(cd build/dex && zip -q -0 ../unsigned.apk classes.dex)
"$BT/zipalign" -f -p 4 build/unsigned.apk build/aligned.apk
mkdir -p "$(dirname "$OUT_APK")"
"$BT/apksigner" sign --ks "$KEYSTORE" \
  --ks-pass "pass:$CYBERLAB_KEYSTORE_PASS" \
  --key-pass "pass:$CYBERLAB_KEYSTORE_PASS" \
  --out "$OUT_APK" build/aligned.apk

echo "== verify =="
"$BT/apksigner" verify --verbose --print-certs "$OUT_APK"
"$BT/zipalign" -c -p 4 "$OUT_APK"
"$BT/aapt2" dump badging "$OUT_APK" | head -5
sha256sum "$OUT_APK"
ls -lh "$OUT_APK"
