#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
APP_DIR="$ROOT_DIR/switcher_app"
RUNTIME_DIR="$ROOT_DIR/container_runtime"
OUT_APK="$ROOT_DIR/out/MagicOS10-S23FE-Switcher.apk"

SDK_ROOT="${ANDROID_HOME:-/home/jaydenokougha/Android/Sdk}"
BUILD_TOOLS="$SDK_ROOT/build-tools/36.0.0"
PLATFORM_JAR="$SDK_ROOT/platforms/android-36/android.jar"
JAVAC="$ROOT_DIR/tools/jdk/javac"
KEYTOOL="/usr/lib/jvm/java-25-openjdk/bin/keytool"

for tool in "$BUILD_TOOLS/aapt2" "$BUILD_TOOLS/d8" "$BUILD_TOOLS/zipalign" "$BUILD_TOOLS/apksigner" "$PLATFORM_JAR" "$JAVAC" "$KEYTOOL"; do
    if [ ! -e "$tool" ]; then
        echo "ERROR: missing required build tool: $tool" >&2
        exit 1
    fi
done

if [ ! -f "$RUNTIME_DIR/services_patched.jar" ] || [ ! -f "$RUNTIME_DIR/oneos_switch.sh" ]; then
    echo "ERROR: container_runtime is incomplete; run prepare_container_runtime.py first" >&2
    exit 1
fi

BUILD_WORK="$ROOT_DIR/work/apk_build"
rm -rf "$BUILD_WORK"
mkdir -p "$BUILD_WORK/res_flat" "$BUILD_WORK/gen" "$BUILD_WORK/classes" "$BUILD_WORK/dex" "$BUILD_WORK/assets/container"

cp -a "$RUNTIME_DIR/." "$BUILD_WORK/assets/container/"
cp "$APP_DIR/stage-image.sh" "$APP_DIR/check-magicos-apex.sh" "$APP_DIR/seed-guest-apn.sh" \
    "$APP_DIR/prepare-samsung-nfc.sh" "$BUILD_WORK/assets/container/"
python3 "$ROOT_DIR/scripts/pack_container_apex.py" \
    "$ROOT_DIR/out/MagicOS10_S23FE_r11q.img" "$BUILD_WORK/assets/container"

"$BUILD_TOOLS/aapt2" compile --dir "$APP_DIR/res" -o "$BUILD_WORK/res_flat/"
"$BUILD_TOOLS/aapt2" link \
    -I "$PLATFORM_JAR" \
    --manifest "$APP_DIR/AndroidManifest.xml" \
    --java "$BUILD_WORK/gen" \
    -A "$BUILD_WORK/assets" \
    -o "$BUILD_WORK/unaligned.apk" \
    "$BUILD_WORK/res_flat/"*.flat

mapfile -t JAVA_SRCS < <(find "$APP_DIR/src" "$BUILD_WORK/gen" -name "*.java" | sort)
"$JAVAC" -source 17 -target 17 -cp "$PLATFORM_JAR" -d "$BUILD_WORK/classes" "${JAVA_SRCS[@]}"

mapfile -t CLASS_FILES < <(find "$BUILD_WORK/classes" -name "*.class" | sort)
"$BUILD_TOOLS/d8" --min-api 31 --lib "$PLATFORM_JAR" --output "$BUILD_WORK/dex" "${CLASS_FILES[@]}"

(cd "$BUILD_WORK/dex" && zip -q -u "$BUILD_WORK/unaligned.apk" classes*.dex)

"$BUILD_TOOLS/zipalign" -f -p 4 "$BUILD_WORK/unaligned.apk" "$BUILD_WORK/aligned.apk"

KEYSTORE="$ROOT_DIR/work/magicos_debug.keystore"
if [ ! -f "$KEYSTORE" ]; then
    "$KEYTOOL" -genkeypair -v \
        -keystore "$KEYSTORE" \
        -storepass android123 \
        -keypass android123 \
        -alias magicos_s23fe \
        -keyalg RSA -keysize 2048 -validity 10000 \
        -dname "CN=MagicOS10-S23FE, OU=Porting, O=Community, L=Toronto, C=CA" >/dev/null 2>&1
fi

mkdir -p "$(dirname "$OUT_APK")"
"$BUILD_TOOLS/apksigner" sign \
    --ks "$KEYSTORE" \
    --ks-key-alias magicos_s23fe \
    --ks-pass pass:android123 \
    --key-pass pass:android123 \
    --out "$OUT_APK" \
    "$BUILD_WORK/aligned.apk"

"$BUILD_TOOLS/apksigner" verify --verbose "$OUT_APK"
"$BUILD_TOOLS/aapt2" dump badging "$OUT_APK" | sed -n '1,5p'
ls -lh "$OUT_APK"
