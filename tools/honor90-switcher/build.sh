#!/usr/bin/env bash
# Reproducible standalone APK builder for Honor 90 iOS Switcher (no Gradle daemon needed).
# Requires JDK 17 (javac, keytool) and Android SDK build-tools (aapt2, d8, zipalign, apksigner) + android-35/android.jar.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"

if [ -z "${JDK_BIN:-}" ]; then
    if [ -n "${JAVA_HOME:-}" ] && [ -x "$JAVA_HOME/bin/javac" ]; then
        JDK_BIN="$JAVA_HOME/bin"
    elif [ -x "$HOME/.local/jdk-17/bin/javac" ]; then
        JDK_BIN="$HOME/.local/jdk-17/bin"
    else
        JDK_BIN="$(dirname "$(command -v javac)")"
    fi
fi
SDK_ROOT="${ANDROID_SDK_ROOT:-${ANDROID_HOME:-$HOME/Android/Sdk}}"
BUILD_TOOLS="${BUILD_TOOLS:-$(ls -d "$SDK_ROOT"/build-tools/* 2>/dev/null | sort -V | tail -n 1)}"
ANDROID_JAR="${ANDROID_JAR:-$(ls -d "$SDK_ROOT"/platforms/android-*/android.jar 2>/dev/null | sort -V | tail -n 1)}"

OUT_DIR="$REPO_ROOT/out/honor90-switcher"
WORK_DIR="$OUT_DIR/work"
APK_OUT="$OUT_DIR/honor90-ios-switcher.apk"
KEYSTORE="$OUT_DIR/debug.keystore"

for tool in "$JDK_BIN/javac" "$JDK_BIN/keytool" "$BUILD_TOOLS/aapt2" "$BUILD_TOOLS/d8" "$BUILD_TOOLS/zipalign" "$BUILD_TOOLS/apksigner"; do
    [ -x "$tool" ] || { echo "missing tool: $tool" >&2; exit 1; }
done
[ -f "$ANDROID_JAR" ] || { echo "missing android.jar: $ANDROID_JAR" >&2; exit 1; }
[ -f "$REPO_ROOT/scripts/phone/honor90-switch.sh" ] || { echo "missing honor90-switch.sh" >&2; exit 1; }

export PATH="$JDK_BIN:$PATH"

rm -rf "$WORK_DIR"
mkdir -p "$WORK_DIR/res_flat" "$WORK_DIR/gen" "$WORK_DIR/classes" "$WORK_DIR/dex" "$WORK_DIR/assets"

# Embed LF-normalized honor90-switch.sh directly into APK assets so the app auto-stages it.
tr -d '\r' < "$REPO_ROOT/scripts/phone/honor90-switch.sh" > "$WORK_DIR/assets/honor90_switch.sh"

# 1. Compile XML resources
"$BUILD_TOOLS/aapt2" compile --dir "$SCRIPT_DIR/res" -o "$WORK_DIR/res.zip"

# 2. Link resources + manifest + assets into base APK and generate R.java
"$BUILD_TOOLS/aapt2" link \
    -o "$WORK_DIR/unsigned.apk" \
    -I "$ANDROID_JAR" \
    --manifest "$SCRIPT_DIR/AndroidManifest.xml" \
    -A "$WORK_DIR/assets" \
    --java "$WORK_DIR/gen" \
    --min-sdk-version 30 \
    --target-sdk-version 35 \
    "$WORK_DIR/res.zip"

# 3. Compile Java sources
find "$SCRIPT_DIR/src" "$WORK_DIR/gen" -name '*.java' > "$WORK_DIR/sources.txt"
"$JDK_BIN/javac" \
    --release 11 \
    -classpath "$ANDROID_JAR" \
    -d "$WORK_DIR/classes" \
    @"$WORK_DIR/sources.txt"

# 4. Dex classes with d8
CLASS_FILES=()
while IFS= read -r -d '' f; do
    CLASS_FILES+=("$f")
done < <(find "$WORK_DIR/classes" -name '*.class' -print0)

"$BUILD_TOOLS/d8" \
    --min-api 30 \
    --lib "$ANDROID_JAR" \
    --output "$WORK_DIR/dex" \
    "${CLASS_FILES[@]}"

# 5. Add classes.dex to APK (using jar/zip)
(cd "$WORK_DIR/dex" && "$JDK_BIN/jar" uf "$WORK_DIR/unsigned.apk" classes.dex)

# 6. Zipalign
"$BUILD_TOOLS/zipalign" -f -p 4 "$WORK_DIR/unsigned.apk" "$WORK_DIR/aligned.apk"

# 7. Create local ephemeral debug keystore (ignored by git via out/) and sign
if [ ! -f "$KEYSTORE" ]; then
    "$JDK_BIN/keytool" -genkeypair -v \
        -keystore "$KEYSTORE" \
        -storepass android \
        -alias honor90debug \
        -keypass android \
        -keyalg RSA -keysize 2048 -validity 10000 \
        -dname "CN=Honor90 Switcher,O=OneiOS,C=US" >/dev/null 2>&1
fi

"$BUILD_TOOLS/apksigner" sign \
    --ks "$KEYSTORE" \
    --ks-pass pass:android \
    --key-pass pass:android \
    --out "$APK_OUT" \
    "$WORK_DIR/aligned.apk"

"$BUILD_TOOLS/apksigner" verify "$APK_OUT"
ls -lh "$APK_OUT"
