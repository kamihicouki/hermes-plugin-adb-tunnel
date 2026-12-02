#!/usr/bin/env bash
# Copyright 2026 hermes-plugin-adb-tunnel contributors
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ANDROID_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
BUILD_DIR="${SCRIPT_DIR}/build"
OUT_APK="${1:-${BUILD_DIR}/hermes-adb-tunnel.apk}"

ANDROID_HOME="${ANDROID_HOME:-/opt/homebrew/share/android-commandlinetools}"
BUILD_TOOLS="${BUILD_TOOLS:-$(ls -d "${ANDROID_HOME}/build-tools/"* | sort -V | tail -n 1)}"
PLATFORM_JAR="${PLATFORM_JAR:-$(ls -d "${ANDROID_HOME}/platforms/android-"*/android.jar | sort -V | tail -n 1)}"

if [[ -n "${JAVA_HOME:-}" ]]; then
  export PATH="${JAVA_HOME}/bin:${PATH}"
fi

rm -rf "${BUILD_DIR}"
mkdir -p "${BUILD_DIR}/gen" "${BUILD_DIR}/classes" "${BUILD_DIR}/dex" \
         "${BUILD_DIR}/libs" "${BUILD_DIR}/apk/lib/arm64-v8a"

echo "[1/6] Building Go arm64 native binary..."
(
  cd "${ANDROID_DIR}"
  CGO_ENABLED=0 GOOS=android GOARCH=arm64 \
    go build -trimpath -ldflags="-s -w" -o "${BUILD_DIR}/apk/lib/arm64-v8a/libhermesadbtunnel.so" .
)

echo "[2/6] Collecting permissive OSS dependencies (Shizuku 13.1.5 + ZXing Core 3.5.4)..."
GRADLE_CACHE="${GRADLE_CACHE:-${HOME}/.gradle/caches/modules-2/files-2.1}"
SHIZUKU_LIBS=()
for mod in aidl api provider shared; do
  aar="$(find "${GRADLE_CACHE}/dev.rikka.shizuku/${mod}/13.1.5" -name "*.aar" 2>/dev/null | head -n 1 || true)"
  if [[ -z "${aar}" ]]; then
    echo "ERROR: Missing Shizuku ${mod} 13.1.5 AAR in ${GRADLE_CACHE}. Set GRADLE_CACHE or fetch via Maven Central." >&2
    exit 1
  fi
  mkdir -p "${BUILD_DIR}/libs/${mod}"
  unzip -qo "${aar}" classes.jar -d "${BUILD_DIR}/libs/${mod}"
  mv "${BUILD_DIR}/libs/${mod}/classes.jar" "${BUILD_DIR}/libs/shizuku-${mod}.jar"
  SHIZUKU_LIBS+=("${BUILD_DIR}/libs/shizuku-${mod}.jar")
done

ZXING_JAR="$(find "${GRADLE_CACHE}/com.google.zxing/core/3.5.4" -name "core-3.5.4.jar" 2>/dev/null | head -n 1 || true)"
if [[ -z "${ZXING_JAR}" ]]; then
  echo "ERROR: Missing ZXing core-3.5.4.jar in ${GRADLE_CACHE}." >&2
  exit 1
fi
cp "${ZXING_JAR}" "${BUILD_DIR}/libs/zxing-core.jar"

CP="${PLATFORM_JAR}:${BUILD_DIR}/libs/zxing-core.jar"
for j in "${SHIZUKU_LIBS[@]}"; do
  CP="${CP}:${j}"
done

echo "[3/6] Compiling AIDL & Java sources..."
mkdir -p "${BUILD_DIR}/aidl/dev/hermes/adbtunnel"
cp "${SCRIPT_DIR}/IShellBridge.aidl" "${BUILD_DIR}/aidl/dev/hermes/adbtunnel/IShellBridge.aidl"
"${BUILD_TOOLS}/aidl" -I"${BUILD_DIR}/aidl" -o"${BUILD_DIR}/gen" "${BUILD_DIR}/aidl/dev/hermes/adbtunnel/IShellBridge.aidl"

javac --release 17 -cp "${CP}" -d "${BUILD_DIR}/classes" \
  "${BUILD_DIR}/gen/dev/hermes/adbtunnel/IShellBridge.java" \
  "${SCRIPT_DIR}/Provision.java" \
  "${SCRIPT_DIR}/ShellBridgeUserService.java" \
  "${SCRIPT_DIR}/BootReceiver.java" \
  "${SCRIPT_DIR}/RelayService.java" \
  "${SCRIPT_DIR}/QrScanActivity.java" \
  "${SCRIPT_DIR}/MainActivity.java"

echo "[4/6] Running d8..."
"${BUILD_TOOLS}/d8" --min-api 26 --lib "${PLATFORM_JAR}" --output "${BUILD_DIR}/dex" \
  $(find "${BUILD_DIR}/classes" -name "*.class") \
  "${SHIZUKU_LIBS[@]}" \
  "${BUILD_DIR}/libs/zxing-core.jar"

echo "[5/6] Packaging APK with aapt2..."
"${BUILD_TOOLS}/aapt2" link \
  -I "${PLATFORM_JAR}" \
  --manifest "${SCRIPT_DIR}/AndroidManifest.xml" \
  -o "${BUILD_DIR}/unsigned.apk"

cp "${BUILD_DIR}/dex/classes.dex" "${BUILD_DIR}/apk/classes.dex"
(
  cd "${BUILD_DIR}/apk"
  zip -qr "${BUILD_DIR}/unsigned.apk" classes.dex lib/arm64-v8a/libhermesadbtunnel.so
)

"${BUILD_TOOLS}/zipalign" -f 4 "${BUILD_DIR}/unsigned.apk" "${BUILD_DIR}/aligned.apk"

echo "[6/6] Signing APK..."
KEYSTORE="${KEYSTORE_PATH:-${HOME}/.android/debug.keystore}"
if [[ ! -f "${KEYSTORE}" ]]; then
  mkdir -p "$(dirname "${KEYSTORE}")"
  keytool -genkeypair -v -keystore "${KEYSTORE}" -storepass android \
    -alias androiddebugkey -keypass android -keyalg RSA -keysize 2048 \
    -validity 10000 -dname "CN=Hermes ADB Tunnel,O=Hermes,C=US"
fi

mkdir -p "$(dirname "${OUT_APK}")"
"${BUILD_TOOLS}/apksigner" sign \
  --ks "${KEYSTORE}" --ks-pass pass:android \
  --key-pass pass:android --ks-key-alias androiddebugkey \
  --out "${OUT_APK}" "${BUILD_DIR}/aligned.apk"

echo "Built APK: ${OUT_APK}"
ls -lh "${OUT_APK}"
