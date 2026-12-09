#!/bin/bash
# Android APK: cores for android/arm64, the Go library (gomobile), then Gradle.
#   needs: Go, gomobile (go install golang.org/x/mobile/cmd/gomobile@latest), JDK 17+, Android SDK + NDK
#   tools/build-android.sh  -> android/app/build/outputs/apk/release/app-release.apk (unsigned without a keystore)
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
TARGETS=android/arm64 "$ROOT/tools/build-cores.sh"
JNI=$ROOT/android/app/src/main/jniLibs/arm64-v8a
mkdir -p "$JNI" "$ROOT/android/app/libs"
cp "$ROOT/out/cores/android-arm64/xray" "$JNI/libxray.so"
cp "$ROOT/out/cores/android-arm64/sing-box" "$JNI/libsingbox.so"
cd "$ROOT/app"
CGO_LDFLAGS="-Wl,-z,max-page-size=16384" gomobile bind -target=android/arm64 -androidapi 24 -javapkg=app.vdtun -trimpath -ldflags="-s -w" \
  -o "$ROOT/android/app/libs/vdtun.aar" ./mobile
rm -f "$ROOT/android/app/libs/vdtun-sources.jar"
cd "$ROOT/android" && ./gradlew assembleRelease
