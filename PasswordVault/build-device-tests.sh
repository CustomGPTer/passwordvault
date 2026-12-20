#!/usr/bin/env bash
# Build the separately signed, non-destructive device smoke instrumentation.
set -euo pipefail
cd "$(dirname "$0")"
sdk="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-}}"
[[ -n "$sdk" ]] || { echo "Set ANDROID_HOME"; exit 1; }
sdk="$(cd "$sdk" && pwd)"
bt="$sdk/build-tools/35.0.0"
android_jar="$sdk/platforms/android-35/android.jar"
gradle_lib="${PV_GRADLE_HOME:?Run ./gradlew assembleDeviceTests}/lib"
work="app/build/intermediates/device-tests"
out="app/build/outputs/apk/device-tests"
mkdir -p "$work/classes" "$work/dex" "$out"
find "$work/classes" -type f -delete
find "$work/dex" -type f -delete
stdlib="libs/kotlin-stdlib-2.0.21.jar"
java -Xmx1g -cp "$gradle_lib/*" org.jetbrains.kotlin.cli.jvm.K2JVMCompiler -no-stdlib -no-reflect -jvm-target 17 -classpath "$android_jar:$stdlib" -d "$work/classes" app/src/androidTest/java/uk/jj/passwordvault/tests/DeviceChecks.kt
"$bt/aapt2" link -I "$android_jar" --manifest app/src/androidTest/AndroidManifest.xml --min-sdk-version 30 --target-sdk-version 35 --version-code 7 --version-name 1.0.6 -o "$work/unsigned.apk"
archive="$(pwd)/$work/device-classes.jar"
if [[ -f "$archive" ]]; then rm "$archive"; fi
(cd "$work/classes" && zip -q -r "$archive" .)
"$bt/d8" --release --min-api 30 --lib "$android_jar" --output "$work/dex" "$archive" "$stdlib"
zip -q -j "$work/unsigned.apk" "$work/dex/"*.dex
"$bt/zipalign" -f -p 4 "$work/unsigned.apk" "$work/aligned.apk"
prop(){ sed -n "s/^$1=//p" signing.properties | head -n1; }
export PV_STORE_PASS="$(prop storePassword)"
export PV_KEY_PASS="$(prop keyPassword)"
"$bt/apksigner" sign --ks "$(prop storeFile)" --ks-key-alias "$(prop keyAlias)" --ks-pass env:PV_STORE_PASS --key-pass env:PV_KEY_PASS --out "$out/passwordvault-device-tests.apk" "$work/aligned.apk"
unset PV_STORE_PASS PV_KEY_PASS
"$bt/apksigner" verify "$out/passwordvault-device-tests.apk"
