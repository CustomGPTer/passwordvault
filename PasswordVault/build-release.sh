#!/usr/bin/env bash
# Password Vault release build — Jonathan Jackson
set -euo pipefail
cd "$(dirname "$0")"
sdk="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-}}"
if [[ -z "$sdk" && -f local.properties ]]; then
    sdk="$(sed -n 's/^sdk.dir=//p' local.properties | head -n1)"
fi
[[ -n "$sdk" ]] || { echo "Set ANDROID_HOME to the Android SDK."; exit 1; }
sdk="$(cd "$sdk" && pwd)"
releaseprop(){ sed -n "s/^$1=//p" release.properties | head -n1; }
package_name="$(releaseprop packageName)"
version_name="$(releaseprop versionName)"
version_code="$(releaseprop versionCode)"
min_sdk="$(releaseprop minSdk)"
target_sdk="$(releaseprop targetSdk)"
compile_sdk="$(releaseprop compileSdk)"
[[ "$package_name" == uk.jj.passwordvault && "$version_code" =~ ^[0-9]+$ && "$version_name" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ && "$min_sdk" == 30 ]] || { echo "Invalid release identity"; exit 1; }
android_jar="$sdk/platforms/android-$compile_sdk/android.jar"
bt="$sdk/build-tools/$(releaseprop buildTools)"
[[ -f "$android_jar" && -x "$bt/d8" && -x "$bt/aapt2" ]] || { echo "Install Android SDK Platform 35 and Build Tools 35.0.0."; exit 1; }
gradle_lib="${PV_GRADLE_HOME:?Run ./gradlew assembleRelease}/lib"
work="app/build/intermediates/release"
out="app/build/outputs/apk/release"
mkdir -p "$work/classes" "$work/dex" "$out"
find "$work/classes" -type f -delete
find "$work/dex" -type f -delete
prop(){ sed -n "s/^$1=//p" signing.properties | head -n1; }
cert="$(releaseprop certSha256)"
[[ "$cert" =~ ^([A-F0-9]{2}:){31}[A-F0-9]{2}$ ]] || { echo "Invalid release certificate fingerprint"; exit 1; }
printf 'package uk.jj.passwordvault\nobject BuildConfig { const val VERSION_NAME = "%s"; const val UPDATE_URL = "https://torusapps.com/passwordvault/"; const val CERT_SHA256 = "%s" }\n' "$version_name" "$cert" > "$work/BuildConfig.kt"
deps="$android_jar"
for lib in libs/*.jar; do deps="$deps:$lib"; done
mapfile -t sources < <(find app/src/main/java -name '*.kt' | sort)
java -Xmx2g -cp "$gradle_lib/*" org.jetbrains.kotlin.cli.jvm.K2JVMCompiler \
    -no-stdlib -no-reflect -jvm-target 17 -Xplugin=tools/kotlin-serialization-plugin.jar \
    -classpath "$deps" -d "$work/classes" "${sources[@]}" "$work/BuildConfig.kt"
if [[ "${1:-release}" == "test" ]]; then
    mkdir -p "$work/test-classes"
    mapfile -t tests < <(find app/src/test -name '*.kt' | sort)
    jcp="$gradle_lib/junit-4.13.2.jar:$gradle_lib/hamcrest-core-1.3.jar"
    java -Xmx1g -cp "$gradle_lib/*" org.jetbrains.kotlin.cli.jvm.K2JVMCompiler -no-stdlib -no-reflect -jvm-target 17 \
        -classpath "$deps:$work/classes:$jcp" -d "$work/test-classes" "${tests[@]}"
    java -cp "$work/test-classes:$work/classes:$deps:$jcp" org.junit.runner.JUnitCore uk.jj.passwordvault.CoreTest uk.jj.passwordvault.RegressionTest uk.jj.passwordvault.ExtendedRegressionTest uk.jj.passwordvault.Update103Test uk.jj.passwordvault.Update104Test uk.jj.passwordvault.Update105Test uk.jj.passwordvault.Update106Test uk.jj.passwordvault.Update110Test uk.jj.passwordvault.CheckerTest
    exit
fi
sed 's/<manifest /<manifest package="uk.jj.passwordvault" /' app/src/main/AndroidManifest.xml > "$work/AndroidManifest.xml"
"$bt/aapt2" compile --dir app/src/main/res -o "$work/resources.zip"
"$bt/aapt2" link -I "$android_jar" --manifest "$work/AndroidManifest.xml" --min-sdk-version "$min_sdk" --target-sdk-version "$target_sdk" \
  --version-code "$version_code" --version-name "$version_name" -A app/src/main/assets -o "$work/unsigned.apk" "$work/resources.zip"
bc_file="$(find libs -maxdepth 1 -name 'bcprov-jdk18on-*.jar' | head -n1)"
cp "$bc_file" "$work/bcprov-android.jar"
zip -q -d "$work/bcprov-android.jar" 'META-INF/versions/*' 'module-info.class' '*.SF' '*.RSA' '*.DSA' >/dev/null 2>&1 || true
archive="$(pwd)/$work/app-classes.jar"
if [[ -f "$archive" ]]; then rm "$archive"; fi
(cd "$work/classes" && zip -q -r "$archive" .)
dexlibs=()
for lib in libs/*.jar; do
    if [[ "$lib" != "$bc_file" ]]; then dexlibs+=("$lib"); fi
done
"$bt/d8" --release --min-api "$min_sdk" --lib "$android_jar" --output "$work/dex" "$work/app-classes.jar" "$work/bcprov-android.jar" "${dexlibs[@]}"
zip -q -j "$work/unsigned.apk" "$work/dex/"*.dex
# Password Checker's engine (zxcvbn) reads its dictionaries as Java resources, so they go at the APK root.
zx_jar="$(pwd)/$(find libs -maxdepth 1 -name 'zxcvbn-*.jar' | head -n1)"
apk_abs="$(pwd)/$work/unsigned.apk"
rm -rf "$work/zxres" && mkdir -p "$work/zxres"
(cd "$work/zxres" && unzip -q "$zx_jar" -x '*.class' 'META-INF/*' && zip -q -r -X "$apk_abs" com)
"$bt/zipalign" -f -p 4 "$work/unsigned.apk" "$work/aligned.apk"
if [[ ! -f signing.properties ]]; then
    cp "$work/aligned.apk" "$out/passwordvault-release-unsigned.apk"
    echo "No signing.properties: unsigned build at $out/passwordvault-release-unsigned.apk"
    exit 0
fi
export PV_STORE_PASS="$(prop storePassword)"
export PV_KEY_PASS="$(prop keyPassword)"
"$bt/apksigner" sign --ks "$(prop storeFile)" --ks-key-alias "$(prop keyAlias)" --ks-pass env:PV_STORE_PASS \
    --key-pass env:PV_KEY_PASS --v2-signing-enabled true --v3-signing-enabled true --out "$out/passwordvault-release.apk" "$work/aligned.apk"
unset PV_STORE_PASS PV_KEY_PASS
"$bt/apksigner" verify --verbose "$out/passwordvault-release.apk"
echo "Signed release: $out/passwordvault-release.apk"
