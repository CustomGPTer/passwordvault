#!/usr/bin/env bash
# Install and launch the signed APK on an explicitly selected dedicated test device.
set -euo pipefail
[[ $# == 2 ]] || { echo "Usage: bash device-smoke.sh TEST_DEVICE_SERIAL RELEASE_APK"; exit 1; }
serial="$1"; apk="$2"
[[ -f "$apk" ]] || { echo "APK not found"; exit 1; }
adb -s "$serial" get-state
printf 'Dedicated test device only. This installs or updates Password Vault without clearing existing data. Continue? [y/N] '
read -r answer
[[ "$answer" == y || "$answer" == Y ]] || exit 0
adb -s "$serial" install -r "$apk"
adb -s "$serial" shell am start -W -n uk.jj.passwordvault/.MainActivity
adb -s "$serial" shell pidof uk.jj.passwordvault
echo "Launch smoke check complete; perform the remaining manual checklist."
