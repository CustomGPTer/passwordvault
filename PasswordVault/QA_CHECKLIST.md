# Password Vault 1.0.6 — release regression checklist

Use synthetic accounts only. Keep a verified backup before testing upgrades. Do not clear the data of an operational vault. This checklist is for dedicated test hardware, not an instruction to erase a user's actual passwords.

## Automated

- Run `./gradlew test` (77 core and regression tests).
- Run `./gradlew assembleRelease`.
- Confirm package uk.jj.passwordvault, version 1.0.6 (7), minSdk 30, targetSdk 35.
- Verify APK signing and certificate continuity, zip alignment, permission inventory, separate Torus filter, disabled automatic backups.
- Verify synthetic v1.0.0–1.0.5 backup fixtures restore correctly.
- Verify bounded generation, Unicode symbol validation, unambiguous words, schema and store-open invariants, replica selection, interrupted journal transitions and restore-session expiry.
- Verify exact filtered PIN entropy, date consistency, equal-revision conflict preservation and explicit resolution, storage mirror fault recovery, independent mode migration, retained-edit commit ownership, and preserved-copy switching.
- Verify non-regressing timestamps, bounded record revisions, repair diagnostics, sole and multiple preserved-copy recovery, interrupted switch journal, blocked marker cleanup, preserved unsupported index format and copy attempt metadata.
- Verify completed journal cleanup after later writes and fallback startup, pending replacement cleanup, retained-edit revision bounds, consistent copy flags, canonical symbols, accepted symbol count and session/transaction ownership.
- Verify explicit selection after interrupted switching with multiple retained copies, refusal to complete without a live directory, successful-copy chronology and edit-account association; verify Unicode round trips and the v1.0.5 encrypted backup fixture.
- Build `./gradlew assembleDeviceTests` and install the separate test APK only on a dedicated test device.

## Device gate

Test Android 11, Samsung Galaxy S23 and S25 with the applicable current OS versions. For an explicitly selected dedicated test device, `bash device-smoke.sh SERIAL /path/to/release.apk` installs the signed update and starts it; it does not clear data. Record observed results, OS/build and device model. For the smoke instrumentation, install the separately built `app/build/outputs/apk/device-tests/passwordvault-device-tests.apk` with `adb -s SERIAL install -r APK_PATH`, then use `adb -s SERIAL shell am instrument -w uk.jj.passwordvault.tests/.DeviceChecks`. It checks launch, initial route, permissions, package and protected window without modifying saved records. Do not install the test APK on a production device.

| Area | Acceptance test |
|---|---|
| Launch | Installs without error, two-second splash, no crash, correctly named launcher. |
| Setup | Complete practice walkthrough; create vault with password, PIN, and optional strong biometric. Confirm recovery code. |
| Upgrade | Install v1.0.6 directly over v1.0.5 with synthetic records; confirm record preservation and unchanged signature. Repeat from v1.0.0–1.0.4 on separate practice profiles. |
| Authentication | Correct/wrong secrets, cooldown, app restart/reboot, biometric enrollment change, cancellation, lock on screen-off. |
| Recovery | Recovery code unlock forces secret replacement; replacement code only commits after acknowledgement; interrupt rotation and verify old code remains usable. Confirm recovery after unavailable device binding, replica mismatch, interrupted replacement and explicit previous-copy choice on a disposable vault. Check the locked preserved-copy selector and restart during switching, ensuring every selected copy requires its own normal authentication. |
| Generate | Test lengths and modes, multi-code-point custom characters, invalid settings, presets, clipboard and current strength. Checker (1.0.8, light theme 1.0.9): ring score and label, both attacker groups with times, tap a card for "How we worked this out", number note for 16 and 17 digits, What to fix, Protect what matters with working Get it on Torus Apps links; same result as the Password Checker app for the same password. |
| Drafts | Copy unsaved, switch apps, return and unlock; save/discard/defer; multiple drafts; edit copied value without losing original; retain encrypted unfinished edit. Return during a dirty editor and verify the reminder defers; screen off during unrelated copy save must preserve opted-in edits. |
| Saved list | Search and sort, categories, favourite, pagination, duplicate warnings, delete one synthetic record. |
| Backup | Confirm new backup password, export and verify; restore on fresh test profile; cancel staged restore (including screen-off, timeout, rotation); reject an accidentally truncated synthetic backup. Check provider truncation, read-back, five-minute picker expiry, cancellation and backup counts. Test local and user-selected providers on the dedicated device; lock after verified read-back and verify the receipt is retained separately from the index-history outcome. |
| Clipboard | Verify sensitive preview, timeout on foreground/background, and no removal of a newer unrelated clipboard item. |
| Lifecycle | Rotate, background, screen off during work, document picker cancellation, inactivity while actively typing, app process recreation. Cancel fingerprint setup and optional recovery-code replacement; verify route reconciles and old recovery code remains valid until confirmation. |
| Display | Dark/light/system; six accents; portrait/landscape, enlarged font, gesture and three-button navigation, keyboard layout, TalkBack and reduced motion. |
| Privacy | Verify protected recents/screenshots, no network permission, no ads/tracking, external About links only. |
| Failure paths | Storage-full and canceled picker; ensure no false backup success; verify destructive actions on a disposable vault only. |

Physical device results are intentionally not marked passed until performed.
