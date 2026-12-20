# Password Vault security

This page explains how Password Vault protects your passwords, in plain terms, with pointers to the code so anyone can check it.

## What it protects against

- **Someone picking up your phone.** The vault opens only with your PIN or password, with an optional fingerprint step, and growing waits after wrong tries.
- **Someone copying the app's files.** The vault is encrypted, and is useless without your password and your phone.
- **Leaks through the system.** Screens are hidden from screenshots and the recent-apps preview, and Android backup is switched off.
- **Leaks over the network.** Password Vault has no internet permission.

## How the vault is encrypted

1. **Your password is stretched with Argon2id** (up to 64 MiB of memory and 3 passes, with a random salt) (`crypto/Crypto.kt`).
2. **Records are encrypted with AES-256-GCM** (Google Tink streaming encryption for larger data) (`crypto/Crypto.kt`).
3. **A second lock in the phone's security chip.** The key is wrapped again by a key in Android Keystore (StrongBox where the phone has one), which works only while the phone is unlocked (`sec/Security.kt`).
4. **The password checker** estimates crack time on the phone with zxcvbn and a local list of leaked passwords. Nothing is looked up online (`CheckPanel.kt`).

## Check the APK matches this code

Every release is checked automatically: the **Verify release** workflow builds Password Vault from this source and compares every file inside the published APK with its own build. The only files allowed to differ are the signature files, which only the original signing key can make. You can run the same check yourself with `.github/verify_apk.py`.

## Reporting a problem

If you find a security problem, please email **hello@torusapps.com** with "Password Vault security" in the subject, rather than opening a public issue. Reports are read by the developer, and confirmed issues are fixed and credited (with your permission) on torusapps.com.
