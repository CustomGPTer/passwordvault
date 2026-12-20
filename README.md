<p align="center"><img src="screens/passwordvault-icon.svg" width="96" height="96" alt="Password Vault icon"></p>

<h1 align="center">Password Vault</h1>

<p align="center"><b>An offline password manager built to resist cracking.</b><br>A free Android app. No adverts, no tracking, no internet access.</p>

<p align="center"><a href="https://torusapps.com/passwordvault/"><b>Download Password Vault APK</b></a> &nbsp;·&nbsp; <a href="https://torusapps.com/apps/">All Torus apps</a> &nbsp;·&nbsp; <a href="https://torusapps.com/passwordvault/privacy/">Privacy policy</a></p>

<p align="center"><img src="screens/passwordvault-1.webp" width="220" alt="Password Vault screen 1"> <img src="screens/passwordvault-2.webp" width="220" alt="Password Vault screen 2"> <img src="screens/passwordvault-3.webp" width="220" alt="Password Vault screen 3"></p>

## Open source

Password Vault is free and open source under the [GNU GPL version 3](LICENSE), with the additional terms in [NOTICE](NOTICE). Anyone can read the code, check what it does and build it themselves.

- **Source code:** the [`PasswordVault/`](PasswordVault/) folder.
- **How it is secured:** [SECURITY.md](SECURITY.md) explains what it protects against and how.
- **Every release is checked:** the [Verify release](../../actions/workflows/verify.yml) workflow builds Password Vault from this code and confirms the published APK matches it file for file (apart from its signature).
- **Forks are welcome,** but they must keep the credit "Based on Password Vault by Jonathan Jackson – torusapps.com" in their About screen, use their own name and icon, and stay under GPL-3.0.
- **Questions and ideas:** [Torus Apps community](https://github.com/CustomGPTer/torus-community/discussions).

### Build it yourself

JDK 21 and the Android SDK:

```
cd PasswordVault
echo "sdk.dir=/path/to/android-sdk" > local.properties
./gradlew assembleRelease
python3 ../.github/verify_apk.py PasswordVault.apk app/build/outputs/apk/release/passwordvault-release-unsigned.apk
```

Without the signing files the build is left unsigned. The last line compares your build with an APK downloaded from torusapps.com or the Releases page.

## About Password Vault

Password Vault locks your passwords, notes and secrets in an AES-256 encrypted vault on your phone. Your master password is stretched with Argon2id, so every guess an attacker makes is slow and costly, and the vault is tied to your phone's own security chip, so a copied vault file is no use on its own. It has no internet permission at all: no cloud, no account, no adverts.

### Security

- **AES-256 encryption:** everything in the vault, and every backup, is sealed with AES-256-GCM, which also detects any tampering.
- **Argon2id key stretching:** a deliberately slow, memory-hungry step that makes guessing your master password at scale impractical, even on cracking rigs.
- **Tied to your phone's security chip:** a key in Android's hardware key store binds the vault to your phone, so a copied vault file can't be opened anywhere else. On Android 15 and later it only works while the phone is unlocked.
- **Growing waits after wrong tries:** up to 3 hours between attempts, and deleting the record of wrong tries doesn't reset the count.
- **Optional fingerprint step:** after your PIN or password, the phone asks for your fingerprint or screen lock before the PIN or password is even tried.
- **Recovery code:** gets you back in if you forget your master password. Nobody else, including the developer, can open your vault.

### Features

- **Password generator:** random passwords, passphrases and PINs, with presets.
- **Crack-time checker:** a score out of 4, how long eight kinds of attacker would take to crack each password, what to fix, and a warning if it's in a leaked-password list (checked on your phone).
- **Fingerprint unlock**, favourites, categories, search, notes and several separate vaults.
- **Clipboard clearing:** copied passwords are wiped after a time you choose.
- **Encrypted backups you control:** each export is checked after it's made, and you can preview a backup before restoring it.
- **Private by design:** no internet permission, no adverts, no tracking, no account. Android cloud backup is switched off for the vault.

## Download the Password Vault APK

- **Official download:** [torusapps.com/passwordvault](https://torusapps.com/passwordvault/), with the app's screens, release notes and privacy X-ray.
- **From GitHub:** the APK is attached to each release on the [Releases page](https://github.com/CustomGPTer/passwordvault/releases).
- **Needs:** Android 11 or later. **Works on:** phones, tablets, foldables.
- **Updates:** the free [Torus Apps](https://torusapps.com/torusapps/) app installs every Torus app and keeps them up to date.

## Privacy

| Adverts | Trackers | Internet access |
| :---: | :---: | :---: |
| None | None | No |

Full details: [privacy policy](https://torusapps.com/passwordvault/privacy/) and [terms of use](https://torusapps.com/passwordvault/terms/).

---

Password Vault is developed by Jonathan Jackson and is one of the free Android apps at [Torus Apps](https://torusapps.com/), all with no adverts and no tracking. Questions: [hello@torusapps.com](mailto:hello@torusapps.com).

If it's useful to you, you can [buy me a coffee](https://torusapps.com/coffee?from=github). Even one helps, and nothing is ever locked.
