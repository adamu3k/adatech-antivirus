# Adatech Antivirus — Android app

A native Android (Kotlin + Jetpack Compose) companion to the desktop Adatech
Antivirus. It shares the same license backend and brand.

## What it does (and why it's different from desktop)

Android sandboxes every app, so an Android security app **cannot** watch the
whole filesystem or inspect other apps' private data the way the Windows/Linux/
macOS build can. This app does what Android actually permits:

- **Quick scan** of files it can read (Downloads, media, the app's own storage),
  matching each against a known-bad **SHA-256 blocklist** (bundled + refreshed
  from the Adatech server) plus simple entropy/extension heuristics. The
  industry-standard **EICAR** test file is in the blocklist, so you can verify
  detection works.
- **Installed-app check** — flags apps installed from outside a trusted store or
  requesting unusual high-risk permission combinations.
- **License activation** against the same backend (`antivirus.adamun8n.online`),
  with the server's RSA signature verified on-device using the same public key
  embedded in the desktop build.

> This is an initial, working scaffold. It builds in CI (`.github/workflows/
> android.yml`) and should be tested on a real device/emulator before release.

## Build

The dev machine has no Android SDK, so builds run in GitHub Actions. To build
locally you need **Android Studio** (or the command-line SDK) and **JDK 17**:

```sh
cd android
# first time only, if you don't have the Gradle wrapper jar:
gradle wrapper --gradle-version 8.9
./gradlew assembleDebug
# APK: app/build/outputs/apk/debug/app-debug.apk  (sideloadable)
```

The CI workflow builds a debug APK on every tag push (`v*`) and attaches
`adatech-android.apk` to the GitHub release.

## Releasing a signed / Play Store build

The debug APK is fine for sideloading but is signed with the public debug key.
For a production build:

1. Create a keystore: `keytool -genkey -v -keystore adatech.jks -alias adatech -keyalg RSA -keysize 2048 -validity 10000`
2. Add a `signingConfigs` block to `app/build.gradle.kts` wired to CI secrets.
3. Run `./gradlew assembleRelease` (or `bundleRelease` for an `.aab` for Play).

Note: Google Play restricts antivirus apps and the `QUERY_ALL_PACKAGES`
permission. The sideload APK from the Adatech site avoids those restrictions.

## Backend endpoints used

- `POST /` `{action:"activate", key, device, device_name, app_version}` — license activation.
- `GET /?data=android_hashes` — optional remote SHA-256 blocklist (plain hex or JSON array; ignored if absent).
