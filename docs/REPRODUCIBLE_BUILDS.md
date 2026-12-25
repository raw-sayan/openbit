# Reproducible Builds & Multi-Mirror Distribution

This document explains how OpenBit pins its build toolchains, produces deterministic unsigned release APKs, verifies signed releases against local source builds, and distributes source and binaries across multiple independent hosts.

---

## 1. Pinned Toolchains

| Component | Version / Source | Where Pinned |
| --- | --- | --- |
| **Node.js & npm** | Node.js `>=22.0.0` (tested on Node 22 LTS & 24 in CI) with `npm ci` | `package.json`, `package-lock.json`, `.github/workflows/release-apk.yml` |
| **Gradle** | `9.1.0` (wrapper SHA-256 `a17ddd85a26b6a7f5ddb71ff8b05fc5104c0202c6e64782429790c933686c806`) | `android/gradle/wrapper/gradle-wrapper.properties` |
| **Java (Gradle JVM)** | Eclipse Temurin JDK `21` | `.github/workflows/release-apk.yml` |
| **Java / Kotlin Target** | JDK `17` (`jvmToolchain(17)`, `VERSION_17`) | `android/app/build.gradle.kts`, `android/settings.gradle.kts` |
| **Android Gradle Plugin** | `9.0.1` | `android/gradle/libs.versions.toml` |
| **Kotlin & Compose BOM** | Kotlin `2.3.20`, Compose BOM `2025.04.01` | `android/gradle/libs.versions.toml` |
| **Android SDK & Build-Tools** | `compileSdk = 35`, `targetSdk = 35`, `minSdk = 26`, `buildToolsVersion = "36.0.0"` | `android/app/build.gradle.kts`, `.github/workflows/release-apk.yml` |
| **Native Libraries** | Prebuilt `.so` from pinned Maven artifacts (`tor-android` `0.4.8.22`, `secp256k1-kmp-jni-android` `0.24.0`, and transitive `androidx.graphics:graphics-path`); no local NDK compilation | `android/gradle/libs.versions.toml`, `android/app/build.gradle.kts` |

---

## 2. Determinism Controls

To ensure two independent builders produce byte-for-byte identical `app-release-unsigned.apk` files from the same commit:

1. **No VCS metadata inside the APK** (`android/app/build.gradle.kts`):
   - `vcsInfo { include = false }` inside `buildTypes.release` omits `META-INF/version-control-info.textproto`, which otherwise varies across git clones, mirrors, and source tarballs.
2. **No Google Play dependency block**:
   - `dependenciesInfo { includeInApk = false; includeInBundle = false }` prevents AGP from embedding an encrypted Play dependency metadata block.
3. **Host-independent native `.so` packaging**:
   - `packaging.jniLibs.keepDebugSymbols += "**/*.so"` packages the exact prebuilt `.so` libraries from pinned Maven AARs without invoking host-dependent NDK strip tools (so builders with or without a local NDK produce identical binaries).
4. **Deterministic archive ordering and timestamps**:
   - `android/build.gradle.kts` configures all `AbstractArchiveTask` instances with `isPreserveFileTimestamps = false` and `isReproducibleFileOrder = true`.
   - `android/gradle.properties` fixes JVM locale and timezone flags (`-Dfile.encoding=UTF-8 -Duser.timezone=UTC -Duser.language=en -Duser.country=US`).
   - `.github/workflows/release-apk.yml` sets `TZ=UTC`, `LC_ALL=C.UTF-8`, `LANG=C.UTF-8`, and `SOURCE_DATE_EPOCH` from `git log -1 --format=%ct`.
5. **APK Signature Scheme v2 + v3 only**:
   - Release signing invokes `build-tools/36.0.0/apksigner` with `--v1-signing-enabled false --v2-signing-enabled true --v3-signing-enabled true --v4-signing-enabled false`.
   - Because v1 JAR signing and v4 `.idsig` generation are disabled (`minSdk = 26`, Android 8.0+), signing does not modify `META-INF/` or any ZIP entry inside the APK and writes no extra sidecar files; it only inserts the APK Signing Block before the ZIP Central Directory.

---

## 3. Verifying a Reproducible Build Locally

### Prerequisites

- Node.js 22+ and npm
- Eclipse Temurin JDK 21 (and JDK 17, or allow Gradle Foojay toolchain resolution to download Temurin 17)
- Android SDK with `platforms;android-35` and `build-tools;36.0.0`

### Step 1: Verify CLI & Android Tests

```sh
npm ci
npm run lint
npm run format:check
npm test

cd android
./gradlew testDebugUnitTest lintDebug --no-daemon
```

### Step 2: Run Two Independent Clean Release Builds

On Linux / macOS:

```sh
export TZ=UTC
export LC_ALL=C.UTF-8
export SOURCE_DATE_EPOCH="$(git log -1 --format=%ct)"

cd android
./gradlew clean assembleRelease --no-daemon --no-build-cache
cp app/build/outputs/apk/release/app-release-unsigned.apk /tmp/openbit-build-1.apk

./gradlew clean assembleRelease --no-daemon --no-build-cache --rerun-tasks
cp app/build/outputs/apk/release/app-release-unsigned.apk /tmp/openbit-build-2.apk

sha256sum /tmp/openbit-build-1.apk /tmp/openbit-build-2.apk
cmp -s /tmp/openbit-build-1.apk /tmp/openbit-build-2.apk && echo "IDENTICAL"
```

On Windows PowerShell:

```powershell
$env:TZ = "UTC"
cd android
.\gradlew.bat clean assembleRelease --no-daemon --no-build-cache
Copy-Item app\build\outputs\apk\release\app-release-unsigned.apk "$env:TEMP\openbit-build-1.apk"

.\gradlew.bat clean assembleRelease --no-daemon --no-build-cache --rerun-tasks
Copy-Item app\build\outputs\apk\release\app-release-unsigned.apk "$env:TEMP\openbit-build-2.apk"

Get-FileHash "$env:TEMP\openbit-build-1.apk","$env:TEMP\openbit-build-2.apk" -Algorithm SHA256
```

Both builds must produce the exact same SHA-256 hash and remain at or below `50,000,000` bytes (`<= 50 MB`).

---

## 4. Verifying a Signed Release APK Against Your Unsigned Build

1. **Verify the SHA-256 checksum**:
   ```sh
   (cd apk && sha256sum -c SHA256SUMS.txt)
   ```
2. **Verify the APK signature and pinned release certificate**:
   ```sh
   "$ANDROID_HOME/build-tools/36.0.0/apksigner" verify --verbose --print-certs apk/openbit-stealth.apk
   ```
   Expected release signing certificate details:
   - **Signer DN:** `CN=OpenBit, O=OpenBit`
   - **Certificate SHA-256:** `bc82bc516ed880ae96c2a339265836e1b9627ce146cd7d35c99eca69758d6768`
   - **Key Algorithm:** `RSA 4096`
   - **Schemes:** `v2: true`, `v3: true`, `v1: false`, `v4: false`

3. **Compare ZIP entries between the signed APK and your clean unsigned build**:
   Because v2/v3 signing leaves every ZIP entry untouched, every entry name, compressed payload, CRC-32, and SHA-256 inside `apk/openbit-stealth.apk` must match your locally built `app-release-unsigned.apk`:
   ```sh
   python3 -c '
   import sys, zipfile, hashlib
   def entries(p):
       with zipfile.ZipFile(p) as z:
           return [(i.filename, i.CRC, hashlib.sha256(z.read(i.filename)).hexdigest()) for i in z.infolist()]
   a, b = entries(sys.argv[1]), entries(sys.argv[2])
   assert a == b, f"Mismatch: {len(a)} vs {len(b)} entries"
   print(f"Verified {len(a)} identical ZIP entries")
   ' apk/openbit-stealth.apk android/app/build/outputs/apk/release/app-release-unsigned.apk
   ```

---

## 5. Multi-Mirror Sync (GitHub + Codeberg + Radicle)

To avoid single-host takedowns or outages, keep source history, signed tags, and release binaries mirrored across GitHub, Codeberg, and Radicle.

### Git Remotes Setup

```sh
# Primary GitHub remote
git remote add github git@github.com:raw-sayan/openbit.git

# Codeberg mirror (create mirror repository under your Codeberg account/org)
git remote add codeberg ssh://git@codeberg.org/<owner>/openbit.git

# Radicle peer-to-peer Git network (initializes local rad remote & RID)
rad init --name openbit --description "Encrypted group chat & Bitcoin settlement over Tor" --default-branch main
```

### Signed Tags & Mirror Push

Sign release tags with your GPG or SSH signing key before pushing to all mirrors:

```sh
git tag -s v2.0.0 -m "OpenBit v2.0.0"

# Push branch and signed tags to GitHub and Codeberg
git push github main --tags
git push codeberg main --tags

# Push and announce to Radicle seed nodes
git push rad main --tags
rad sync --announce
```

### Mirroring Release Artifacts (`openbit-stealth.apk` + `SHA256SUMS.txt`)

- **GitHub Releases:** Automated by `.github/workflows/release-apk.yml` on `v*` tags when release signing secrets (`ANDROID_KEYSTORE_BASE64`, `ANDROID_KEYSTORE_PASSWORD`, `ANDROID_KEY_ALIAS`, `ANDROID_KEY_PASSWORD`) are configured.
- **Codeberg Releases:** Upload the exact same `openbit-stealth.apk` and `SHA256SUMS.txt` produced for the tag to the corresponding Codeberg Release (or via Forgejo/Codeberg API).
- **Radicle / Source Archive:** Verify the tag commit hash and `apk/SHA256SUMS.txt` match across all three remotes (`git verify-tag v2.0.0`, `(cd apk && sha256sum -c SHA256SUMS.txt)`, and `apksigner verify --print-certs apk/openbit-stealth.apk`).

---

## 6. F-Droid & Obtainium Distribution

Standard Fastlane metadata for F-Droid, IzzyOnDroid, and Obtainium lives in:

```text
fastlane/metadata/android/en-US/
  title.txt
  short_description.txt
  full_description.txt
  changelogs/1.txt
```

### Obtainium

Users can track signed APK releases directly without Google Play:

1. **Source URL:** GitHub repository (`https://github.com/raw-sayan/openbit`) or Codeberg mirror (`https://codeberg.org/<owner>/openbit`).
2. **APK Filter:** `openbit-stealth\.apk`
3. **Verify Signature:** Match signer certificate SHA-256 `bc82bc516ed880ae96c2a339265836e1b9627ce146cd7d35c99eca69758d6768`.

### F-Droid / Reproducible Recipe Notes

- **Application ID:** `io.openbit`
- **Version:** `versionCode = 1`, `versionName = "2.0.0"` (`android/app/build.gradle.kts`)
- **Gradle Build:** `cd android && ./gradlew assembleRelease --no-daemon --no-build-cache`
- **Output Unsigned APK:** `android/app/build/outputs/apk/release/app-release-unsigned.apk`
- **Proprietary Dependencies:** None (`dependenciesInfo` disabled; `tor-android`, `secp256k1-kmp`, `bouncycastle`, `zxing`, and Jetpack/AndroidX artifacts are open-source Maven dependencies).
