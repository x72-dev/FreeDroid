# FreeDroid Public Launch Checklist

Follow these 4 steps to publish **FreeDroid** on GitHub with automated APK builds and signed releases.

## 1. Push to GitHub
```bash
cd FreeDroid
git init
git add .
git commit -m "Initial launch: FreeDroid (Android, Zero-Key-Exposure)"
git branch -M main
git remote add origin https://github.com/<your-username>/FreeDroid.git
git push -u origin main
```
Pushing to `main` automatically runs the **Zero-Key-Exposure security test suite**, bundles `python_src.zip` + Alpine `aarch64` rootfs, compiles a Debug APK, and uploads it under **Actions → Artifacts**.

## 2. Add ARM64 Native Binaries (`jniLibs`)
Before publishing a public release APK for non-technical Android users, drop prebuilt `arm64-v8a` binaries into `android/app/src/main/jniLibs/arm64-v8a/`:
- `libpython3.so` (standalone Android `aarch64` Python 3.12 executable)
- `libproot.so` (Android `aarch64` `proot` binary)

## 3. Configure Release Signing (One-Time)
Generate a signing key locally:
```bash
keytool -genkey -v -keystore freedroid-release.keystore -alias freedroid -keyalg RSA -keysize 2048 -validity 10000
base64 -w 0 freedroid-release.keystore
```
Add these 4 repository secrets in **GitHub → Settings → Secrets and variables → Actions**:
- `ANDROID_KEYSTORE_BASE64` (the base64 string above)
- `KEYSTORE_PASSWORD`
- `KEY_ALIAS` (`freedroid`)
- `KEY_PASSWORD`

## 4. Cut a Public Release
```bash
git tag v0.1.0
git push origin v0.1.0
```
GitHub Actions will automatically build the signed APK, generate `SHA256SUMS.txt`, and publish your public GitHub Release.
