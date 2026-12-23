# Conditional Stack Lens: Mobile & Hybrid Client Security (MASVS v2 / MASTG)

**Trigger**: Activated by `recon-mapper` when Android (`AndroidManifest.xml`, `build.gradle`, `.kt`/`.java`), iOS (`Info.plist`, `.swift`/`.m`, `Podfile`), Flutter (`pubspec.yaml`, `.dart`), or React Native / Capacitor / Cordova mobile apps are detected.  
**Standards Grounding**: OWASP **MASVS v2** (`STORAGE`, `CRYPTO`, `AUTH`, `NETWORK`, `PLATFORM`, `CODE`, `RESILIENCE`, `PRIVACY`) & **MASTG**

---

## 1. Local Data Storage & Privacy (`MASVS-STORAGE`, `MASVS-PRIVACY`)

- **Insecure Token / Secret Storage (HIGH)**:
  - **Android**: Flag tokens/PII/keys stored in unencrypted `SharedPreferences`, plain SQLite, external storage (`/sdcard`), world-readable files (`MODE_WORLD_READABLE`), or `android:allowBackup="true"` without `dataExtractionRules`/`fullBackupContent` exclusions. Require `EncryptedSharedPreferences` / Android Keystore.
  - **iOS**: Flag tokens/secrets in `UserDefaults` (`swift-user-defaults`), unencrypted `plist`/CoreData/SQLite, or Keychain items using `kSecAttrAccessibleAlways*`. Require Keychain with `kSecAttrAccessibleWhenUnlockedThisDeviceOnly` (or `AfterFirstUnlockThisDeviceOnly` for background) + `NSFileProtectionComplete`.
  - **Flutter / React Native**: Flag `shared_preferences` or unencrypted `AsyncStorage` storing JWTs/refresh tokens/API secrets (require `flutter_secure_storage` / `react-native-keychain`).
- **Sensitive Data Leaks**: Flag tokens/PII printed to `Log.d`/`print`/`NSLog`/`console.log`, cached in keyboard autocomplete/clipboard, exposed in app-switcher screenshots (missing `FLAG_SECURE` on sensitive Android screens), or embedded backend/cloud admin secrets compiled into the binary (remember: **mobile binaries are public to reverse engineering** — never ship private API keys or `service_role` tokens!).

---

## 2. Platform Interaction, IPC, Deep Links & WebViews (`MASVS-PLATFORM`)

- **Android IPC & Exported Components (`AndroidManifest.xml`)**:
  - Flag `android:exported="true"` (or intent-filter components) on Activities, Services, BroadcastReceivers, and ContentProviders that lack explicit signature/custom permission guards or caller verification (`java/android/exported_activity`).
  - Flag pending intents created with `FLAG_MUTABLE` on implicit intents (Intent hijacking) and SQLi/path-traversal in `ContentProvider.query()` / `openFile()`.
- **Deep Links / Custom URL Schemes / Universal Links**:
  - Custom URL schemes (`myapp://callback?token=...`) can be hijacked by any malicious app on the device. Require verified **App Links** (`android:autoVerify="true"` + `assetlinks.json`) / **Universal Links** (`apple-app-site-association`), strict parameter validation, and PKCE S256 for mobile OAuth flows (using `ASWebAuthenticationSession` / Chrome Custom Tabs — NEVER embedded WebViews for OAuth!).
- **WebView Security (HIGH/CRITICAL)**:
  - **Android**: Flag `setJavaScriptEnabled(true)` combined with `addJavascriptInterface(...)` loading untrusted/non-HTTPS URLs, `setAllowFileAccess(true)`, `setAllowUniversalAccessFromFileURLs(true)`, `setAllowFileAccessFromFileURLs(true)`, `setMixedContentMode(MIXED_CONTENT_ALWAYS_ALLOW)`, or `onReceivedSslError` calling `handler.proceed()` (CRITICAL MITM!).
  - **iOS (`WKWebView`)**: Flag deprecated `UIWebView`, `javaScriptCanOpenWindowsAutomatically = true` (`swift-webview-config-allows-js-open-windows`), unvalidated `WKScriptMessageHandler` bridging untrusted origins to native code, or disabled TLS checks in `didReceive challenge`.
  - **Flutter / RN WebViews**: Validate allowed origins/schemes (`https:` only) in navigation delegates before loading or exposing JS channels.

---

## 3. Network, Cryptography & Local Authentication (`MASVS-NETWORK`, `CRYPTO`, `AUTH`)

- **Cleartext Traffic & TLS Bypass (CRITICAL/HIGH)**:
  - **Android**: Flag `android:usesCleartextTraffic="true"`, `network_security_config.xml` with `<base-config cleartextTrafficPermitted="true">` or trusting `<certificates src="user"/>` in release builds, custom `X509TrustManager` accepting all certs, or `HostnameVerifier` returning `true`.
  - **iOS**: Flag `Info.plist` `NSAllowsArbitraryLoads = true` / `NSExceptionAllowsInsecureHTTPLoads` without narrow justification, or `URLSessionDelegate` blindly accepting untrusted server trust.
- **Mobile Crypto (`MASVS-CRYPTO`)**:
  - Require hardware-backed keys (Android Keystore / iOS Secure Enclave), authenticated ciphers (AES-GCM), CSPRNG (`SecureRandom`, `SecRandomCopyBytes`), and zero hardcoded symmetric keys/IVs in app code.
- **Biometric / Local Auth (`MASVS-AUTH`)**:
  - Flag boolean-only biometric checks (`if (biometricSuccess) login()`) that can be trivially bypassed by hooking/instrumentation when guarding sensitive local keys. For high-assurance secrets (`L2`/`L3`), bind biometric auth directly to a **`CryptoObject`** (Android `BiometricPrompt`) or Keychain `SecAccessControl` (`biometryCurrentSet`) so the OS unlocks the cryptographic key only upon hardware-verified authentication.
  - Ensure server-side session revocation on logout and short-lived access tokens + rotated refresh tokens.

---

## 4. Build Hardening & Code Quality (`MASVS-CODE`, `MASVS-RESILIENCE`)

- Flag `android:debuggable="true"` in release manifests, `WebView.setWebContentsDebuggingEnabled(true)` outside `BuildConfig.DEBUG`, unstripped debug symbols/source maps in release builds, disabled ProGuard/R8 shrinking where appropriate, and native C/C++ JNI/NDK memory safety sinks (`strcpy`, unchecked lengths).
- Check Flutter/RN/Android/iOS SQLite raw queries (`rawQuery("... " + input)`) for local SQL injection (`swift-potential-sqlite-injection`).
