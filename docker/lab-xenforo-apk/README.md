# XenForo-style lab WebView APK fixture

Owner-built, lab-only Android WebView client for the V4 XenForo-style forum
fixture (`docker/lab-xenforo`). It is a fixture, not a third-party app or
target. It has no real credentials, analytics, ads, or third-party endpoints.

## Static source (always available)

- `AndroidManifest.xml`: `INTERNET`, WebView feature, exported main activity,
  `android:networkSecurityConfig="@xml/network_security_config"`, and lab
  deeplink scheme `pwnixxf://forum/thread/...` / `pwnixxf://forum/admin`.
- `res/xml/network_security_config.xml`: cleartext/domain allowlist restricted
  to lab hosts `127.0.0.1`, `localhost` and emulator loopback alias `10.0.2.2`
  (base config denies cleartext; no wildcard or third-party domains).
- `MainActivity.java`: `WebView` with JavaScript enabled (lab-only stored-XSS
  path), file/content access disabled, lab-host allowlist for both top-level
  navigation (`shouldOverrideUrlLoading`) and every subresource request
  (`shouldInterceptRequest` returns 403 for non-allowlisted hosts, blocking
  external script/img/fetch egress), deeplink handling.
- `settings.gradle` / `build.gradle`: pinned Android Gradle Plugin `8.7.3`,
  `compileSdk 35`, `buildToolsVersion '35.0.0'`, `minSdk 24`; the Android
  source set wires `res.srcDirs = ['res']` so
  `res/xml/network_security_config.xml` is included in the APK build.

## Execution-mode truthfulness

The fixture backend's admin bot is deterministic server-side simulation only
(`execution_mode=simulation`); it is not a real browser/WebView victim run.
Real victim browser execution is unavailable and fails closed with
`capability_skip` (`RealAdminBotVisit`). Never cite simulation as browser or
WebView execution proof beyond the label.

## Static-only lane (default when Android SDK is absent)

The fixture Dockerfile defaults to `PWNIX_ANDROID_LIVE=0`. In that lane no
Android SDK is downloaded and no APK is built; the image only validates the
static manifest/source assets. `labfixtures.WebViewAPKPath()` returns `"",
false` and unit tests exercise the static-only lane. This is an honest
`capability_skip`, never a fabricated APK.

## Gated Android SDK / live lane

Building the APK requires the opt-in Android SDK lane and an explicit host
opt-in:

```sh
PWNIX_V4_ANDROID_LIVE=1 docker compose --profile lab-v4-xenforo-apk build lab-xenforo-apk
PWNIX_V4_ANDROID_LIVE=1 go test ./internal/labfixtures -run TestXenForoAndroidLive -count=1
```

The gated stage uses pinned base image digests, Android command-line tools
`11076708` (SHA-1 verified), platform `android-35`, build-tools `35.0.0`,
Gradle `8.9` and AGP `8.7.3`. It writes the APK to
`/opt/pwnix/xenforo/lab-xenforo-webview-debug.apk` inside the image or to
`docker/lab-xenforo-apk/build/outputs/apk/debug/lab-xenforo-webview-debug.apk`
for an operator build. Set `PWNIX_XENFORO_APK_PATH` to point
`WebViewAPKPath()` at a built fixture APK. A missing/unbuilt APK yields a
documented skip in `TestXenForoAndroidLive`.

## Lab usage

The WebView loads only loopback/emulator-lab hosts (`127.0.0.1`, `localhost`,
`10.0.2.2`). For an emulator, run `adb reverse tcp:18091 tcp:18091` or use the
emulator loopback alias `10.0.2.2:18091`. The fixture has no host ports in its
compose profile, no privileged mode, no host mounts and no external egress.
