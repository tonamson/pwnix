# Pwnix V4 Android WebView client fixture for the owner-built XenForo-style
# lab. The default build is the static-only lane: no Android SDK download and
# no APK build (labfixtures.WebViewAPKPath returns "", false). Building the
# APK requires the gated Android SDK lane with PWNIX_ANDROID_LIVE=1 and the
# host opt-in PWNIX_V4_ANDROID_LIVE=1. No ports, no privileged mode, no host
# mounts and no third-party runtime target.
#
# Pins (verified 2026-12-20):
#   - Static lane base: debian:bookworm-slim
#     OCI index digest sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c
#   - Gated SDK lane base: gradle:8.9-jdk17 (Gradle 8.9, JDK 17)
#     OCI index digest sha256:682c0245826af1e6f5f7b95306cc7039d3d8d8e8de06b1a330e6f9015ee757a0
#   - Android command-line tools 11076708 (linux archive from Google's pinned
#     repository version, SHA-1 d313adb7aedccf6cf0cfca51ec180f0059f5f8f8)
#   - Android platform android-35, build-tools 35.0.0
#   - Android Gradle Plugin 8.7.3 (pinned in settings.gradle)
FROM debian:bookworm-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c AS static

LABEL org.opencontainers.image.title="pwnix-lab-xenforo-apk" \
      org.opencontainers.image.description="Owner-built V4 Android WebView fixture source (static-only by default; SDK lane gated)" \
      org.opencontainers.image.version="fixture=1,agp=8.7.3,compileSdk=35,buildTools=35.0.0" \
      org.opencontainers.image.licenses="MIT" \
      org.pwnix.lab.fixture="lab-xenforo-apk" \
      org.pwnix.lab.static_only_default="true"

COPY docker/lab-xenforo-apk/ /opt/pwnix/lab-xenforo-apk/
RUN set -eu; \
    test -f /opt/pwnix/lab-xenforo-apk/AndroidManifest.xml; \
    test -f /opt/pwnix/lab-xenforo-apk/MainActivity.java; \
    test -f /opt/pwnix/lab-xenforo-apk/res/xml/network_security_config.xml; \
    grep -qF "res.srcDirs = ['res']" /opt/pwnix/lab-xenforo-apk/build.gradle; \
    grep -q 'android.webkit.WebView' /opt/pwnix/lab-xenforo-apk/MainActivity.java; \
    grep -q 'shouldInterceptRequest' /opt/pwnix/lab-xenforo-apk/MainActivity.java; \
    grep -q 'networkSecurityConfig' /opt/pwnix/lab-xenforo-apk/AndroidManifest.xml; \
    grep -q 'pwnixxf' /opt/pwnix/lab-xenforo-apk/AndroidManifest.xml; \
    grep -q '10.0.2.2' /opt/pwnix/lab-xenforo-apk/res/xml/network_security_config.xml; \
    chmod -R a+rX /opt/pwnix/lab-xenforo-apk

USER 65532:65532
CMD ["/bin/true"]

FROM gradle:8.9-jdk17@sha256:682c0245826af1e6f5f7b95306cc7039d3d8d8e8de06b1a330e6f9015ee757a0 AS android-sdk-lane

ARG PWNIX_ANDROID_LIVE=0
ARG ANDROID_CMDLINE_TOOLS_VERSION=11076708
ARG ANDROID_CMDLINE_TOOLS_SHA1=d313adb7aedccf6cf0cfca51ec180f0059f5f8f8
ARG ANDROID_PLATFORM=android-35
ARG ANDROID_BUILD_TOOLS=35.0.0

ENV ANDROID_HOME=/opt/android-sdk \
    ANDROID_SDK_ROOT=/opt/android-sdk

USER root
COPY --from=static /opt/pwnix/lab-xenforo-apk /opt/pwnix/lab-xenforo-apk

# Gated SDK lane: when PWNIX_ANDROID_LIVE != 1 the layer is a documented
# static-only skip. When it is 1, the pinned SDK/build-tools are installed and
# the WebView APK is built; failures surface honestly instead of faking an APK.
# Note: Google's version-pinned command-line tools archive filename ends in
# "_latest.zip"; the exact version (11076708) and SHA-1 are pinned above.
RUN set -eu; \
    mkdir -p /opt/android-sdk/cmdline-tools /opt/pwnix/xenforo; \
    if [ "$PWNIX_ANDROID_LIVE" != "1" ]; then \
        echo "static-only lane: PWNIX_ANDROID_LIVE=${PWNIX_ANDROID_LIVE}; Android SDK APK build skipped (WebViewAPKPath=false)"; \
        chown -R 65532:65532 /opt/pwnix; \
        exit 0; \
    fi; \
    apt-get update; \
    apt-get install -y --no-install-recommends ca-certificates curl unzip; \
    rm -rf /var/lib/apt/lists/* /var/cache/apt/archives/*; \
    curl -fsSL -o /tmp/cmdline-tools.zip "https://dl.google.com/android/repository/commandlinetools-linux-${ANDROID_CMDLINE_TOOLS_VERSION}_latest.zip"; \
    echo "${ANDROID_CMDLINE_TOOLS_SHA1}  /tmp/cmdline-tools.zip" | sha1sum -c -; \
    unzip -q /tmp/cmdline-tools.zip -d /opt/android-sdk/cmdline-tools; \
    mv /opt/android-sdk/cmdline-tools/cmdline-tools "/opt/android-sdk/cmdline-tools/${ANDROID_CMDLINE_TOOLS_VERSION}"; \
    rm -f /tmp/cmdline-tools.zip; \
    yes | "/opt/android-sdk/cmdline-tools/${ANDROID_CMDLINE_TOOLS_VERSION}/bin/sdkmanager" --sdk_root=/opt/android-sdk --licenses >/dev/null; \
    "/opt/android-sdk/cmdline-tools/${ANDROID_CMDLINE_TOOLS_VERSION}/bin/sdkmanager" --sdk_root=/opt/android-sdk "platforms;${ANDROID_PLATFORM}" "build-tools;${ANDROID_BUILD_TOOLS}" >/dev/null; \
    cd /opt/pwnix/lab-xenforo-apk; \
    gradle --no-daemon --project-cache-dir /tmp/gradle-project-cache assembleDebug; \
    cp build/outputs/apk/debug/lab-xenforo-webview-debug.apk /opt/pwnix/xenforo/lab-xenforo-webview-debug.apk; \
    chown -R 65532:65532 /opt/pwnix/xenforo

USER 65532:65532
CMD ["/bin/true"]
