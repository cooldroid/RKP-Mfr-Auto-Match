#!/bin/sh
# Build, push, and run the standalone property remap tester on a connected device.
# Needs adb and ANDROID_NDK_HOME; no root on the device: the tester patches only its
# own process's view of the property area.
set -e
cd "$(dirname "$0")"
: "${ANDROID_NDK_HOME:?set ANDROID_NDK_HOME}"
"$ANDROID_NDK_HOME/ndk-build" -C . NDK_PROJECT_PATH=. APP_BUILD_SCRIPT=jni/Android.mk NDK_APPLICATION_MK=jni/Application.mk -B
adb push libs/arm64-v8a/prop_remap_test /data/local/tmp/prop_remap_test >/dev/null
adb shell 'chmod 755 /data/local/tmp/prop_remap_test && /data/local/tmp/prop_remap_test; ec=$?; rm -f /data/local/tmp/prop_remap_test; exit $ec'
