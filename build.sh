#!/usr/bin/env bash
# Build a flashable ZIP artifact locally, the same way CI builds it
# (.github/workflows/build.yml), without publishing anything:
#
#   1. the shell test gate (what CI runs before every build)
#   2. the Zygisk native libraries, both ABIs
#   3. the standalone property-remap tester (compile check; run it on a device with
#      tests/native/run.sh)
#   4. module/bin/dl.jar (needs a JDK and Android build-tools, like CI)
#   5. a stamped copy of module/ zipped as rkp-mfr-auto-*.zip (gitignored)
#
# module/ is copied to a temp staging folder for stamping and zipping, so the
# working tree (module.prop, file modes) is left untouched, unlike CI which works
# on a disposable checkout.
#
# Usage:
#   ./build.sh                       canary: tag v<base>-canary-<shortsha>
#   ./build.sh --tag v0.4.7-pre.1    any tag; the zip is named rkp-mfr-auto-<tag>.zip
#   ./build.sh --version-code N      pin the versionCode instead of the time-based one
#   ./build.sh --skip-tests          skip the shell test gate (not recommended)
#   ./build.sh --out-dir DIR         where to put the zip (default: the repo root)
#
# The canary tag labels HEAD, but the zip contains the working tree: an uncommitted
# change rides along in the artifact (the same is true locally for CI scripts), so
# the script warns when the tree is dirty.
#
# macOS: the shell tests need GNU coreutils (brew install coreutils); the
# g-prefixed tools are picked up automatically. On Linux everything just works.
set -euo pipefail
cd "$(dirname "$0")"

die() { echo "build: $*" >&2; exit 1; }

usage() {
  awk 'NR==1{next} /^#/{sub(/^# ?/,""); print; next} {exit}' "$0"
  exit "${1:-0}"
}

TAG=""
VER_CODE=""
SKIP_TESTS=0
OUT_DIR="."
while [ $# -gt 0 ]; do
  case "$1" in
    --tag) TAG="${2:?--tag needs a value}"; shift 2 ;;
    --version-code) VER_CODE="${2:?--version-code needs a value}"; shift 2 ;;
    --skip-tests) SKIP_TESTS=1; shift ;;
    --out-dir) OUT_DIR="${2:?--out-dir needs a value}"; shift 2 ;;
    -h|--help) usage ;;
    *) die "unknown option: $1 (see --help)" ;;
  esac
done

command -v zip >/dev/null 2>&1 || die "zip not found"
command -v git >/dev/null 2>&1 || die "this needs a git checkout (version stamping reads HEAD)"

# --- toolchain discovery -------------------------------------------------------

find_ndk() {
  local d base best
  for d in "${ANDROID_NDK_HOME:-}" "${ANDROID_NDK_LATEST_HOME:-}"; do
    if [ -n "$d" ] && [ -x "$d/ndk-build" ]; then echo "$d"; return 0; fi
  done
  for base in "$HOME/Library/Android/sdk/ndk" /usr/local/lib/android/sdk/ndk "${ANDROID_HOME:-}/ndk"; do
    [ -d "$base" ] || continue
    best=$(ls "$base" 2>/dev/null | sort -V | tail -n 1)
    if [ -n "$best" ] && [ -x "$base/$best/ndk-build" ]; then echo "$base/$best"; return 0; fi
  done
  return 1
}

NDK="$(find_ndk)" || die "ndk-build not found (set ANDROID_NDK_HOME, or install an NDK)"
echo "Using NDK: $NDK"

# build_dl.sh falls back to /usr/local/lib/android/sdk (the runner path); cover the
# usual macOS location too.
if [ -z "${ANDROID_HOME:-}" ] && [ -d "$HOME/Library/Android/sdk" ]; then
  export ANDROID_HOME="$HOME/Library/Android/sdk"
fi

# --- GNU shims for the shell tests on macOS ------------------------------------
# The suite is written for GNU tools (toybox/busybox on device, GNU on the runner);
# BSD stat/touch/wc/sed differ (BSD stat has no -c, BSD wc zero-pads -l, ...), which
# fails tests that pass on device and CI. Exposing the g-prefixed coreutils under
# their GNU names makes the whole suite green on macOS too.
SHIM=""
setup_shims() {
  [ "$(uname -s)" = "Darwin" ] || return 0
  SHIM="$(mktemp -d)"
  local t g missing=""
  for t in touch stat date sed sha256sum sort fold base64 wc cp mv rm chmod; do
    g="$(command -v "g$t" 2>/dev/null || true)"
    if [ -n "$g" ]; then ln -sf "$g" "$SHIM/$t"; else missing="$missing $t"; fi
  done
  if [ -n "$missing" ]; then
    rm -rf "$SHIM"; SHIM=""
    echo "build: shell tests on macOS need GNU coreutils (missing:$missing)" >&2
    echo "build: brew install coreutils, or rerun with --skip-tests" >&2
    return 1
  fi
  export PATH="$SHIM:$PATH"
}

# --- version stamping ----------------------------------------------------------

# the newest full release decides the base version (one patch above it); same rule CI uses
BASE_VER="$(bash .github/scripts/base_version.sh)"
SHORT_SHA="$(git rev-parse HEAD | cut -c1-7)"
if [ -z "$TAG" ]; then
  TAG="${BASE_VER}-canary-${SHORT_SHA}"
  ZIP_NAME="rkp-mfr-auto-canary-${BASE_VER}-${SHORT_SHA}.zip"
else
  ZIP_NAME="rkp-mfr-auto-${TAG}.zip"
fi

if [ -z "$VER_CODE" ]; then
  VER_CODE="$(bash .github/scripts/version_code.sh)"
fi
# never hand out a build that looks like a downgrade to devices on update.json's release
UPDATE_CODE="$(sed -n 's/.*"versionCode"[[:space:]]*:[[:space:]]*\([0-9]*\).*/\1/p' update.json)"
[ -n "$UPDATE_CODE" ] || UPDATE_CODE=0
[ "$VER_CODE" -gt "$UPDATE_CODE" ] || die "versionCode $VER_CODE is not greater than update.json ($UPDATE_CODE)"

if ! git diff-index --quiet HEAD -- 2>/dev/null; then
  echo "build: WARNING: the working tree is dirty — the zip contains uncommitted changes" >&2
fi

# --- build ---------------------------------------------------------------------

if [ "$SKIP_TESTS" -eq 1 ]; then
  echo "build: skipping the shell test gate (requested)"
elif setup_shims; then
  for t in tests/*.test.sh; do
    sh "$t" >/dev/null || die "FAILED: $t"
  done
  echo "shell tests: all passed"
fi

JOBS="$(nproc 2>/dev/null || sysctl -n hw.ncpu 2>/dev/null || echo 4)"

"$NDK/ndk-build" -C zygisk NDK_PROJECT_PATH=. APP_BUILD_SCRIPT=jni/Android.mk NDK_APPLICATION_MK=jni/Application.mk -j"$JOBS"
# compile check of the standalone tester: it builds with the same
# zygisk/jni/prop_remap.hpp as the module (byte-identical)
"$NDK/ndk-build" -C tests/native NDK_PROJECT_PATH=. APP_BUILD_SCRIPT=jni/Android.mk NDK_APPLICATION_MK=jni/Application.mk -j"$JOBS"

bash .github/scripts/build_dl.sh >/dev/null

# --- stage, stamp, zip ---------------------------------------------------------

STAGE="$(mktemp -d)"
cleanup() { [ -n "$STAGE" ] && rm -rf "$STAGE"; [ -n "$SHIM" ] && rm -rf "$SHIM"; }
trap cleanup EXIT

cp -R module/. "$STAGE/"
mkdir -p "$STAGE/zygisk"
cp zygisk/libs/arm64-v8a/librkp_mfr_auto.so "$STAGE/zygisk/arm64-v8a.so"
cp zygisk/libs/armeabi-v7a/librkp_mfr_auto.so "$STAGE/zygisk/armeabi-v7a.so"
if command -v sha256sum >/dev/null 2>&1; then
  sha256sum zygisk/jni/main.cpp zygisk/jni/prop_remap.hpp zygisk/jni/zygisk.hpp zygisk/jni/Android.mk zygisk/jni/Application.mk > "$STAGE/zygisk/src.sha256"
else  # macOS without coreutils: shasum prints the same "<hash>  <file>" format
  shasum -a 256 zygisk/jni/main.cpp zygisk/jni/prop_remap.hpp zygisk/jni/zygisk.hpp zygisk/jni/Android.mk zygisk/jni/Application.mk > "$STAGE/zygisk/src.sha256"
fi
chmod 755 "$STAGE/post-fs-data.sh" "$STAGE/service.sh" "$STAGE/uninstall.sh" "$STAGE/backup.sh" "$STAGE/META-INF/com/google/android/update-binary"

# sed -i.bak + rm works with both GNU sed and BSD sed
sed -i.bak "s/^version=.*/version=$TAG/" "$STAGE/module.prop" && rm -f "$STAGE/module.prop.bak"
sed -i.bak "s/^versionCode=.*/versionCode=$VER_CODE/" "$STAGE/module.prop" && rm -f "$STAGE/module.prop.bak"

mkdir -p "$OUT_DIR"
ZIP_PATH="$(cd "$OUT_DIR" && pwd)/$ZIP_NAME"
rm -f "$ZIP_PATH"
(cd "$STAGE" && zip -r9 -q "$ZIP_PATH" .)
if command -v sha256sum >/dev/null 2>&1; then
  SUM="$(sha256sum "$ZIP_PATH" | cut -d' ' -f1)"
else
  SUM="$(shasum -a 256 "$ZIP_PATH" | cut -d' ' -f1)"
fi

echo ""
echo "tag:         $TAG"
echo "versionCode: $VER_CODE"
echo "commit:      $(git rev-parse HEAD)"
echo "artifact:    $ZIP_PATH"
echo "sha256:      $SUM"
