#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-only
# RecognizeMe Unified PKG Builder
#
# Builds BOTH `RecognizeMe.app` and `RecognizeMe.prefPane` in Release mode, verifies strict
# version parity and signing consistency, attaches bilingual (zh-Hans / en) Light & Dark
# installer UI resources (Welcome, ReadMe, Component Licenses, Conclusion, Retina watermarks),
# and produces a single unified macOS installer package:
#   - `/Applications/RecognizeMe.app`
#   - `/Library/PreferencePanes/RecognizeMe.prefPane`
#
# Usage:
#   bash Packaging/build_pkg.sh [options]
#
# Options:
#   --stage <stage>      Run a specific pipeline stage instead of all stages:
#                          all (default) | build | sign | package | notarize | verify
#   --pkg <path>         Explicit path to an existing `.pkg` (for `--stage notarize` or `verify`)
#   --version <ver>      Override MARKETING_VERSION (default: latest git v* release tag, else Xcode project setting)
#   --build <num>        Override CFBundleVersion / build number (default: timestamp YYYYMMDDHHMM)
#   --pkg-name <file>    Override output PKG filename (default: RecognizeMe-<version>.pkg)
#   --no-xcode-signing   Skip Xcode automatic signing during compile (auto-enabled when DEVELOPER_ID_APP is set)
#   --allow-adhoc        Permit fallback to ad-hoc signing (WARNING: resets TCC permissions & Keychain ACLs)
#   --keep-build-dir     Keep temporary build directory after build instead of auto-cleaning
#   --open               Open the resulting PKG in Installer.app after verification
#   --install            Install the resulting PKG directly via `sudo installer -pkg ... -target /`
#   -h, --help           Show this help message
#
# Optional distribution signing & notarization environment variables:
#   DEVELOPER_ID_APP="Developer ID Application: <Name> (<TEAMID>)"
#   DEVELOPER_ID_INSTALLER="Developer ID Installer: <Name> (<TEAMID>)"
#   DEVELOPER_ID_PROVISIONING_PROFILE="<path-to-Developer-ID-.provisionprofile>" # optional, enables Data Protection Keychain
#   NOTARY_PROFILE="<keychain-profile-created-with-notarytool-store-credentials>"
#   SIGNING_KEYCHAIN="<path-to-custom-keychain>"   # optional, e.g. temporary CI keychain
#   NOTARY_KEYCHAIN="<path-to-notary-keychain>"    # optional, defaults to SIGNING_KEYCHAIN
#
set -euo pipefail

usage() {
    sed -n '2,35p' "$0" | sed 's/^# \{0,1\}//'
}

STAGE="all"
EXPLICIT_PKG_PATH=""
OVERRIDE_VERSION=""
OVERRIDE_BUILD=""
OVERRIDE_PKG_NAME=""
NO_XCODE_SIGNING=0
ALLOW_ADHOC=0
KEEP_BUILD_DIR=0
ACTION_OPEN=0
ACTION_INSTALL=0

while [ $# -gt 0 ]; do
    case "$1" in
        --stage)
            [ $# -ge 2 ] || { echo "ERROR: --stage requires a value." >&2; exit 2; }
            STAGE="$2"
            shift 2
            ;;
        --pkg)
            [ $# -ge 2 ] || { echo "ERROR: --pkg requires a value." >&2; exit 2; }
            EXPLICIT_PKG_PATH="$2"
            shift 2
            ;;
        --version)
            [ $# -ge 2 ] || { echo "ERROR: --version requires a value." >&2; exit 2; }
            OVERRIDE_VERSION="$2"
            shift 2
            ;;
        --build)
            [ $# -ge 2 ] || { echo "ERROR: --build requires a value." >&2; exit 2; }
            OVERRIDE_BUILD="$2"
            shift 2
            ;;
        --pkg-name)
            [ $# -ge 2 ] || { echo "ERROR: --pkg-name requires a value." >&2; exit 2; }
            OVERRIDE_PKG_NAME="$2"
            shift 2
            ;;
        --no-xcode-signing)
            NO_XCODE_SIGNING=1
            shift
            ;;
        --allow-adhoc)
            ALLOW_ADHOC=1
            shift
            ;;
        --keep-build-dir)
            KEEP_BUILD_DIR=1
            shift
            ;;
        --open)
            ACTION_OPEN=1
            shift
            ;;
        --install)
            ACTION_INSTALL=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "ERROR: Unknown option '$1'. Run with --help for usage." >&2
            exit 2
            ;;
    esac
done

case "$STAGE" in
    all|build|sign|package|notarize|verify)
        ;;
    *)
        echo "ERROR: Unknown --stage '$STAGE'. Expected one of: all, build, sign, package, notarize, verify." >&2
        exit 2
        ;;
esac

if [ -n "$OVERRIDE_VERSION" ] && [[ ! "$OVERRIDE_VERSION" =~ ^[0-9]+\.[0-9]+(\.[0-9]+)?$ ]]; then
    echo "ERROR: --version must match numeric X.Y or X.Y.Z format: $OVERRIDE_VERSION" >&2
    exit 2
fi

if [ -n "$OVERRIDE_BUILD" ] && [[ ! "$OVERRIDE_BUILD" =~ ^[0-9]+(\.[0-9]+)*$ ]]; then
    echo "ERROR: --build must match numeric CFBundleVersion format: $OVERRIDE_BUILD" >&2
    exit 2
fi

if [ -n "$OVERRIDE_PKG_NAME" ]; then
    case "$OVERRIDE_PKG_NAME" in
        */*|*..*)
            echo "ERROR: --pkg-name must be a plain filename without path separators: $OVERRIDE_PKG_NAME" >&2
            exit 2
            ;;
        *.pkg)
            ;;
        *)
            echo "ERROR: --pkg-name must end with .pkg: $OVERRIDE_PKG_NAME" >&2
            exit 2
            ;;
    esac
fi

if [ "$ACTION_OPEN" -eq 1 ] && [ "$ACTION_INSTALL" -eq 1 ]; then
    echo "ERROR: --open and --install are mutually exclusive." >&2
    exit 2
fi

if [ "$ACTION_OPEN" -eq 1 ] || [ "$ACTION_INSTALL" -eq 1 ]; then
    case "$STAGE" in
        build|sign)
            echo "ERROR: --open and --install require a packaged PKG (not valid with --stage $STAGE)." >&2
            exit 2
            ;;
    esac
fi

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PACKAGING_DIR="$ROOT/Packaging"
RESOURCES_SRC="$PACKAGING_DIR/resources"
OUT_DIR="${RECOGNIZEME_PKG_OUT_DIR:-$ROOT/build}"

# Stage outside `~/Documents` (which may be iCloud FileProvider-backed and inject xattrs
# that break strict `codesign --verify` & notarization), using an unpredictable `0700` temp directory
# (`mktemp -d`) by default to prevent `/tmp` symlink / TOCTOU staging races (CWE-377).
CLEANUP_BUILD_ROOT=0
if [ -n "${RECOGNIZEME_PKG_BUILD_DIR:-}" ]; then
    BUILD_ROOT="$RECOGNIZEME_PKG_BUILD_DIR"
    if [ -L "$BUILD_ROOT" ]; then
        echo "ERROR: Refusing symlinked RECOGNIZEME_PKG_BUILD_DIR: $BUILD_ROOT" >&2
        exit 1
    fi
    case "$STAGE" in
        all|build)
            rm -rf "$BUILD_ROOT"
            mkdir -p -m 700 "$BUILD_ROOT"
            if [ "$STAGE" = "all" ] && [ "$KEEP_BUILD_DIR" -eq 0 ]; then
                CLEANUP_BUILD_ROOT=1
            fi
            ;;
        sign|package)
            if [ ! -d "$BUILD_ROOT" ]; then
                echo "ERROR: --stage $STAGE requires an existing RECOGNIZEME_PKG_BUILD_DIR containing staged bundles: $BUILD_ROOT" >&2
                exit 1
            fi
            ;;
        notarize|verify)
            mkdir -p -m 700 "$BUILD_ROOT"
            ;;
    esac
else
    case "$STAGE" in
        sign|package)
            echo "ERROR: --stage $STAGE requires RECOGNIZEME_PKG_BUILD_DIR pointing to staged bundles." >&2
            exit 2
            ;;
        all|build|notarize|verify)
            BUILD_ROOT="$(mktemp -d "${TMPDIR:-/tmp}/recognizeme-pkg-build.XXXXXXXXXX")"
            chmod 700 "$BUILD_ROOT"
            if [ "$STAGE" != "build" ] && [ "$KEEP_BUILD_DIR" -eq 0 ]; then
                CLEANUP_BUILD_ROOT=1
            fi
            ;;
    esac
fi

DERIVED_DATA="$BUILD_ROOT/DerivedData"
STAGE_APP="$BUILD_ROOT/stage_app"
STAGE_PREFPANE="$BUILD_ROOT/stage_prefpane"
STAGE_RESOURCES="$BUILD_ROOT/installer_resources"
SCRIPTS_PRE="$BUILD_ROOT/scripts_pre"
SCRIPTS_POST="$BUILD_ROOT/scripts_post"
COMP_DIR="$BUILD_ROOT/components"

APP_SRC="$DERIVED_DATA/Build/Products/Release/RecognizeMe.app"
PREFPANE_SRC="$DERIVED_DATA/Build/Products/Release/RecognizeMe.prefPane"

# Default build number uses local timestamp (YYYYMMDDHHMM) so every PKG cleanly triggers
# upgrade detection & SMAppService finalization without colliding on identical CFBundleVersion.
BUILD_NUM="${OVERRIDE_BUILD:-$(date +%Y%m%d%H%M)}"

# Resolve MARKETING_VERSION: explicit --version (used by GitHub Release CI) > latest git v* release tag > Xcode project default.
RESOLVED_VERSION="$OVERRIDE_VERSION"
VERSION_SOURCE="explicit --version"
if [ -z "$RESOLVED_VERSION" ]; then
    GIT_TAG="$(git -C "$ROOT" describe --tags --abbrev=0 --match '[vV][0-9]*' 2>/dev/null || true)"
    if [ -n "$GIT_TAG" ]; then
        TAG_VERSION_RAW="${GIT_TAG#[vV]}"
        if [[ "$TAG_VERSION_RAW" =~ ^([0-9]+\.[0-9]+(\.[0-9]+)?)([-+.][0-9A-Za-z.-]+)?$ ]]; then
            RESOLVED_VERSION="${BASH_REMATCH[1]}"
            VERSION_SOURCE="git tag $GIT_TAG"
        fi
    fi
fi
if [ -z "$RESOLVED_VERSION" ]; then
    VERSION_SOURCE="Xcode project default"
fi

cleanup_build_root() {
    if [ "$CLEANUP_BUILD_ROOT" -eq 1 ] && [ -n "${BUILD_ROOT:-}" ] && [ -d "$BUILD_ROOT" ]; then
        rm -rf "$BUILD_ROOT"
    fi
}
trap cleanup_build_root EXIT

# Shared state populated across stages (or reloaded from staged bundles / expanded PKG).
APP_SHORT_VER=""
APP_BUILD_VER=""
APP_MIN_OS=""
APP_ICON_NAME=""
PANE_SHORT_VER=""
PANE_BUILD_VER=""
ACTIVE_SIGN_LABEL=""
FINAL_PKG=""

verify_bundle_metadata() {
    local app_bundle="$1"
    local prefpane_bundle="$2"
    local enforce_requested_version="${3:-0}"

    if [ ! -d "$app_bundle" ]; then
        echo "ERROR: RecognizeMe.app not found at $app_bundle" >&2
        exit 1
    fi
    if [ ! -d "$prefpane_bundle" ]; then
        echo "ERROR: RecognizeMe.prefPane not found at $prefpane_bundle" >&2
        exit 1
    fi

    APP_SHORT_VER=$(/usr/libexec/PlistBuddy -c "Print :CFBundleShortVersionString" "$app_bundle/Contents/Info.plist")
    APP_BUILD_VER=$(/usr/libexec/PlistBuddy -c "Print :CFBundleVersion" "$app_bundle/Contents/Info.plist")
    APP_MIN_OS=$(/usr/libexec/PlistBuddy -c "Print :LSMinimumSystemVersion" "$app_bundle/Contents/Info.plist")
    APP_ICON_NAME=$(/usr/libexec/PlistBuddy -c "Print :CFBundleIconName" "$app_bundle/Contents/Info.plist" 2>/dev/null || true)
    if [ -z "$APP_ICON_NAME" ]; then
        echo "ERROR: CFBundleIconName missing from RecognizeMe.app/Contents/Info.plist (check ASSETCATALOG_COMPILER_APPICON_NAME)" >&2
        exit 1
    fi

    local app_su_feed app_su_pubkey app_su_autocheck app_su_interval app_su_autodownload app_su_signed_feed
    app_su_feed=$(/usr/libexec/PlistBuddy -c "Print :SUFeedURL" "$app_bundle/Contents/Info.plist" 2>/dev/null || true)
    app_su_pubkey=$(/usr/libexec/PlistBuddy -c "Print :SUPublicEDKey" "$app_bundle/Contents/Info.plist" 2>/dev/null || true)
    app_su_autocheck=$(/usr/libexec/PlistBuddy -c "Print :SUEnableAutomaticChecks" "$app_bundle/Contents/Info.plist" 2>/dev/null || true)
    app_su_interval=$(/usr/libexec/PlistBuddy -c "Print :SUScheduledCheckInterval" "$app_bundle/Contents/Info.plist" 2>/dev/null || true)
    app_su_autodownload=$(/usr/libexec/PlistBuddy -c "Print :SUAutomaticallyUpdate" "$app_bundle/Contents/Info.plist" 2>/dev/null || true)
    app_su_signed_feed=$(/usr/libexec/PlistBuddy -c "Print :SURequireSignedFeed" "$app_bundle/Contents/Info.plist" 2>/dev/null || true)
    if [[ "$app_su_feed" != https://* ]]; then
        echo "ERROR: SUFeedURL must be an https:// URL in RecognizeMe.app/Contents/Info.plist (got: '$app_su_feed')" >&2
        exit 1
    fi
    if [ -z "$app_su_pubkey" ]; then
        echo "ERROR: SUPublicEDKey missing from RecognizeMe.app/Contents/Info.plist" >&2
        exit 1
    fi
    if [ "$app_su_autocheck" != "true" ] || [ "$app_su_autodownload" != "false" ] || [ "$app_su_signed_feed" != "true" ] || [ "$app_su_interval" != "86400" ]; then
        echo "ERROR: Unexpected Sparkle Info.plist settings: autoCheck=$app_su_autocheck autoDownload=$app_su_autodownload signedFeed=$app_su_signed_feed interval=$app_su_interval" >&2
        exit 1
    fi
    if [ ! -f "$app_bundle/Contents/Frameworks/Sparkle.framework/Versions/B/Sparkle" ]; then
        echo "ERROR: Embedded Sparkle.framework missing from $app_bundle/Contents/Frameworks/" >&2
        exit 1
    fi

    PANE_SHORT_VER=$(/usr/libexec/PlistBuddy -c "Print :CFBundleShortVersionString" "$prefpane_bundle/Contents/Info.plist")
    PANE_BUILD_VER=$(/usr/libexec/PlistBuddy -c "Print :CFBundleVersion" "$prefpane_bundle/Contents/Info.plist")
    local pane_pkg_type pane_principal pane_icon pane_label
    pane_pkg_type=$(/usr/libexec/PlistBuddy -c "Print :CFBundlePackageType" "$prefpane_bundle/Contents/Info.plist")
    pane_principal=$(/usr/libexec/PlistBuddy -c "Print :NSPrincipalClass" "$prefpane_bundle/Contents/Info.plist")
    pane_icon=$(/usr/libexec/PlistBuddy -c "Print :NSPrefPaneIconFile" "$prefpane_bundle/Contents/Info.plist")
    pane_label=$(/usr/libexec/PlistBuddy -c "Print :NSPrefPaneIconLabel" "$prefpane_bundle/Contents/Info.plist")

    if [ "$APP_SHORT_VER" != "$PANE_SHORT_VER" ] || [ "$APP_BUILD_VER" != "$PANE_BUILD_VER" ]; then
        echo "ERROR: Version mismatch! App=${APP_SHORT_VER}(${APP_BUILD_VER}) vs PrefPane=${PANE_SHORT_VER}(${PANE_BUILD_VER})" >&2
        exit 1
    fi
    if [ "$enforce_requested_version" -eq 1 ]; then
        if [ -n "$RESOLVED_VERSION" ] && [ "$APP_SHORT_VER" != "$RESOLVED_VERSION" ]; then
            echo "ERROR: Built CFBundleShortVersionString '$APP_SHORT_VER' does not match resolved version '$RESOLVED_VERSION' ($VERSION_SOURCE)" >&2
            exit 1
        fi
        if [ "$APP_BUILD_VER" != "$BUILD_NUM" ]; then
            echo "ERROR: Built CFBundleVersion '$APP_BUILD_VER' does not match requested build '$BUILD_NUM'" >&2
            exit 1
        fi
    else
        if [ -n "$OVERRIDE_VERSION" ] && [ "$APP_SHORT_VER" != "$OVERRIDE_VERSION" ]; then
            echo "ERROR: Bundle CFBundleShortVersionString '$APP_SHORT_VER' does not match --version '$OVERRIDE_VERSION'" >&2
            exit 1
        fi
        if [ -n "$OVERRIDE_BUILD" ] && [ "$APP_BUILD_VER" != "$OVERRIDE_BUILD" ]; then
            echo "ERROR: Bundle CFBundleVersion '$APP_BUILD_VER' does not match --build '$OVERRIDE_BUILD'" >&2
            exit 1
        fi
    fi
    if [ "$pane_pkg_type" != "BNDL" ] || [ "$pane_principal" != "RecognizeMePrefPane" ]; then
        echo "ERROR: Invalid prefPane Info.plist keys: type=$pane_pkg_type principal=$pane_principal" >&2
        exit 1
    fi
    if /usr/libexec/PlistBuddy -c "Print :NSMainNibFile" "$prefpane_bundle/Contents/Info.plist" >/dev/null 2>&1; then
        echo "ERROR: NSMainNibFile must NOT be present in RecognizeMe.prefPane/Contents/Info.plist" >&2
        exit 1
    fi
    echo "    Version parity OK: ${APP_SHORT_VER} (${APP_BUILD_VER}) | minOS=${APP_MIN_OS} | BNDL | ${pane_principal} | ${pane_icon} | ${pane_label}"
}

resolve_final_pkg_path() {
    if [ -n "$EXPLICIT_PKG_PATH" ]; then
        FINAL_PKG="$EXPLICIT_PKG_PATH"
    elif [ -n "$OVERRIDE_PKG_NAME" ]; then
        FINAL_PKG="$OUT_DIR/$OVERRIDE_PKG_NAME"
    elif [ -n "$APP_SHORT_VER" ]; then
        FINAL_PKG="$OUT_DIR/RecognizeMe-${APP_SHORT_VER}.pkg"
    elif [ -n "$RESOLVED_VERSION" ]; then
        FINAL_PKG="$OUT_DIR/RecognizeMe-${RESOLVED_VERSION}.pkg"
    else
        echo "ERROR: Could not determine PKG path. Pass --pkg <path> or --pkg-name <filename>." >&2
        exit 2
    fi
}

run_xcodebuild() {
    local scheme="$1"
    local archs="$2"
    local log_file="$BUILD_ROOT/xcodebuild-${scheme}.log"
    if xcodebuild \
      -project "$ROOT/RecognizeMe.xcodeproj" \
      -scheme "$scheme" \
      -configuration Release \
      -destination "generic/platform=macOS" \
      -derivedDataPath "$DERIVED_DATA" \
      "ARCHS=$archs" \
      "${XCODEBUILD_ARGS[@]}" \
      build >"$log_file" 2>&1; then
        tail -n 10 "$log_file"
    else
        echo "ERROR: xcodebuild failed for scheme '$scheme'. Last 120 lines of build log:" >&2
        tail -n 120 "$log_file" >&2
        return 1
    fi
}

stage_build() {
    # Validate install script syntax & pinned AntiSpoofLiveness model SHA-256 upfront before compiling.
    bash -n "$PACKAGING_DIR/scripts/preinstall"
    bash -n "$PACKAGING_DIR/scripts/postinstall"
    bash "$PACKAGING_DIR/verify_antispoof_model.sh"

    mkdir -p "$DERIVED_DATA" "$STAGE_APP" "$STAGE_PREFPANE"

    XCODEBUILD_ARGS=(
      "CURRENT_PROJECT_VERSION=$BUILD_NUM"
    )
    if [ -n "$RESOLVED_VERSION" ]; then
        XCODEBUILD_ARGS+=("MARKETING_VERSION=$RESOLVED_VERSION")
    fi
    if [ "$NO_XCODE_SIGNING" -eq 1 ] || [ -n "${DEVELOPER_ID_APP:-}" ]; then
        XCODEBUILD_ARGS+=(
          "CODE_SIGNING_ALLOWED=NO"
          "CODE_SIGNING_REQUIRED=NO"
          "CODE_SIGN_IDENTITY="
        )
    fi

    echo "==> [1/6] Building Release RecognizeMe.app & RecognizeMe.prefPane (version ${RESOLVED_VERSION:-project-default}, build $BUILD_NUM, source: $VERSION_SOURCE)..."
    # RecognizeMe embeds Sparkle.xcframework (arm64 + x86_64; no arm64e slice), while
    # RecognizeMeSettings does not link Sparkle and retains arm64 + arm64e pointer authentication.
    run_xcodebuild RecognizeMe "arm64"
    run_xcodebuild RecognizeMeSettings "arm64 arm64e"

    echo "==> [2/6] Verifying version parity, minimum OS, compiled localizations, & required prefPane Info.plist keys..."
    verify_bundle_metadata "$APP_SRC" "$PREFPANE_SRC" 1
    python3 "$ROOT/Tools/verify_localization.py" \
      --skip-source-checks \
      --verify-bundle "$APP_SRC" \
      --verify-bundle "$PREFPANE_SRC" \
      --runtime-check

    # Stage clean copies (strip Finder info / resource-fork detritus so strict codesign & notarization always pass)
    rm -rf "$STAGE_APP/RecognizeMe.app" "$STAGE_PREFPANE/RecognizeMe.prefPane"
    ditto --norsrc --noextattr "$APP_SRC" "$STAGE_APP/RecognizeMe.app"
    ditto --norsrc --noextattr "$PREFPANE_SRC" "$STAGE_PREFPANE/RecognizeMe.prefPane"
    xattr -cr "$STAGE_APP/RecognizeMe.app" "$STAGE_PREFPANE/RecognizeMe.prefPane"
    echo "    Staged clean bundles under $BUILD_ROOT"
}

sign_sparkle_framework() {
    local sign_identity="$1"
    local mode="$2" # developer-id | apple-development | adhoc
    local sparkle_fw="$STAGE_APP/RecognizeMe.app/Contents/Frameworks/Sparkle.framework"
    local sparkle_ver="$sparkle_fw/Versions/B"
    if [ ! -d "$sparkle_ver" ]; then
        echo "ERROR: Sparkle.framework/Versions/B not found inside staged RecognizeMe.app" >&2
        exit 1
    fi

    local common_args=(--force --sign "$sign_identity")
    if [ "$mode" = "developer-id" ]; then
        common_args+=(--options runtime --timestamp)
        if [ "${#CODESIGN_KEYCHAIN_ARGS[@]}" -gt 0 ]; then
            common_args+=("${CODESIGN_KEYCHAIN_ARGS[@]}")
        fi
    elif [ "$mode" = "apple-development" ] || [ "$mode" = "adhoc" ]; then
        # Local fork: keep Hardened Runtime on ad-hoc builds too (blocks DYLD injection into the
        # process that holds Accessibility + the escrowed login password).
        common_args+=(--options runtime)
    fi

    # Sign Sparkle nested components strictly inside-out so Hardened Runtime, notarization,
    # and Sparkle's XPC Team ID check all pass cleanly.
    if [ -d "$sparkle_ver/XPCServices" ]; then
        for xpc in "$sparkle_ver/XPCServices/"*.xpc; do
            [ -d "$xpc" ] || continue
            codesign "${common_args[@]}" --preserve-metadata=entitlements "$xpc"
        done
    fi
    if [ -f "$sparkle_ver/Autoupdate" ]; then
        codesign "${common_args[@]}" "$sparkle_ver/Autoupdate"
    fi
    if [ -d "$sparkle_ver/Updater.app" ]; then
        codesign "${common_args[@]}" "$sparkle_ver/Updater.app"
    fi
    codesign "${common_args[@]}" "$sparkle_fw"
}

stage_sign() {
    echo "==> [3/6] Code signing check & TCC/Keychain identity consistency guard..."
    if [ ! -d "$STAGE_APP/RecognizeMe.app" ] || [ ! -d "$STAGE_PREFPANE/RecognizeMe.prefPane" ]; then
        echo "ERROR: Staged bundles not found under $STAGE_APP / $STAGE_PREFPANE. Run --stage build first." >&2
        exit 1
    fi
    xattr -cr "$STAGE_APP/RecognizeMe.app" "$STAGE_PREFPANE/RecognizeMe.prefPane"

    CODESIGN_KEYCHAIN_ARGS=()
    if [ -n "${SIGNING_KEYCHAIN:-}" ]; then
        CODESIGN_KEYCHAIN_ARGS=(--keychain "$SIGNING_KEYCHAIN")
    fi

    local inspect_app_path="$APP_SRC"
    if [ ! -d "$inspect_app_path" ]; then
        inspect_app_path="$STAGE_APP/RecognizeMe.app"
    fi

    # Preserve Xcode's merged entitlements (e.g. `com.apple.application-identifier` for Data Protection Keychain)
    # whenever an embedded provisioning profile is present (or supplied via `DEVELOPER_ID_PROVISIONING_PROFILE`);
    # otherwise use `RecognizeMe.entitlements` so `amfid` never rejects unprofiled builds.
    local app_entitlements="$ROOT/RecognizeMe/RecognizeMe.entitlements"
    if [ -n "${DEVELOPER_ID_PROVISIONING_PROFILE:-}" ]; then
        if [ ! -f "$DEVELOPER_ID_PROVISIONING_PROFILE" ]; then
            echo "ERROR: DEVELOPER_ID_PROVISIONING_PROFILE not found: $DEVELOPER_ID_PROVISIONING_PROFILE" >&2
            exit 1
        fi
        cp "$DEVELOPER_ID_PROVISIONING_PROFILE" "$STAGE_APP/RecognizeMe.app/Contents/embedded.provisionprofile"
        chmod 644 "$STAGE_APP/RecognizeMe.app/Contents/embedded.provisionprofile"
        local profile_plist="$BUILD_ROOT/profile-decoded.plist"
        local merged_entitlements="$BUILD_ROOT/app-merged.entitlements"
        security cms -D -i "$DEVELOPER_ID_PROVISIONING_PROFILE" > "$profile_plist"
        python3 - "$ROOT/RecognizeMe/RecognizeMe.entitlements" "$profile_plist" "$merged_entitlements" <<'PY_ENT'
import plistlib, sys
base_path, prof_path, out_path = sys.argv[1], sys.argv[2], sys.argv[3]
with open(base_path, "rb") as f:
    merged = plistlib.load(f)
with open(prof_path, "rb") as f:
    prof_ent = plistlib.load(f).get("Entitlements", {})
for key in ("com.apple.application-identifier", "com.apple.developer.team-identifier", "keychain-access-groups"):
    if key in prof_ent:
        merged[key] = prof_ent[key]
with open(out_path, "wb") as f:
    plistlib.dump(merged, f)
PY_ENT
        app_entitlements="$merged_entitlements"
        echo "    Embedded Developer ID provisioning profile (Data Protection Keychain enabled)."
    elif [ -f "$STAGE_APP/RecognizeMe.app/Contents/embedded.provisionprofile" ]; then
        local extracted_entitlements="$BUILD_ROOT/app-merged.entitlements"
        if codesign -d --entitlements :- "$inspect_app_path" > "$extracted_entitlements" 2>/dev/null && [ -s "$extracted_entitlements" ]; then
            app_entitlements="$extracted_entitlements"
        fi
    fi

    ACTIVE_SIGN_LABEL=""
    if [ -n "${DEVELOPER_ID_APP:-}" ]; then
        ACTIVE_SIGN_LABEL="$DEVELOPER_ID_APP"
        echo "    Signing Sparkle.framework and bundles with Developer ID Application: $DEVELOPER_ID_APP"
        sign_sparkle_framework "$DEVELOPER_ID_APP" "developer-id"
        codesign --force --options runtime --timestamp \
          ${CODESIGN_KEYCHAIN_ARGS[@]+"${CODESIGN_KEYCHAIN_ARGS[@]}"} \
          --entitlements "$app_entitlements" \
          --sign "$DEVELOPER_ID_APP" \
          "$STAGE_APP/RecognizeMe.app"
        codesign --force --options runtime --timestamp \
          ${CODESIGN_KEYCHAIN_ARGS[@]+"${CODESIGN_KEYCHAIN_ARGS[@]}"} \
          --sign "$DEVELOPER_ID_APP" \
          "$STAGE_PREFPANE/RecognizeMe.prefPane"
    else
        local local_sign_id
        local_sign_id="$({ codesign -dvv "$inspect_app_path" 2>&1 || true; } | awk -F= '!f && /^Authority=Apple Development:/ {print $2; f=1}')"
        if [ -n "$local_sign_id" ]; then
            ACTIVE_SIGN_LABEL="$local_sign_id"
            echo "    Re-signing Sparkle.framework and detritus-free bundles with Xcode identity: $local_sign_id"
            sign_sparkle_framework "$local_sign_id" "apple-development"
            codesign --force --options runtime \
              --entitlements "$app_entitlements" \
              --sign "$local_sign_id" \
              "$STAGE_APP/RecognizeMe.app"
            codesign --force --options runtime \
              --sign "$local_sign_id" \
              "$STAGE_PREFPANE/RecognizeMe.prefPane"
        elif [ "$ALLOW_ADHOC" -eq 1 ]; then
            ACTIVE_SIGN_LABEL="ad-hoc (--allow-adhoc)"
            echo "    WARNING: Falling back to ad-hoc signing (--allow-adhoc). Camera/Accessibility TCC & Keychain ACLs may need re-granting."
            sign_sparkle_framework "-" "adhoc"
            # Ad-hoc signatures carry no Team ID, so Hardened Runtime library validation would refuse the
            # embedded Sparkle.framework. Relax ONLY library validation for ad-hoc builds; the rest of the
            # Hardened Runtime (DYLD_* env-var injection block, no debugger attach) stays enforced.
            local adhoc_entitlements="$BUILD_ROOT/adhoc.entitlements"
            /bin/cp "$ROOT/RecognizeMe/RecognizeMe.entitlements" "$adhoc_entitlements"
            /usr/libexec/PlistBuddy -c "Add :com.apple.security.cs.disable-library-validation bool true" "$adhoc_entitlements"
            codesign --force --options runtime --sign - \
              --entitlements "$adhoc_entitlements" \
              "$STAGE_APP/RecognizeMe.app"
            codesign --force --sign - \
              "$STAGE_PREFPANE/RecognizeMe.prefPane"
        else
            echo "ERROR: No stable signing identity found (neither DEVELOPER_ID_APP nor Apple Development)." >&2
            echo "       Refusing silent fallback to ad-hoc signing because it invalidates macOS TCC permissions and Keychain ACLs." >&2
            echo "       Configure Signing in Xcode, export DEVELOPER_ID_APP, or pass --allow-adhoc explicitly." >&2
            exit 1
        fi
    fi

    codesign --verify --deep --strict "$STAGE_APP/RecognizeMe.app"
    codesign --verify --strict "$STAGE_APP/RecognizeMe.app/Contents/Frameworks/Sparkle.framework"
    codesign --verify --strict "$STAGE_APP/RecognizeMe.app/Contents/Frameworks/Sparkle.framework/Versions/B/Autoupdate"
    codesign --verify --strict "$STAGE_APP/RecognizeMe.app/Contents/Frameworks/Sparkle.framework/Versions/B/Updater.app"
    codesign --verify --deep --strict "$STAGE_PREFPANE/RecognizeMe.prefPane"

    if [ "$ACTIVE_SIGN_LABEL" != "ad-hoc (--allow-adhoc)" ]; then
        local app_team_id sparkle_team_id
        app_team_id="$(codesign -dvv "$STAGE_APP/RecognizeMe.app" 2>&1 | awk -F= '/^TeamIdentifier=/ {print $2; exit}')"
        sparkle_team_id="$(codesign -dvv "$STAGE_APP/RecognizeMe.app/Contents/Frameworks/Sparkle.framework/Versions/B/Autoupdate" 2>&1 | awk -F= '/^TeamIdentifier=/ {print $2; exit}')"
        if [ -z "$app_team_id" ] || [ "$app_team_id" = "not set" ] || [ "$app_team_id" != "$sparkle_team_id" ]; then
            echo "ERROR: Team ID mismatch between RecognizeMe.app ($app_team_id) and Sparkle Autoupdate ($sparkle_team_id)." >&2
            exit 1
        fi
        echo "    Sparkle Team ID parity OK: $app_team_id"
    fi
}

stage_package() {
    bash -n "$PACKAGING_DIR/scripts/preinstall"
    bash -n "$PACKAGING_DIR/scripts/postinstall"

    if [ -z "$APP_SHORT_VER" ] || [ -z "$APP_BUILD_VER" ] || [ -z "$APP_MIN_OS" ]; then
        verify_bundle_metadata "$STAGE_APP/RecognizeMe.app" "$STAGE_PREFPANE/RecognizeMe.prefPane" 0
    fi

    mkdir -p "$STAGE_RESOURCES" "$SCRIPTS_PRE" "$SCRIPTS_POST" "$COMP_DIR" "$OUT_DIR"

    echo "==> [4/6] Building non-relocatable component packages via pkgbuild (--compression latest)..."
    cp "$PACKAGING_DIR/scripts/preinstall" "$SCRIPTS_PRE/preinstall"
    chmod 755 "$SCRIPTS_PRE/preinstall"
    cp "$PACKAGING_DIR/scripts/postinstall" "$SCRIPTS_POST/postinstall"
    chmod 755 "$SCRIPTS_POST/postinstall"

    # Explicit non-relocatable component plists so macOS Installer NEVER redirects bundles into DerivedData!
    cat > "$COMP_DIR/app-components.plist" <<'EOF_APP_PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<array>
	<dict>
		<key>BundleHasStrictIdentifier</key>
		<true/>
		<key>BundleIsRelocatable</key>
		<false/>
		<key>BundleIsVersionChecked</key>
		<true/>
		<key>BundleOverwriteAction</key>
		<string>upgrade</string>
		<key>RootRelativeBundlePath</key>
		<string>RecognizeMe.app</string>
	</dict>
</array>
</plist>
EOF_APP_PLIST

    cat > "$COMP_DIR/prefpane-components.plist" <<'EOF_PANE_PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<array>
	<dict>
		<key>BundleHasStrictIdentifier</key>
		<true/>
		<key>BundleIsRelocatable</key>
		<false/>
		<key>BundleIsVersionChecked</key>
		<true/>
		<key>BundleOverwriteAction</key>
		<string>upgrade</string>
		<key>RootRelativeBundlePath</key>
		<string>RecognizeMe.prefPane</string>
	</dict>
</array>
</plist>
EOF_PANE_PLIST

    pkgbuild \
      --root "$STAGE_APP" \
      --component-plist "$COMP_DIR/app-components.plist" \
      --scripts "$SCRIPTS_PRE" \
      --compression latest \
      --min-os-version "$APP_MIN_OS" \
      --identifier "ryo.RecognizeMe.pkg.app" \
      --version "${APP_SHORT_VER}.${APP_BUILD_VER}" \
      --install-location "/Applications" \
      "$COMP_DIR/RecognizeMeApp.pkg"

    pkgbuild \
      --root "$STAGE_PREFPANE" \
      --component-plist "$COMP_DIR/prefpane-components.plist" \
      --scripts "$SCRIPTS_POST" \
      --compression latest \
      --min-os-version "$APP_MIN_OS" \
      --identifier "ryo.RecognizeMe.pkg.prefpane" \
      --version "${PANE_SHORT_VER}.${PANE_BUILD_VER}" \
      --install-location "/Library/PreferencePanes" \
      "$COMP_DIR/RecognizeMePrefPane.pkg"

    echo "==> [5/6] Staging bilingual installer resources & assembling unified PKG via productbuild..."
    rm -rf "$STAGE_RESOURCES/en.lproj" "$STAGE_RESOURCES/zh-Hans.lproj"
    cp "$RESOURCES_SRC/background-light.tiff" "$STAGE_RESOURCES/background-light.tiff"
    cp "$RESOURCES_SRC/background-dark.tiff" "$STAGE_RESOURCES/background-dark.tiff"
    ditto --norsrc --noextattr "$RESOURCES_SRC/en.lproj" "$STAGE_RESOURCES/en.lproj"
    ditto --norsrc --noextattr "$RESOURCES_SRC/zh-Hans.lproj" "$STAGE_RESOURCES/zh-Hans.lproj"
    xattr -cr "$STAGE_RESOURCES"

    local dist_xml="$COMP_DIR/distribution.xml"
    sed \
      -e "s/__VERSION__/${APP_SHORT_VER}.${APP_BUILD_VER}/g" \
      -e "s/__MIN_OS_VERSION__/${APP_MIN_OS}/g" \
      "$PACKAGING_DIR/distribution.xml" > "$dist_xml"

    resolve_final_pkg_path
    rm -f "$FINAL_PKG"

    local productbuild_args=(
      --distribution "$dist_xml"
      --resources "$STAGE_RESOURCES"
      --package-path "$COMP_DIR"
    )
    if [ -n "${DEVELOPER_ID_INSTALLER:-}" ]; then
        echo "    Signing installer PKG with Developer ID Installer: $DEVELOPER_ID_INSTALLER"
        productbuild_args+=(--sign "$DEVELOPER_ID_INSTALLER" --timestamp)
        if [ -n "${SIGNING_KEYCHAIN:-}" ]; then
            productbuild_args+=(--keychain "$SIGNING_KEYCHAIN")
        fi
    else
        echo "    Building unsigned local installer PKG (set DEVELOPER_ID_INSTALLER for signed distribution)."
    fi

    productbuild "${productbuild_args[@]}" "$FINAL_PKG"

    if [ -n "${DEVELOPER_ID_INSTALLER:-}" ]; then
        pkgutil --check-signature "$FINAL_PKG"
    fi
}

stage_notarize() {
    resolve_final_pkg_path
    if [ ! -f "$FINAL_PKG" ]; then
        echo "ERROR: PKG file not found for notarization: $FINAL_PKG" >&2
        exit 1
    fi

    echo "==> [6a/6] Apple notarization, stapling, & Gatekeeper assessment..."
    if [ -z "${NOTARY_PROFILE:-}" ]; then
        if [ "$STAGE" = "notarize" ]; then
            echo "ERROR: --stage notarize requires NOTARY_PROFILE to be set." >&2
            exit 1
        fi
        echo "    Notarization skipped (set DEVELOPER_ID_APP, DEVELOPER_ID_INSTALLER & NOTARY_PROFILE to enable)."
        return 0
    fi

    if [ "$STAGE" = "all" ]; then
        if [ -z "${DEVELOPER_ID_APP:-}" ] || [ -z "${DEVELOPER_ID_INSTALLER:-}" ]; then
            echo "ERROR: NOTARY_PROFILE requires both DEVELOPER_ID_APP and DEVELOPER_ID_INSTALLER to be set." >&2
            exit 1
        fi
    else
        # Standalone `--stage notarize` runs without Developer ID .p12 secrets; verify the
        # incoming PKG itself carries a valid Developer ID Installer signature before submitting.
        local pkg_sig_info
        pkg_sig_info="$(pkgutil --check-signature "$FINAL_PKG" 2>&1)" || {
            echo "ERROR: pkgutil --check-signature failed for $FINAL_PKG" >&2
            echo "$pkg_sig_info" >&2
            exit 1
        }
        if ! printf '%s\n' "$pkg_sig_info" | grep -q "Developer ID Installer:"; then
            echo "ERROR: Refusing to notarize PKG without a Developer ID Installer signature:" >&2
            echo "$pkg_sig_info" >&2
            exit 1
        fi
        echo "    Verified incoming PKG Developer ID Installer signature."
    fi

    local notary_auth_args=(--keychain-profile "$NOTARY_PROFILE")
    local resolved_notary_keychain="${NOTARY_KEYCHAIN:-${SIGNING_KEYCHAIN:-}}"
    if [ -n "$resolved_notary_keychain" ]; then
        notary_auth_args+=(--keychain "$resolved_notary_keychain")
    fi

    echo "    Submitting $FINAL_PKG to Apple notary service (profile: $NOTARY_PROFILE)..."
    local notary_plist="$BUILD_ROOT/notary-submit.plist"
    local notary_rc=0
    xcrun notarytool submit "$FINAL_PKG" "${notary_auth_args[@]}" --output-format plist --no-progress --wait >"$notary_plist" || notary_rc=$?

    local notary_id notary_status
    notary_id="$(/usr/libexec/PlistBuddy -c "Print :id" "$notary_plist" 2>/dev/null || true)"
    notary_status="$(/usr/libexec/PlistBuddy -c "Print :status" "$notary_plist" 2>/dev/null || true)"
    echo "    Notary submission id=${notary_id:-unknown} status=${notary_status:-unknown}"

    if [ "$notary_rc" -ne 0 ] || [ "$notary_status" != "Accepted" ]; then
        echo "ERROR: Apple notarization failed (exit=$notary_rc, status=${notary_status:-unknown})." >&2
        cat "$notary_plist" >&2 || true
        if [ -n "$notary_id" ]; then
            echo "    Fetching notarization log for submission $notary_id:" >&2
            xcrun notarytool log "$notary_id" "${notary_auth_args[@]}" >&2 || true
        fi
        exit 1
    fi

    xcrun stapler staple "$FINAL_PKG"
    xcrun stapler validate "$FINAL_PKG"
    spctl --assess --type install -vv "$FINAL_PKG"
}

stage_verify() {
    resolve_final_pkg_path
    if [ ! -f "$FINAL_PKG" ]; then
        echo "ERROR: PKG file not found for verification: $FINAL_PKG" >&2
        exit 1
    fi

    echo "==> [6b/6] Structural, payload, localization & code-signature verification via pkgutil --expand-full..."
    local expand_dir="$BUILD_ROOT/verify_expand"
    rm -rf "$expand_dir"
    pkgutil --expand-full "$FINAL_PKG" "$expand_dir"

    local expanded_app="$expand_dir/RecognizeMeApp.pkg/Payload/RecognizeMe.app"
    local expanded_prefpane="$expand_dir/RecognizeMePrefPane.pkg/Payload/RecognizeMe.prefPane"

    verify_bundle_metadata "$expanded_app" "$expanded_prefpane" 0
    python3 "$ROOT/Tools/verify_localization.py" \
      --skip-source-checks \
      --verify-bundle "$expanded_app" \
      --verify-bundle "$expanded_prefpane" \
      --runtime-check

    test -d "$expanded_app"
    test -f "$expanded_app/Contents/Resources/Assets.car"
    test -f "$expanded_app/Contents/Resources/${APP_ICON_NAME}.icns"
    test -d "$expanded_app/Contents/Resources/AntiSpoofLiveness.mlmodelc"
    test -f "$expanded_app/Contents/Resources/manifest.json"
    test -f "$expanded_app/Contents/Resources/Licenses/GPL-3.0.txt"
    test -f "$expanded_app/Contents/Resources/Licenses/AntiSpoofLiveness-LICENSE.txt"
    test -f "$expanded_app/Contents/Resources/Licenses/FacePrintArcFace-NOTICE.md"
    test -f "$expanded_app/Contents/Resources/Licenses/Sparkle-LICENSE.txt"
    test -f "$expanded_app/Contents/Resources/Licenses/NOTICE.md"
    test -f "$expanded_app/Contents/Frameworks/Sparkle.framework/Versions/B/Sparkle"
    test -f "$expanded_app/Contents/Frameworks/Sparkle.framework/Versions/B/Autoupdate"
    test -d "$expanded_app/Contents/Frameworks/Sparkle.framework/Versions/B/Updater.app"
    test -f "$expanded_app/Contents/Resources/Models/LICENSE.md"
    test ! -e "$expanded_app/Contents/Resources/AntiSpoofLiveness_fp32.mlmodelc"
    test ! -e "$expanded_app/Contents/Resources/AntiSpoofLiveness_fp32.mlpackage"
    test -d "$expanded_prefpane"
    test -f "$expanded_prefpane/Contents/Resources/manifest.json"
    test -x "$expand_dir/RecognizeMeApp.pkg/Scripts/preinstall"
    test -x "$expand_dir/RecognizeMePrefPane.pkg/Scripts/postinstall"
    test -f "$expanded_prefpane/Contents/Resources/RecognizeMePrefPane.icns"

    # Confirm bundle signatures survived packaging and notarization intact.
    codesign --verify --deep --strict "$expanded_app"
    codesign --verify --deep --strict "$expanded_prefpane"

    # Verify installer UI resources, backgrounds, localization, and substituted distribution XML
    test -f "$expand_dir/Resources/background-light.tiff"
    test -f "$expand_dir/Resources/background-dark.tiff"
    local lang_dir page
    for lang_dir in en.lproj zh-Hans.lproj; do
        for page in welcome.html readme.html license.html conclusion.html Localizable.strings; do
            test -f "$expand_dir/Resources/$lang_dir/$page"
        done
    done
    grep -q "pm_install_check" "$expand_dir/Distribution"
    grep -q "os-version min=\"${APP_MIN_OS}\"" "$expand_dir/Distribution"
    if grep -qE "__VERSION__|__MIN_OS_VERSION__" "$expand_dir/Distribution"; then
        echo "ERROR: Unsubstituted placeholder found in Distribution XML!" >&2
        exit 1
    fi

    echo "    PKG structural & payload verification OK: $FINAL_PKG"
}

print_summary() {
    local pkg_size
    pkg_size=$(du -h "$FINAL_PKG" | awk '{print $1}')

    echo ""
    echo "================================================================"
    echo "PKG_BUILD_AND_VERIFY_OK"
    echo "  Installer : $FINAL_PKG ($pkg_size)"
    echo "  Version   : ${APP_SHORT_VER} (build ${APP_BUILD_VER}, minOS ${APP_MIN_OS})"
    echo "  Signing   : ${ACTIVE_SIGN_LABEL:-unknown}"
    echo "  UI Pages  : Welcome + ReadMe + Component Licenses + Conclusion (zh-Hans / en)"
    echo "  Payloads  : /Applications/RecognizeMe.app"
    echo "              /Library/PreferencePanes/RecognizeMe.prefPane"
    echo "================================================================"
}

case "$STAGE" in
    all)
        stage_build
        stage_sign
        stage_package
        stage_notarize
        stage_verify
        print_summary
        ;;
    build)
        stage_build
        ;;
    sign)
        stage_sign
        ;;
    package)
        stage_package
        ;;
    notarize)
        stage_notarize
        ;;
    verify)
        stage_verify
        ;;
esac

if [ "$ACTION_OPEN" -eq 1 ]; then
    echo "==> Opening installer in Installer.app..."
    open "$FINAL_PKG"
elif [ "$ACTION_INSTALL" -eq 1 ]; then
    echo "==> Installing $FINAL_PKG to / via sudo installer..."
    sudo installer -pkg "$FINAL_PKG" -target /
fi
