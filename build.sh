#!/usr/bin/env bash
# Build "Quantum Guard.app" (universal, signed) and the qguard CLI.
#
#   ./build.sh                 build + sign into ~/Applications, link the CLI into ~/.local/bin
#   ./build.sh /some/dir       build into a different destination
#   NOTARIZE=1 NOTARY_PROFILE=<keychain profile> ./build.sh   also notarize + staple
#   SIGN_IDENTITY="Developer ID Application: …" ./build.sh   pick a certificate (default: the first one found)
set -euo pipefail

ROOT="$(cd "$(dirname "$0")" && pwd)"
DEST="${1:-$HOME/Applications}"
APP="$DEST/Quantum Guard.app"
cd "$ROOT"

# BUILD_CONFIG=debug keeps the test-only launch flags (--ssh-config, --dashboard, …) for screenshots.
# Release builds ignore them. Never ship a debug build.
CONFIG="${BUILD_CONFIG:-release}"
echo "→ swift build ($CONFIG, arm64 + x86_64)…"
swift build -c "$CONFIG" --arch arm64 --arch x86_64 >/dev/null
BIN_DIR="$(swift build -c "$CONFIG" --arch arm64 --arch x86_64 --show-bin-path)"

if [ ! -f AppIcon.icns ]; then
    echo "→ generating icon…"
    TMP="$(mktemp -d)"; mkdir -p "$TMP/AppIcon.iconset"
    swift make_icon.swift "$TMP/AppIcon.iconset"
    iconutil -c icns "$TMP/AppIcon.iconset" -o AppIcon.icns
    rm -rf "$TMP"
fi

[ "$DEST" = "$HOME/Applications" ] && { pkill -x PQGuard 2>/dev/null || true; }
rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Helpers" "$APP/Contents/Resources" "$APP/Contents/Frameworks"
cp "$BIN_DIR/PQGuardApp" "$APP/Contents/MacOS/PQGuard"
# Helpers/, not MacOS/: the volume is case-insensitive, so MacOS/qguard would overwrite MacOS/PQGuard.
cp "$BIN_DIR/qguard" "$APP/Contents/Helpers/qguard"
cp Info.plist "$APP/Contents/Info.plist"
cp AppIcon.icns "$APP/Contents/Resources/AppIcon.icns"

# Sparkle (auto-updates). The executable's rpath (@executable_path/../Frameworks) is set in Package.swift.
SPARKLE_SRC="$BIN_DIR/Sparkle.framework"
[ -d "$SPARKLE_SRC" ] || SPARKLE_SRC="$ROOT/.build/artifacts/sparkle/Sparkle/Sparkle.xcframework/macos-arm64_x86_64/Sparkle.framework"
[ -d "$SPARKLE_SRC" ] || { echo "✗ Sparkle.framework not found (run swift package resolve)" >&2; exit 1; }
SPARKLE="$APP/Contents/Frameworks/Sparkle.framework"
ditto "$SPARKLE_SRC" "$SPARKLE"
# The XPC services are only needed by sandboxed apps; Sparkle's docs allow removing them otherwise.
rm -rf "$SPARKLE/Versions/B/XPCServices" "$SPARKLE/XPCServices"

# A stable identity keeps login-item and notification permissions across rebuilds.
# An ad-hoc signature would make every build a different app to macOS, so refuse it.
DEVID="${SIGN_IDENTITY:-$(security find-identity -v -p codesigning | grep -o 'Developer ID Application: [^"]*' | head -1 || true)}"
if [ -z "$DEVID" ]; then
    echo "✗ No 'Developer ID Application' certificate found; refusing to ad-hoc sign." >&2
    exit 1
fi
echo "→ signing: $DEVID"
# Inside-out, no --deep, per Sparkle's code signing docs.
sign() { codesign --force --options runtime --timestamp --sign "$DEVID" "$@"; }
sign "$SPARKLE/Versions/B/Autoupdate"
sign "$SPARKLE/Versions/B/Updater.app"
sign "$SPARKLE"
sign "$APP/Contents/Helpers/qguard"
sign "$APP"
codesign --verify --strict --deep "$APP"
codesign -d -r- "$APP" 2>&1 | grep -q cdhash && { echo "✗ designated requirement is cdhash-based" >&2; exit 1; }
echo "✓ $APP"

# Link the CLI only for a normal install, not when staging a release into another folder.
if [ "$DEST" = "$HOME/Applications" ]; then
    mkdir -p "$HOME/.local/bin"
    ln -sf "$APP/Contents/Helpers/qguard" "$HOME/.local/bin/qguard"
    echo "✓ CLI: ~/.local/bin/qguard"
fi

if [ "${NOTARIZE:-0}" = "1" ]; then
    : "${NOTARY_PROFILE:?set NOTARY_PROFILE to your notarytool keychain profile}"
    ZIP="$(mktemp -d)/Quantum-Guard.zip"
    ditto -c -k --keepParent "$APP" "$ZIP"
    xcrun notarytool submit "$ZIP" --keychain-profile "$NOTARY_PROFILE" --wait
    xcrun stapler staple "$APP"
    mkdir -p dist && ditto -c -k --keepParent "$APP" dist/Quantum-Guard.zip
    echo "✓ notarized: dist/Quantum-Guard.zip"
fi
