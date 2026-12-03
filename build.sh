#!/usr/bin/env bash
# Build "PQ Guard.app" (universal, signed) and the pqguard CLI.
#
#   ./build.sh                 build + sign into ~/Applications, link the CLI into ~/.local/bin
#   ./build.sh /some/dir       build into a different destination
#   NOTARIZE=1 NOTARY_PROFILE=<keychain profile> ./build.sh   also notarize + staple
#   SIGN_IDENTITY="Developer ID Application: …" ./build.sh   pick a certificate (default: the first one found)
set -euo pipefail

ROOT="$(cd "$(dirname "$0")" && pwd)"
DEST="${1:-$HOME/Applications}"
APP="$DEST/PQ Guard.app"
cd "$ROOT"

echo "→ swift build (release, arm64 + x86_64)…"
swift build -c release --arch arm64 --arch x86_64 >/dev/null
BIN_DIR="$(swift build -c release --arch arm64 --arch x86_64 --show-bin-path)"

if [ ! -f AppIcon.icns ]; then
    echo "→ generating icon…"
    TMP="$(mktemp -d)"; mkdir -p "$TMP/AppIcon.iconset"
    swift make_icon.swift "$TMP/AppIcon.iconset"
    iconutil -c icns "$TMP/AppIcon.iconset" -o AppIcon.icns
    rm -rf "$TMP"
fi

[ "$DEST" = "$HOME/Applications" ] && { pkill -x PQGuard 2>/dev/null || true; }
rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Helpers" "$APP/Contents/Resources"
cp "$BIN_DIR/PQGuardApp" "$APP/Contents/MacOS/PQGuard"
# Helpers/, not MacOS/: the volume is case-insensitive, so MacOS/pqguard would overwrite MacOS/PQGuard.
cp "$BIN_DIR/pqguard" "$APP/Contents/Helpers/pqguard"
cp Info.plist "$APP/Contents/Info.plist"
cp AppIcon.icns "$APP/Contents/Resources/AppIcon.icns"

# A stable identity keeps login-item and notification permissions across rebuilds.
# An ad-hoc signature would make every build a different app to macOS, so refuse it.
DEVID="${SIGN_IDENTITY:-$(security find-identity -v -p codesigning | grep -o 'Developer ID Application: [^"]*' | head -1 || true)}"
if [ -z "$DEVID" ]; then
    echo "✗ No 'Developer ID Application' certificate found; refusing to ad-hoc sign." >&2
    exit 1
fi
echo "→ signing: $DEVID"
codesign --force --options runtime --timestamp --sign "$DEVID" "$APP/Contents/Helpers/pqguard"
codesign --force --options runtime --timestamp --sign "$DEVID" "$APP"
codesign --verify --strict --deep "$APP"
codesign -d -r- "$APP" 2>&1 | grep -q cdhash && { echo "✗ designated requirement is cdhash-based" >&2; exit 1; }
echo "✓ $APP"

# Link the CLI only for a normal install, not when staging a release into another folder.
if [ "$DEST" = "$HOME/Applications" ]; then
    mkdir -p "$HOME/.local/bin"
    ln -sf "$APP/Contents/Helpers/pqguard" "$HOME/.local/bin/pqguard"
    echo "✓ CLI: ~/.local/bin/pqguard"
fi

if [ "${NOTARIZE:-0}" = "1" ]; then
    : "${NOTARY_PROFILE:?set NOTARY_PROFILE to your notarytool keychain profile}"
    ZIP="$(mktemp -d)/PQGuard.zip"
    ditto -c -k --keepParent "$APP" "$ZIP"
    xcrun notarytool submit "$ZIP" --keychain-profile "$NOTARY_PROFILE" --wait
    xcrun stapler staple "$APP"
    mkdir -p dist && ditto -c -k --keepParent "$APP" dist/PQGuard.zip
    echo "✓ notarized: dist/PQGuard.zip"
fi
