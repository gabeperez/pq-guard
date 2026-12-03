#!/usr/bin/env bash
# Build a signed, notarized, stapled DMG for GitHub Releases.
#
#   NOTARY_PROFILE=<profile> ./release.sh       full release → dist/PQ-Guard-<version>.dmg
#   SKIP_NOTARIZE=1 ./release.sh                signed DMG only, to check the layout
#
# Create the profile once:  xcrun notarytool store-credentials <profile> --apple-id <id> --team-id <team>
set -euo pipefail

ROOT="$(cd "$(dirname "$0")" && pwd)"
cd "$ROOT"
VERSION="$(/usr/libexec/PlistBuddy -c 'Print CFBundleShortVersionString' Info.plist)"
STAGE="$(mktemp -d)"
DMG="dist/PQ-Guard-$VERSION.dmg"
trap 'rm -rf "$STAGE"' EXIT

notarize() {
    [ "${SKIP_NOTARIZE:-0}" = "1" ] && { echo "→ skipping notarization ($1)"; return; }
    : "${NOTARY_PROFILE:?set NOTARY_PROFILE (see the top of this script)}"
    echo "→ notarizing $1…"
    xcrun notarytool submit "$2" --keychain-profile "$NOTARY_PROFILE" --wait
    xcrun stapler staple "$1"
}

./build.sh "$STAGE"
APP="$STAGE/PQ Guard.app"
DEVID="$(codesign -dvv "$APP" 2>&1 | sed -n 's/^Authority=\(Developer ID Application:.*\)/\1/p' | head -1)"

# The app gets its own ticket, so it opens offline even after it's copied out of the DMG.
ditto -c -k --keepParent "$APP" "$STAGE/app.zip"
notarize "$APP" "$STAGE/app.zip"

echo "→ DMG background…"
swift packaging/make_dmg_background.swift "$STAGE/bg.png" 1
swift packaging/make_dmg_background.swift "$STAGE/bg@2x.png" 2
tiffutil -cathidpicheck "$STAGE/bg.png" "$STAGE/bg@2x.png" -out "$STAGE/background.tiff" >/dev/null

echo "→ DMG…"
mkdir -p dist
rm -f "$DMG"
uvx --quiet dmgbuild -s packaging/dmg_settings.py \
    -D app="$APP" -D background="$STAGE/background.tiff" -D icon="$ROOT/AppIcon.icns" \
    "PQ Guard" "$DMG"
codesign --force --timestamp --sign "$DEVID" "$DMG"
notarize "$DMG" "$DMG"

codesign --verify --strict "$DMG"
[ "${SKIP_NOTARIZE:-0}" = "1" ] || spctl -a -t open --context context:primary-signature -v "$DMG"
shasum -a 256 "$DMG"
echo "✓ $DMG"
