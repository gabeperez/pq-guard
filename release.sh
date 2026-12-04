#!/usr/bin/env bash
# Build a signed, notarized, stapled DMG for GitHub Releases.
#
#   NOTARY_PROFILE=<profile> ./release.sh       full release → dist/Quantum-Guard-<version>.dmg
#   NOTARY_KEY=<AuthKey_X.p8> NOTARY_KEY_ID=<X> NOTARY_ISSUER=<uuid> ./release.sh   same, with an API key file
#   SKIP_NOTARIZE=1 ./release.sh                signed DMG only, to check the layout
#
# Also writes dist/appcast.xml (Sparkle feed), signed with the EdDSA key in the login keychain.
#
# Create the profile once:  xcrun notarytool store-credentials <profile> --apple-id <id> --team-id <team>
set -euo pipefail

ROOT="$(cd "$(dirname "$0")" && pwd)"
cd "$ROOT"
VERSION="$(/usr/libexec/PlistBuddy -c 'Print CFBundleShortVersionString' Info.plist)"
STAGE="$(mktemp -d)"
# Built in the stage folder and moved into dist/ only when everything passed, so a failed run
# never leaves a new DMG next to an old appcast.
DMG="$STAGE/Quantum-Guard-$VERSION.dmg"
# Test builds get their own folder, so they never replace or delete a real release's files.
if [ "${SKIP_NOTARIZE:-0}" = "1" ]; then OUT="dist/test/Quantum-Guard-$VERSION-unnotarized.dmg"; else OUT="dist/Quantum-Guard-$VERSION.dmg"; fi
trap 'hdiutil detach -quiet -force "$STAGE/mnt" 2>/dev/null || true; rm -rf "$STAGE"' EXIT
mkdir -p "$(dirname "$OUT")"

# Installed copies only update to a higher CFBundleVersion, so catch a forgotten bump up front.
BUILD="$(/usr/libexec/PlistBuddy -c 'Print CFBundleVersion' Info.plist)"
if [ "${SKIP_NOTARIZE:-0}" != "1" ]; then
    # The release must be exactly the pushed commit the tag will point at.
    [ -z "$(git status --porcelain)" ] || { echo "✗ Commit or stash your changes first." >&2; exit 1; }
    git fetch -q origin main
    [ "$(git rev-parse HEAD)" = "$(git rev-parse origin/main)" ] || { echo "✗ HEAD isn't origin/main. Push or pull first." >&2; exit 1; }
    command -v gh >/dev/null || { echo "✗ gh is needed to check earlier releases." >&2; exit 1; }
    gh auth status >/dev/null 2>&1 || { echo "✗ gh isn't signed in (gh auth login)." >&2; exit 1; }
    if gh release view "v$VERSION" -R gabeperez/quantum-guard >/dev/null 2>&1 \
       || git ls-remote --exit-code --tags origin "refs/tags/v$VERSION" >/dev/null 2>&1; then
        echo "✗ v$VERSION already exists. Bump CFBundleShortVersionString and CFBundleVersion in Info.plist." >&2; exit 1
    fi
    LAST_BUILD="$( (curl -fsSL https://github.com/gabeperez/quantum-guard/releases/latest/download/appcast.xml 2>/dev/null || true) \
        | sed -n 's/.*<sparkle:version>\([0-9]*\)<.*/\1/p' | head -1)"
    if [ -z "$LAST_BUILD" ]; then
        echo "! Couldn't read the released appcast; check CFBundleVersion ($BUILD) is higher than the last release by hand." >&2
    elif [ "$BUILD" -le "$LAST_BUILD" ]; then
        echo "✗ CFBundleVersion $BUILD must be higher than the released build $LAST_BUILD." >&2; exit 1
    fi
fi

[ "${SKIP_NOTARIZE:-0}" = "1" ] || rm -f "$OUT" dist/appcast.xml

notarize() {
    [ "${SKIP_NOTARIZE:-0}" = "1" ] && { echo "→ skipping notarization ($1)"; return; }
    echo "→ notarizing $1…"
    if [ -n "${NOTARY_KEY:-}" ]; then
        # An App Store Connect API key file, used directly (no keychain needed).
        : "${NOTARY_KEY_ID:?set NOTARY_KEY_ID}" "${NOTARY_ISSUER:?set NOTARY_ISSUER}"
        xcrun notarytool submit "$2" --key "$NOTARY_KEY" --key-id "$NOTARY_KEY_ID" --issuer "$NOTARY_ISSUER" --wait
    else
        : "${NOTARY_PROFILE:?set NOTARY_PROFILE or NOTARY_KEY (see the top of this script)}"
        xcrun notarytool submit "$2" --keychain-profile "$NOTARY_PROFILE" --wait
    fi
    xcrun stapler staple "$1"
}

BUILD_CONFIG=release ./build.sh "$STAGE"
APP="$STAGE/Quantum Guard.app"
DEVID="$(codesign -dvv "$APP" 2>&1 | sed -n 's/^Authority=\(Developer ID Application:.*\)/\1/p' | head -1)"

# The app gets its own ticket, so it opens offline even after it's copied out of the DMG.
ditto -c -k --keepParent "$APP" "$STAGE/app.zip"
notarize "$APP" "$STAGE/app.zip"

echo "→ DMG background…"
swift packaging/make_dmg_background.swift "$STAGE/bg.png" 1
swift packaging/make_dmg_background.swift "$STAGE/bg@2x.png" 2
tiffutil -cathidpicheck "$STAGE/bg.png" "$STAGE/bg@2x.png" -out "$STAGE/background.tiff" >/dev/null

echo "→ DMG…"
# dmgbuild and its dependencies are locked by hash: this code runs while the release is being signed.
VENV="$ROOT/.build/dmgbuild-venv"
rm -rf "$VENV"
uv venv --quiet --python 3.12 "$VENV"
uv pip install --quiet --require-hashes --no-deps --python "$VENV/bin/python" -r packaging/dmgbuild-requirements.txt
"$VENV/bin/dmgbuild" -s packaging/dmg_settings.py \
    -D app="$APP" -D background="$STAGE/background.tiff" -D icon="$ROOT/AppIcon.icns" \
    "Quantum Guard" "$DMG"
codesign --force --timestamp --sign "$DEVID" "$DMG"
notarize "$DMG" "$DMG"

codesign --verify --strict "$DMG"
# Check the app inside the DMG too, exactly as users get it.
MNT="$STAGE/mnt"; mkdir "$MNT"
hdiutil attach -quiet -readonly -nobrowse -mountpoint "$MNT" "$DMG"
codesign --verify --deep --strict "$MNT/Quantum Guard.app" || { hdiutil detach -quiet "$MNT"; echo "✗ The app in the DMG fails strict verification." >&2; exit 1; }
hdiutil detach -quiet "$MNT"
[ "${SKIP_NOTARIZE:-0}" = "1" ] || spctl -a -t open --context context:primary-signature -v "$DMG"

# A feed pointing at an un-notarized DMG must never be produced, even by accident.
if [ "${SKIP_NOTARIZE:-0}" = "1" ]; then
    mv "$DMG" "$OUT"; shasum -a 256 "$OUT"; echo "✓ $OUT (not notarized, no appcast written)"; exit 0
fi

# Sparkle appcast. generate_appcast reads the version and LSMinimumSystemVersion from the app inside
# the DMG and signs the DMG with the EdDSA private key in the login keychain (never exported).
echo "→ appcast…"
SPARKLE_BIN="$ROOT/.build/artifacts/sparkle/Sparkle/bin"
mkdir -p "$STAGE/appcast"
cp "$DMG" "$STAGE/appcast/"
"$SPARKLE_BIN/generate_appcast" \
    --download-url-prefix "https://github.com/gabeperez/quantum-guard/releases/download/v$VERSION/" \
    --link "https://github.com/gabeperez/quantum-guard" \
    --maximum-deltas 0 \
    -o "$STAGE/appcast.xml" "$STAGE/appcast"
for want in "sparkle:version>$BUILD<" "sparkle:shortVersionString>$VERSION<" "sparkle:minimumSystemVersion>15.0<" \
            "releases/download/v$VERSION/$(basename "$DMG")" "sparkle:edSignature=" "<!-- sparkle-signatures:"; do
    grep -q "$want" "$STAGE/appcast.xml" || { echo "✗ appcast.xml is missing $want" >&2; exit 1; }
done

mv "$DMG" "$OUT"
mv "$STAGE/appcast.xml" dist/appcast.xml
shasum -a 256 "$OUT"
echo "✓ $OUT"
echo "✓ dist/appcast.xml"
echo
echo "Publish (the app's feed URL is releases/latest/download/appcast.xml, so upload both files):"
echo "  gh release create v$VERSION $OUT dist/appcast.xml --target $(git rev-parse HEAD) --title \"Quantum Guard $VERSION\""
