#!/bin/zsh
# Exports Quantum Guard's Sparkle EdDSA private key from the login keychain into an AES-256 encrypted
# disk image (you choose the passphrase), uploads the image to Google Drive, and deletes every
# plaintext copy. The key never leaves this Mac unencrypted.
set -euo pipefail
umask 077

ROOT=$(cd "$(dirname "$0")/.." && pwd)
TOOLS="$ROOT/.build/artifacts/sparkle/Sparkle/bin"   # run `swift build` once first
WORK=$(mktemp -d)
trap 'rm -P -rf "$WORK"/key 2>/dev/null; rm -rf "$WORK"' EXIT
mkdir "$WORK/key"

"$TOOLS/generate_keys" -x "$WORK/key/pq-guard-sparkle-private-key"
"$TOOLS/generate_keys" -p > "$WORK/key/public-key.txt"
cat > "$WORK/key/README.txt" <<'EOF'
Quantum Guard Sparkle EdDSA signing key (signs appcast.xml updates).
Restore on a new Mac:  generate_keys -f pq-guard-sparkle-private-key
The public key must match SUPublicEDKey in Info.plist (see public-key.txt).
Never commit or share the private key file.
EOF

echo
echo "Choose a passphrase for the backup. Store it in your password manager; without it the backup is useless."
ask() {
  if [[ -t 0 ]]; then
    local v; read -rs "v?$1: "; echo >&2; print -r -- "$v"
  else
    # No terminal (e.g. run from an editor or agent): use a hidden-answer macOS dialog instead.
    /usr/bin/osascript -e "text returned of (display dialog \"$1\" with title \"Quantum Guard key backup\" default answer \"\" with hidden answer)" 2>/dev/null || true
  fi
}
p1=$(ask "Backup passphrase (12+ characters)")
p2=$(ask "Type the passphrase again")
if [[ ${#p1} -lt 12 || "$p1" != "$p2" ]]; then
  echo "Passphrases didn't match or are shorter than 12 characters. Nothing was uploaded."; exit 1
fi
printf %s "$p1" | hdiutil create -quiet -encryption AES-256 -stdinpass -volname "Quantum Guard Sparkle Key" \
  -srcfolder "$WORK/key" -format UDZO "$WORK/Quantum-Guard-Sparkle-Key.dmg"
unset p1 p2

rm -P "$WORK/key/pq-guard-sparkle-private-key"
OUT="$HOME/Documents/Quantum Guard Sparkle signing key (encrypted).dmg"
mv "$WORK/Quantum-Guard-Sparkle-Key.dmg" "$OUT"
echo "Encrypted backup saved: $OUT"
if gws drive +upload "$OUT" --name "Quantum Guard Sparkle signing key (encrypted).dmg"; then
  echo "Uploaded to Google Drive. No plaintext copy of the key remains."
else
  echo "Upload failed. The encrypted file is still in Documents. Sign in again with: gws auth login"
  echo "then upload it with: gws drive +upload \"$OUT\""
fi
