#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Run only on a disposable macOS signing runner. Never run the input app here.
set -euo pipefail
set +x
umask 077

app=${1:?missing app}
output=${2:?missing output package}
: "${APPLE_APPLICATION_P12:?}" "${APPLE_INSTALLER_P12:?}" "${APPLE_P12_PASSWORD:?}"
test ! -e "$output"
for name in scoplen sssh; do
    file="$app/Contents/MacOS/$name"
    test -x "$file" && test ! -L "$file" || exit 1
    lipo "$file" -verify_arch arm64 x86_64
done
codesign --verify --deep --strict "$app"

scratch=$(mktemp -d "${RUNNER_TEMP:?}/sign.XXXXXXXX")
keychain="$scratch/release.keychain-db"
cleanup() {
    security delete-keychain "$keychain" >/dev/null 2>&1 || true
    rm -rf -- "$scratch"
}
trap cleanup EXIT
password=$(openssl rand -hex 32)
security create-keychain -p "$password" "$keychain"
security set-keychain-settings -lut 900 "$keychain"
security unlock-keychain -p "$password" "$keychain"
security list-keychains -d user -s "$keychain" "$HOME/Library/Keychains/login.keychain-db"

curl -fsS --retry 3 https://www.apple.com/certificateauthority/DeveloperIDG2CA.cer -o "$scratch/g2.cer"
printf '%s  %s\n' f16cd3c54c7f83cea4bf1a3e6a0819c8aaa8e4a1528fd144715f350643d2df3a "$scratch/g2.cer" | shasum -a 256 -c -
security import "$scratch/g2.cer" -k "$keychain"
printf '%s' "$APPLE_APPLICATION_P12" | base64 -D > "$scratch/application.p12"
printf '%s' "$APPLE_INSTALLER_P12" | base64 -D > "$scratch/installer.p12"
unset APPLE_APPLICATION_P12 APPLE_INSTALLER_P12
security import "$scratch/application.p12" -k "$keychain" -P "$APPLE_P12_PASSWORD" -T /usr/bin/codesign
security import "$scratch/installer.p12" -k "$keychain" -P "$APPLE_P12_PASSWORD" -T /usr/bin/productsign
unset APPLE_P12_PASSWORD
security set-key-partition-list -S apple-tool:,apple:,codesign: -s -k "$password" "$keychain" >/dev/null

# New files inside the signed app must be readable after a root-owned install.
umask 022
identity='Developer ID Application: Plystra LLC (9YATZ2NC4S)'
installer='Developer ID Installer: Plystra LLC (9YATZ2NC4S)'
for target in "$app/Contents/MacOS/sssh" "$app"; do
    codesign --force --options runtime --timestamp --keychain "$keychain" --sign "$identity" "$target"
    codesign --verify --strict --all-architectures "$target"
    details=$(codesign -dv --verbose=4 "$target" 2>&1)
    grep -Fqx "Authority=$identity" <<< "$details"
    grep -q '^Timestamp=' <<< "$details"
    grep -q 'flags=.*runtime' <<< "$details"
done
codesign --verify --deep --strict --all-architectures "$app"
bash scripts/package-macos-cli.sh "$app" "$scratch/unsigned.pkg"
productsign --sign "$installer" --timestamp --keychain "$keychain" "$scratch/unsigned.pkg" "$output"
pkgutil --check-signature "$output" | grep -F "$installer"
