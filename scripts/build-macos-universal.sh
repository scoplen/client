#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail

if [[ $# -ne 1 || ! ${1:-} =~ ^[1-9][0-9]*$ ]]; then
    echo 'usage: bash scripts/build-macos-universal.sh BUILD_NUMBER' >&2
    exit 2
fi
cd "$(dirname "$0")/.."
version=$(cargo metadata --locked --no-deps --format-version 1 | node -p '
    JSON.parse(require("node:fs").readFileSync(0, "utf8")).packages
        .find(pkg => pkg.name === "scoplen-client-app").version
')
short_version=${version%%[-+]*}
[[ $short_version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]

target=universal-apple-darwin
release="target/$target/release"
app="$release/bundle/macos/Scoplen.app"
pnpm tauri build --target "$target" --no-bundle -- --locked

# Tauri combines only the main binary. Rebuild the helper from the same two
# outputs every time so an incremental build cannot ship a stale sssh.
lipo -create target/{aarch64,x86_64}-apple-darwin/release/sssh -output "$release/sssh"
pnpm tauri bundle --target "$target" --bundles app --no-sign

# Keep the full release candidate version in the executables. Apple's bundle
# metadata requires a numeric marketing version and a separate build number.
plist="$app/Contents/Info.plist"
/usr/libexec/PlistBuddy -c "Set :CFBundleShortVersionString $short_version" "$plist"
/usr/libexec/PlistBuddy -c "Set :CFBundleVersion $1" "$plist"
plutil -lint "$plist"
test "$(/usr/libexec/PlistBuddy -c 'Print :CFBundleIdentifier' "$plist")" = com.scoplen.client
test "$(/usr/libexec/PlistBuddy -c 'Print :CFBundleExecutable' "$plist")" = scoplen
for binary in scoplen sssh; do
    path="$app/Contents/MacOS/$binary"
    test -x "$path"
    lipo "$path" -verify_arch arm64 x86_64
done

# The isolated Keychain test requires ad hoc signatures. Distribution signing
# happens separately, after the build and packaged helper checks.
codesign --force --sign - "$app/Contents/MacOS/sssh"
codesign --force --sign - "$app"
codesign --verify --deep --strict --verbose=2 "$app"
