#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# This test installs twice on a fresh GitHub-hosted macOS VM.
set -euo pipefail
[[ ${GITHUB_ACTIONS:-} == true && ${SCOPLEN_RUNNER:-} == github-hosted && ${RUNNER_OS:-} == macOS ]] || exit 1
pkg=${1:?missing installer}
version=${2:?missing desktop version}
app=/Applications/Scoplen.app
link=/usr/local/bin/sssh
test ! -e "$app" && test ! -L "$app" || exit 1
test ! -e "$link" && test ! -L "$link" || exit 1
pkgutil --check-signature "$pkg" | grep -F 'Developer ID Installer: Plystra LLC (9YATZ2NC4S)'
xcrun stapler validate "$pkg"
spctl --assess --type install --verbose=4 "$pkg"

# Exercise the real preinstall guard before the first successful install.
sudo mkdir -p /usr/local/bin
sudo ln -s /usr/bin/false "$link"
if sudo installer -pkg "$pkg" -target /; then
    echo "Installer replaced an unrelated command" >&2
    exit 1
fi
test "$(readlink "$link")" = /usr/bin/false
sudo unlink "$link"
for operation in install reinstall; do
    echo "Checking $operation"
    sudo installer -pkg "$pkg" -target /
    test "$(readlink "$link")" = "$app/Contents/MacOS/sssh"
    codesign --verify --deep --strict --all-architectures "$app"
    spctl --assess --type execute --verbose=4 "$app"
    for name in scoplen sssh; do
        binary="$app/Contents/MacOS/$name"
        lipo "$binary" -verify_arch arm64 x86_64
        codesign -dv --verbose=4 "$binary" 2>&1 | grep -Fx 'Authority=Developer ID Application: Plystra LLC (9YATZ2NC4S)'
    done
    (
        cd "$RUNNER_TEMP"
        test "$(/bin/zsh -lc 'command -v sssh')" = "$link"
        test "$(/bin/zsh -lc 'sssh --version')" = "sssh $version"
        /bin/zsh -lc 'sssh --help' > /dev/null
    )
    SPL_SMOKE_TEST=1 "$app/Contents/MacOS/scoplen"
done
bash scripts/check-offline.sh "$app"
