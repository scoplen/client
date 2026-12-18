#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Bundle the desktop and CLI together, retaining the helper's code signature.
set -euo pipefail

app=${1:?usage: package-macos-cli.sh Scoplen.app output.pkg}
output=${2:?missing output package}
test -x "$app/Contents/MacOS/sssh"
version=$(/usr/libexec/PlistBuddy -c 'Print :CFBundleShortVersionString' "$app/Contents/Info.plist")
scratch=$(mktemp -d "${TMPDIR:-/tmp}/scoplen-pkg.XXXXXXXX")
trap 'rm -rf -- "$scratch"' EXIT
# The signing process uses 077. Newly installed system paths must also
# be traversable by users other than the installer.
umask 022
mkdir -p "$scratch/root/Applications" "$scratch/root/usr/local/bin" "$scratch/scripts"
ditto "$app" "$scratch/root/Applications/Scoplen.app"
ln -s /Applications/Scoplen.app/Contents/MacOS/sssh "$scratch/root/usr/local/bin/sssh"

cat > "$scratch/scripts/preinstall" <<'SCRIPT'
#!/bin/sh
set -eu
link="${3%/}/usr/local/bin/sssh"
if [ -e "$link" ] || [ -L "$link" ]; then
    if [ ! -L "$link" ] || [ "$(readlink "$link")" != /Applications/Scoplen.app/Contents/MacOS/sssh ]; then
        echo 'Another program already owns /usr/local/bin/sssh.' >&2
        exit 1
    fi
fi
SCRIPT
chmod 755 "$scratch/scripts/preinstall"
# A relocated application would leave the absolute command link dangling.
pkgbuild --analyze --root "$scratch/root" "$scratch/components.plist"
/usr/libexec/PlistBuddy -c 'Set :0:BundleIsRelocatable false' "$scratch/components.plist"
pkgbuild --root "$scratch/root" --scripts "$scratch/scripts" --component-plist "$scratch/components.plist" \
    --install-location / --identifier com.scoplen.client.pkg --version "$version" "$output"
pkgutil --expand-full "$output" "$scratch/check"
for directory in Applications usr usr/local usr/local/bin; do
    test "$(stat -f '%Lp' "$scratch/check/Payload/$directory")" = 755
done
test -x "$scratch/check/Payload/Applications/Scoplen.app/Contents/MacOS/sssh"
test "$(readlink "$scratch/check/Payload/usr/local/bin/sssh")" = /Applications/Scoplen.app/Contents/MacOS/sssh
