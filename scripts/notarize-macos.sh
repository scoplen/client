#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail
set +x
umask 077

pkg=${1:?missing signed installer}
: "${APPLE_NOTARY_KEY_P8:?}" "${APPLE_NOTARY_KEY_ID:?}" "${APPLE_NOTARY_ISSUER_ID:?}"
pkgutil --check-signature "$pkg" | grep -F 'Developer ID Installer: Plystra LLC (9YATZ2NC4S)'
scratch=$(mktemp -d "${RUNNER_TEMP:?}/notary.XXXXXXXX")
trap 'rm -rf -- "$scratch"' EXIT
key="$scratch/AuthKey_$APPLE_NOTARY_KEY_ID.p8"
printf '%s' "$APPLE_NOTARY_KEY_P8" | base64 -D > "$key"
unset APPLE_NOTARY_KEY_P8
auth=(--key "$key" --key-id "$APPLE_NOTARY_KEY_ID" --issuer "$APPLE_NOTARY_ISSUER_ID")
xcrun notarytool submit "$pkg" "${auth[@]}" --output-format json > "$scratch/submission.json"
id=$(plutil -extract id raw "$scratch/submission.json")
echo "Apple submission: $id"
xcrun notarytool wait "$id" "${auth[@]}" --timeout 4h --output-format json > "$scratch/result.json"
status=$(plutil -extract status raw "$scratch/result.json")
echo "Notarization: $status"
if [[ "$status" != Accepted ]]; then
    xcrun notarytool log "$id" "${auth[@]}" "$scratch/log.json"
    plutil -extract issues json -o - "$scratch/log.json"
    exit 1
fi
xcrun stapler staple "$pkg"
xcrun stapler validate "$pkg"
spctl --assess --type install --verbose=4 "$pkg"
