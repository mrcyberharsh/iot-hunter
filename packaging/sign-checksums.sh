#!/usr/bin/env bash
#
# Create a detached, ASCII-armored GPG signature for SHA256SUMS.
#
# Required:
#   IOT_HUNTER_GPG_KEY_ID  key id or fingerprint of the release signing key
# Optional:
#   IOT_HUNTER_GPG_PASSPHRASE_FILE  file containing the key passphrase
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DIST_DIR="${1:-$ROOT_DIR/dist}"
KEY_ID="${IOT_HUNTER_GPG_KEY_ID:-}"

cd "$DIST_DIR"
[[ -f SHA256SUMS ]] || { echo "error: $DIST_DIR/SHA256SUMS does not exist" >&2; exit 1; }
if [[ -z "$KEY_ID" ]]; then
    echo "error: set IOT_HUNTER_GPG_KEY_ID to the release signing key" >&2
    exit 1
fi

gpg_args=(--batch --yes --armor --local-user "$KEY_ID"
    --detach-sign --output SHA256SUMS.gpg SHA256SUMS)
if [[ -n "${IOT_HUNTER_GPG_PASSPHRASE_FILE:-}" ]]; then
    gpg_args=(--pinentry-mode loopback
        --passphrase-file "$IOT_HUNTER_GPG_PASSPHRASE_FILE" "${gpg_args[@]}")
fi
gpg "${gpg_args[@]}"
gpg --verify SHA256SUMS.gpg SHA256SUMS

echo "Signed: $DIST_DIR/SHA256SUMS.gpg"
