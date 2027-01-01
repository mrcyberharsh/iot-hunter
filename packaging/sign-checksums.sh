#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 MR Cyber Pulse
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Create a detached, ASCII-armored OpenPGP signature for the SHA256SUMS file.
#
# Usage: packaging/sign-checksums.sh [DIRECTORY]
# Optional: IOT_HUNTER_GPG_FINGERPRINT to pin the signing key fingerprint.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DIST_DIR="${1:-$ROOT_DIR/dist}"
EXPECTED_FPR="${IOT_HUNTER_GPG_FINGERPRINT:-}"

cd "$DIST_DIR"
[[ -f SHA256SUMS ]] || { echo "error: SHA256SUMS not found in $DIST_DIR" >&2; exit 1; }

gpg --detach-sign --armor SHA256SUMS

if [[ ! -f SHA256SUMS.asc ]]; then
    echo "No SHA256SUMS.gpg present; checksum verification only." >&2
    exit 0
fi

gpg --verify SHA256SUMS.asc SHA256SUMS

if [[ -n "$EXPECTED_FPR" ]]; then
    expected="${EXPECTED_FPR// /}"
    expected="${expected^^}"
    actual="$(gpg --status-fd 1 --verify SHA256SUMS.asc SHA256SUMS 2>/dev/null |
        awk '/VALIDSIG/ { print toupper($3); exit }')"
    if [[ "$actual" != "$expected" ]]; then
        echo "error: signing fingerprint $actual does not match $expected" >&2
        exit 1
    fi
    echo "Signing fingerprint matches: $actual"
fi