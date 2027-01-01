#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 MR Cyber Pulse
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Verify release artifacts against SHA256SUMS and, when present, the
# detached SHA256SUMS.gpg signature.
#
# Usage: packaging/verify-release.sh [DIRECTORY]
# Optional: IOT_HUNTER_GPG_FINGERPRINT to pin the signing key fingerprint.
set -euo pipefail

DIR="${1:-.}"
EXPECTED_FPR="${IOT_HUNTER_GPG_FINGERPRINT:-}"

cd "$DIR"
[[ -f SHA256SUMS ]] || { echo "error: SHA256SUMS not found in $DIR" >&2; exit 1; }

sha256sum -c SHA256SUMS

if [[ -f SHA256SUMS.asc ]]; then
    SIG_FILE="SHA256SUMS.asc"
elif [[ -f SHA256SUMS.gpg ]]; then
    SIG_FILE="SHA256SUMS.gpg"
else
    echo "error: release signature not found (expected SHA256SUMS.asc or SHA256SUMS.gpg)" >&2
    exit 1
fi

gpg --verify "$SIG_FILE" SHA256SUMS

if [[ -n "$EXPECTED_FPR" ]]; then
    expected="${EXPECTED_FPR// /}"
    expected="${expected^^}"
    actual="$(gpg --status-fd 1 --verify "$SIG_FILE" SHA256SUMS 2>/dev/null |
        awk '/VALIDSIG/ { print toupper($3); exit }')"
    if [[ "$actual" != "$expected" ]]; then
        echo "error: signing fingerprint $actual does not match $expected" >&2
        exit 1
    fi
    echo "Signing fingerprint matches: $actual"
fi