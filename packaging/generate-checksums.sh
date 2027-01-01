#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 MR Cyber Pulse
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Generate SHA256SUMS for the final release artifacts in dist/.
# Run this only after every artifact has been built.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DIST_DIR="${1:-$ROOT_DIR/dist}"

cd "$DIST_DIR"
shopt -s nullglob
artifacts=(*.deb)
if ((${#artifacts[@]} == 0)); then
    echo "error: no .deb artifacts found in $DIST_DIR" >&2
    exit 1
fi

rm -f SHA256SUMS
sha256sum -- "${artifacts[@]}" | LC_ALL=C sort -k 2 > SHA256SUMS
cat SHA256SUMS