#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 MR Cyber Pulse
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Build a Debian binary
#
# The package bundles the Python dependencies from backend/requirements.txt,
# so it is tied to the Python minor version and CPU architecture of the
# machine that builds it. Build one package per supported distribution.
#
# Optional environment variables:
#   IOT_HUNTER_VERSION        upstream version (default: 4.0.0)
#   IOT_HUNTER_DEB_REVISION   Debian revision (default: 1)
#   IOT_HUNTER_DEB_CODENAME   distribution codename (default: from os-release)
#   IOT_HUNTER_WHEELHOUSE     local wheel directory for offline installs
#   IOT_HUNTER_CONSTRAINTS    pip constraints file for locked versions
#   SOURCE_DATE_EPOCH         timestamp for reproducible file metadata
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
UPSTREAM_VERSION="${IOT_HUNTER_VERSION:-4.0.0}"
REVISION="${IOT_HUNTER_DEB_REVISION:-1}"
CODENAME="${IOT_HUNTER_DEB_CODENAME:-}"
PYTHON_BIN="${PYTHON:-python3}"
ARCH="$(dpkg --print-architecture)"

if [[ -z "$CODENAME" && -r /etc/os-release ]]; then
    # shellcheck disable=SC1091
    . /etc/os-release
    CODENAME="${VERSION_CODENAME:-unknown}"
fi
CODENAME="${CODENAME:-unknown}"
DEB_VERSION="${UPSTREAM_VERSION}-${REVISION}~${CODENAME}"

PYTHON_MIN="$("$PYTHON_BIN" -c 'import sys; print("%d.%d" % sys.version_info[:2])')"
PYTHON_NEXT="$("$PYTHON_BIN" -c 'import sys; print("%d.%d" % (sys.version_info[0], sys.version_info[1] + 1))')"

"$PYTHON_BIN" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)' ||
    { echo "error: Python 3.11 or newer is required" >&2; exit 1; }

BUILD_ROOT="$ROOT_DIR/packaging/build"
PKG_DIR="$BUILD_ROOT/iot-hunter"
DIST_DIR="$ROOT_DIR/dist"
DEB_NAME="iot-hunter_${DEB_VERSION}_${ARCH}.deb"

command -v dpkg-deb >/dev/null || { echo "error: dpkg-deb is required" >&2; exit 1; }

rm -rf "$PKG_DIR"
install -d "$PKG_DIR/DEBIAN" \
    "$PKG_DIR/usr/bin" \
    "$PKG_DIR/usr/lib/iot-hunter" \
    "$PKG_DIR/usr/lib/systemd/system" \
    "$PKG_DIR/usr/share/applications" \
    "$PKG_DIR/usr/share/doc/iot-hunter" \
    "$PKG_DIR/usr/share/icons/hicolor/256x256/apps" \
    "$DIST_DIR"

cp -a "$ROOT_DIR/backend" "$PKG_DIR/usr/lib/iot-hunter/backend"
cp -a "$ROOT_DIR/frontend" "$PKG_DIR/usr/lib/iot-hunter/frontend"
find "$PKG_DIR/usr/lib/iot-hunter/backend" -type d -name __pycache__ -prune -exec rm -rf {} +

echo "Installing Python dependencies into the package (this downloads wheels)..."
PIP_ARGS=(install
    --disable-pip-version-check
    --no-compile
    --no-warn-script-location
    --target "$PKG_DIR/usr/lib/iot-hunter/vendor"
    -r "$ROOT_DIR/backend/requirements.txt")
if [[ -n "${IOT_HUNTER_WHEELHOUSE:-}" ]]; then
    PIP_ARGS+=(--no-index --find-links "$IOT_HUNTER_WHEELHOUSE")
fi
if [[ -n "${IOT_HUNTER_CONSTRAINTS:-}" ]]; then
    PIP_ARGS+=(-c "$IOT_HUNTER_CONSTRAINTS")
fi
PIP_BREAK_SYSTEM_PACKAGES=1 "$PYTHON_BIN" -m pip "${PIP_ARGS[@]}"
rm -rf "$PKG_DIR/usr/lib/iot-hunter/vendor/bin"
find "$PKG_DIR/usr/lib/iot-hunter/vendor" -type d -name __pycache__ -prune -exec rm -rf {} +

install -m 0755 "$ROOT_DIR/packaging/deb/iot-hunter" "$PKG_DIR/usr/bin/iot-hunter"
install -m 0755 "$ROOT_DIR/packaging/deb/iot-hunter-web" "$PKG_DIR/usr/bin/iot-hunter-web"
install -m 0755 "$ROOT_DIR/packaging/deb/iot-hunter-gui" "$PKG_DIR/usr/bin/iot-hunter-gui"
install -m 0644 "$ROOT_DIR/packaging/deb/iot-hunter.service" \
    "$PKG_DIR/usr/lib/systemd/system/iot-hunter.service"
install -m 0644 "$ROOT_DIR/packaging/deb/iot-hunter.desktop" \
    "$PKG_DIR/usr/share/applications/iot-hunter.desktop"
install -m 0644 "$ROOT_DIR/packaging/assets/iot-hunter.png" \
    "$PKG_DIR/usr/share/icons/hicolor/256x256/apps/iot-hunter.png"
install -m 0644 "$ROOT_DIR/LICENSE" "$PKG_DIR/usr/share/doc/iot-hunter/copyright"
install -m 0644 "$ROOT_DIR/Readme.md" "$PKG_DIR/usr/share/doc/iot-hunter/README.md"
install -m 0644 "$ROOT_DIR/packaging/deb/iot-hunter.env.example" \
    "$PKG_DIR/usr/share/doc/iot-hunter/iot-hunter.env.example"

install -m 0755 "$ROOT_DIR/packaging/deb/postinst" "$PKG_DIR/DEBIAN/postinst"
install -m 0755 "$ROOT_DIR/packaging/deb/prerm" "$PKG_DIR/DEBIAN/prerm"
install -m 0755 "$ROOT_DIR/packaging/deb/postrm" "$PKG_DIR/DEBIAN/postrm"

INSTALLED_SIZE="$(du -sk --exclude=DEBIAN "$PKG_DIR" | cut -f1)"
sed -e "s/@DEB_VERSION@/$DEB_VERSION/" \
    -e "s/@ARCH@/$ARCH/" \
    -e "s/@PYTHON_MIN@/$PYTHON_MIN/" \
    -e "s/@PYTHON_NEXT@/$PYTHON_NEXT/" \
    -e "s/@INSTALLED_SIZE@/$INSTALLED_SIZE/" \
    "$ROOT_DIR/packaging/deb/control.in" > "$PKG_DIR/DEBIAN/control"

SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-$(git -C "$ROOT_DIR" log -1 --format=%ct 2>/dev/null || date +%s)}"
export SOURCE_DATE_EPOCH
find "$PKG_DIR" -exec touch -h -d "@$SOURCE_DATE_EPOCH" {} +

dpkg-deb --root-owner-group -Zxz --build "$PKG_DIR" "$DIST_DIR/$DEB_NAME"

echo "Built: $DIST_DIR/$DEB_NAME"