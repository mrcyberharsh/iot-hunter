# Debian/Ubuntu packaging and release verification

IoT Hunter is packaged as a Debian binary package (`.deb`) together with a
`SHA256SUMS` manifest and a detached GPG signature (`SHA256SUMS.gpg`).

## Runtime requirements

- Linux on the CPU architecture the package was built for. Only `amd64` is
  currently built and tested.
- Debian 12 (bookworm) or Ubuntu 24.04 (noble), matching the distribution the
  package was built on.
- Python 3.11 or newer, provided by the distribution.
- `adduser` for the service account.
- Recommended: `python3-tk` for the desktop interface, `libpcap0.8` for packet
  capture, and `bubblewrap` for sandboxed firmware extraction.
- Root or `CAP_NET_RAW` is normally required for active scanning. The web
  dashboard service is granted `CAP_NET_RAW` through its systemd unit.

The package bundles the Python dependencies from `backend/requirements.txt`
under `/usr/lib/iot-hunter/vendor`. Because some of those dependencies contain
compiled extensions, a package is valid only for the distribution (and thus
Python minor version) and architecture it was built on. There is one `.deb`
per supported distribution and architecture.

## Supported platforms

| Distribution | Architecture | Status |
|---|---|---|
| Debian 12 (bookworm) | amd64 | Built and install-tested in CI and locally |
| Ubuntu 24.04 (noble) | amd64 | Built and install-tested in CI |

`arm64` and other distributions are not supported yet because they have not
been tested. Do not install a package built for another distribution: check
the codename in the file name (for example
`iot-hunter_4.0.0-1~bookworm_amd64.deb`).

## Package layout

| Path | Content |
|---|---|
| `/usr/lib/iot-hunter/backend` | Application code and `config.yaml` |
| `/usr/lib/iot-hunter/frontend` | Web dashboard assets |
| `/usr/lib/iot-hunter/vendor` | Bundled Python dependencies |
| `/usr/bin/iot-hunter` | CLI scanner |
| `/usr/bin/iot-hunter-web` | Web dashboard (foreground) |
| `/usr/bin/iot-hunter-gui` | Tkinter desktop interface |
| `/usr/lib/systemd/system/iot-hunter.service` | Dashboard service |
| `/usr/share/applications/iot-hunter.desktop` | Desktop launcher |
| `/usr/share/icons/hicolor/256x256/apps/iot-hunter.png` | Application icon |
| `/etc/iot-hunter/iot-hunter.env` | Generated secret and service settings |
| `/var/lib/iot-hunter` | SQLite database, inventory history, and reports |

The service listens on `127.0.0.1:8080` by default. The bootstrap secret is
generated during installation and stored in `/etc/iot-hunter/iot-hunter.env`
(mode `0640`, owner `root`, group `iot-hunter`). Do not expose the dashboard
directly to the internet.

The desktop entry starts the Tkinter interface. Active scanning may still
require elevated privileges, for example `sudo iot-hunter-gui`.

## Building

Build on the oldest distribution you want to support, in a matching container
or virtual machine:

```bash
sudo apt-get update
sudo apt-get install -y dpkg-dev python3 python3-pip git
bash packaging/build-deb.sh
```

The artifact is written to `dist/`, for example
`dist/iot-hunter_4.0.0-1~bookworm_amd64.deb`. Build environment overrides:

| Variable | Purpose |
|---|---|
| `IOT_HUNTER_VERSION` | Upstream version (default `4.0.0`) |
| `IOT_HUNTER_DEB_REVISION` | Debian revision (default `1`) |
| `IOT_HUNTER_DEB_CODENAME` | Distribution codename in the version |
| `IOT_HUNTER_WHEELHOUSE` | Local wheel directory for offline builds |
| `IOT_HUNTER_CONSTRAINTS` | pip constraints file for locked versions |
| `SOURCE_DATE_EPOCH` | Fixed timestamp for reproducible metadata |

Dependency versions are resolved by pip unless a constraints file or wheelhouse
is supplied. For byte-reproducible releases, pin versions with
`IOT_HUNTER_CONSTRAINTS` and reuse a wheelhouse.

## Install, upgrade, and removal

```bash
sudo apt install ./iot-hunter_4.0.0-1~bookworm_amd64.deb

systemctl status iot-hunter.service
curl http://127.0.0.1:8080/
iot-hunter --version
iot-hunter-web --help
```

Upgrade by installing the newer package:

```bash
sudo apt install ./iot-hunter_4.0.1-1~bookworm_amd64.deb
```

Removal keeps user data:

```bash
sudo apt remove iot-hunter       # keeps /var/lib/iot-hunter and the env file
sudo apt purge iot-hunter        # removes the env file, keeps /var/lib/iot-hunter
```

The postinst script never overwrites an existing
`/etc/iot-hunter/iot-hunter.env`, and the database and reports in
`/var/lib/iot-hunter` survive upgrade, remove, and purge. Delete that directory
manually when it is no longer needed.

## Verify a release

Download the `.deb`, `SHA256SUMS`, and `SHA256SUMS.gpg` from the same GitHub
release into one directory, then run:

```bash
cd /path/to/downloads

# 1. Verify the checksum manifest itself is authentic.
gpg --verify SHA256SUMS.gpg SHA256SUMS

# 2. Check the signing key fingerprint against the one published by the
#    maintainer, for example in the release notes or SECURITY.md.
gpg --fingerprint <RELEASE_KEY_FINGERPRINT>

# 3. Verify the artifacts against the manifest.
sha256sum -c SHA256SUMS
```

From a checkout of this repository, the helper script does all three steps and
can pin the fingerprint:

```bash
IOT_HUNTER_GPG_FINGERPRINT="<RELEASE_KEY_FINGERPRINT>" \
  bash packaging/verify-release.sh /path/to/downloads
```

A SHA-256 checksum alone only detects changes; it does not prove who produced
the file. The GPG signature over `SHA256SUMS` is what authenticates the
release. Only trust a signing key that the maintainer has announced through a
maintainer-controlled channel. The release signing fingerprint is published
in the GitHub release notes and must match the key used to sign
`SHA256SUMS.gpg`.

## Release automation

`.github/workflows/release.yml` runs when a GitHub release is published by a
maintainer. It builds install-tested packages on Ubuntu 24.04 and Debian 12,
regenerates `SHA256SUMS` from the final artifacts, signs the manifest, and
uploads the `.deb` files, `SHA256SUMS`, and `SHA256SUMS.gpg` to the release.
Pull requests cannot publish a release.

The maintainer must configure these protected repository secrets:

| Secret | Content |
|---|---|
| `RELEASE_GPG_PRIVATE_KEY` | ASCII-armored GPG private key, or its base64 encoding |
| `RELEASE_GPG_PASSPHRASE` | Passphrase of that key |

The private key must never be committed to the repository. If
`RELEASE_GPG_PRIVATE_KEY` is missing, the publish job fails instead of
publishing unsigned artifacts. The workflow imports the key into a temporary
`~/.gnupg` in the runner and deletes nothing from the repository.

Contributors can test the signing workflow locally with a throwaway key:

```bash
export GNUPGHOME="$(mktemp -d)"
gpg --batch --quick-generate-key "IoT Hunter Test Key" ed25519 sign 1d
key_id="$(gpg --list-secret-keys --with-colons | awk -F: '/^fpr:/ { print $10; exit }')"

bash packaging/generate-checksums.sh
IOT_HUNTER_GPG_KEY_ID="$key_id" bash packaging/sign-checksums.sh
IOT_HUNTER_GPG_FINGERPRINT="$key_id" bash packaging/verify-release.sh dist
```

No maintainer identity or fingerprint is invented by this packaging work. The
maintainer must choose the release key, publish its fingerprint, and add the
secrets before the first signed release.
