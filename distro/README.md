# Debian 13 packages for BIRD AOT

The [Debian packages workflow](https://github.com/186526/bird/actions/workflows/debian.yml)
builds the current commit on native amd64 and arm64 runners. Pushes to
`feat/bird-aot` and manual runs produce `bird2-trixie-amd64` and
`bird2-trixie-arm64` artifacts. Pushing a version tag such as `v2.20.1-aot.1`
also creates a GitHub Release after both builds and installation tests pass.
Only that job has write access. A manual run on a tag does not publish.

## Install or upgrade

Use `dpkg --print-architecture` to choose the artifact. Extract it in an
empty directory, then run

    sha256sum --check "SHA256SUMS-$(dpkg --print-architecture)"
    sudo apt install ./bird2_*.deb

For a release, download all assets and check `sha256sum --check SHA256SUMS`.
Install only the `bird2` file matching your architecture. The separate
`bird2-dbgsym` package is optional. The .buildinfo and .changes files
record the build dependencies and package checksums. These are fork builds
using Debian packaging, outside the Debian archive.

The package upgrades the existing `bird2` package in place. Debian's service
can restart during upgrade. It reads `/etc/bird/bird.conf`; existing operator
configuration is preserved. On a fresh system, review the example before
enabling routing:

    sudo test -e /etc/bird/bird.conf || sudo install -m 0640 -o root -g bird /usr/share/doc/bird2/examples/bird.conf /etc/bird/bird.conf
    sudo bird -p
    sudo systemctl enable --now bird.service
    sudo birdc show memory

Run the install command for the example only when no configuration exists.
The default service account owns `/var/cache/bird/fc` with mode 0700.
The service has write access to that directory under `ProtectSystem=strict`.
The package installs the LLVM plugin and its helper in the Debian multiarch
library directory and pulls in LLD and the LLVM shared library. No compiler
environment variables are required. The tests in `test/debian-package.sh`
use separate disposable containers for clean installation and upgrade.
They check filter results, native compilation and a cache hit after restart.

## Rebuild the package from a checkout

Use a clean checkout. The build script archives HEAD to avoid including local
build output. Run the following from the repository root with Docker or
rootless Podman:

    mkdir -p pkg/debian
    docker run --rm -v "$PWD:/source:ro" -v "$PWD/pkg/debian:/out" \
      -e INSTALL_BUILD_DEPS=1 -e DEBIAN_FRONTEND=noninteractive \
      debian:trixie bash -ec '
        apt-get -o APT::Update::Error-Mode=any update
        apt-get install -y --no-install-recommends build-essential git ca-certificates curl
        /source/tools/build-debian /out
      '

`tools/build-debian` verifies the SHA-256 of the Debian
[bird2 2.20.1-1 packaging archive](https://deb.debian.org/debian/pool/main/b/bird2/)
before extraction. If Debian removes the revision, the script downloads
the same bytes from Debian Snapshot and checks the same digest. The overlay
in `distro/debian-aot/` adds Clang, LLVM,
LLD, the large-table flags documented in the main README and the private cache.
DWARF 4 keeps the debug information compatible with Debian 13's dwz.
`dpkg-buildpackage -B -us -uc` runs Debian's architecture-specific build and
tests, including both Debian patches. There is no CPU-specific host tuning.
For a new upstream version, update the revision, snapshot URL and digest together,
then recheck the overlay against the matching Debian source.

The version combines the Debian revision, UTC commit date, Actions run
number (0 locally), short commit ID and Debian release. Local builds put
the packages in `pkg/debian/` with the command above. Keep separate output
directories for different commits.

# BIRD upstream packaging sources

This distro/ directory contains packaging sources initially copied from Debian
and Fedora downstream repos. The team then updated these files for internal
integration testing and upstream repository builds.

## Create (source) package from current repo commit

Run `tools/make-archive` or `make archive` to create TGZ.

Run `tools/make-deb` or `tools/make-rpm` or `make deb` or `make rpm` to create
DEBs and/or RPMs for the current system.
