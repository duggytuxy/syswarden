# Verify the package build tools

Use this check on an isolated Linux AMD64 build host. FPM assembles
DEB and standard RPM packages. APK assembly uses nfpm. Neither tool
belongs on the destination host for a normal package install.

The package workflow and the historical Go comparison use the same
Ubuntu 24.04 Ruby 3.2 interpreter from the signed distribution archive.
The comparison still requires its original source baseline. Changing the
packager cannot authorize a compiler downgrade or approve a new toolchain.

## Rehearse a build without network access

Use a trusted checkout of the exact reviewed commit. Prepare a separate
private directory containing the eleven original RubyGems archives named in
[the checksum list](../../scripts/ci/fpm/archives.sha256). Obtain the
archive bytes separately from the reviewed pins. Set `FPM_CACHE` to the
absolute path to that directory. Use an unprivileged account with Ubuntu
24.04's `ruby3.2`, `python3`, `cpio` and `rpm` packages already installed.
Run from the root of the checkout in a disposable build environment.

```bash
set -euo pipefail
umask 077
pins="$PWD/scripts/ci/fpm/archives.sha256"
(cd "${FPM_CACHE:?}" && sha256sum --check --strict "$pins")
work="$(mktemp -d)"
tool="$(python3 -I scripts/ci/fpm_tools.py --root "$work" --cache "$FPM_CACHE")"
test "$("$tool" --version)" = 1.17.0
printf 'Verified private FPM executable %s\n' "$tool"
```

The installer stages private copies, compares every digest before running
Ruby and installs only from those copies. Cache mode makes no download
attempt. A missing, altered or linked archive stops the build. An extra
file in the cache cannot enter the private install. Without `--cache`,
the CI installer fetches each locked name from RubyGems over HTTPS.
Only the private FPM launcher is added to the job path. Discard the
private build environment after review.

## Review a dependency change

Keep the [Bundler inventory](../../scripts/ci/fpm/Gemfile.lock), the
[direct dependency](../../scripts/ci/fpm/Gemfile) and the archive checksums
under review together. Check archive hashes against the registry metadata
and verify their dependency requirements. Regenerate the lock from the
reviewed local set. Review additions and removals explicitly. Repeat the
dependency scan and compare the extracted contents of a DEB and an RPM
before relying on the new toolset.

The source SBOM includes the Bundler inventory alongside the five Go
modules. This describes the build environment. The delivered program
inventory remains separate. These checks do not establish native installation,
upgrade compatibility, release signatures or public availability. Continue
with the [package delivery review](PACKAGE_DELIVERY_REVIEW.md) and
[origin rehearsal](PACKAGE_ORIGIN_REHEARSAL.md) for a proposed release.
