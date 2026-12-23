# Compare v5 packages with the inspected files

For an [AlmaLinux migration](RPM_MIGRATION_REVIEW.md), preserve the original
standard RPM as well as the six candidate packages. Matching version labels
alone cannot establish the source archive identity.

An approved export can omit a hook even if its own checksum is correct.
The [delivery reader](../../scripts/ci/v5_delivery_review.py) with
`--compare-archives` checks the members in each package against the
independently inspected export. A mismatch in one file of one package
stops the entire review, including when another package was selected.

This is an offline preview for Linux AMD64. No installation, channel
change or publication follows. A successful comparison cannot establish
the safety of a hook or the behavior of an installed service.

The [Debian migration comparison](DEBIAN_MIGRATION_REVIEW.md) also checks
the exported Go executables against the reviewed source and header record.

The [DEB identity check](DEBIAN_SIGNED_REVIEW.md#assemble-the-private-copy)
allows the historical shared directories and fourth hook only on the exact
published predecessor. Keep the candidate inventory strict.

## Prepare two independent inputs

Use the [delivery procedure](PACKAGE_DELIVERY_REVIEW.md#keep-the-evidence-separate)
to qualify the native signatures and headers, authenticate the source and
updater keys, and approve a private snapshot. Use a trusted reader checkout,
Git, Python 3.10 or later and the project Go toolchain without elevated
privileges.
Keep the candidate, tools and review data separate. The snapshot must stay
immutable and under exclusive custody with trusted ancestors. Repeated
observations detect changes but cannot create an atomic snapshot.

1. Keep the six signed archives, both detached DEB signatures and all
   delivery metadata in the [specified layout](PACKAGE_DELIVERY_REVIEW.md#private-snapshot).
   Preserve every byte. Never install packages to construct an export.
2. Have a separate reviewer inspect and export the complete data and control
   entries. Use independent tooling in isolation. Keep ownership, build and
   extraction evidence outside the snapshot. Do not follow links or run hooks.
3. Approve the exact [review plan](PACKAGE_DELIVERY_REVIEW.md#approved-plan)
   through a separate authenticated channel. Never derive the expected
   digest from the package copy being checked. Retain all six package
   bindings even if the host uses only one of them.

## Export layout

Use one private `0700` directory under `payloads/` per exact filename.
Materialize the payload relative to that root, preserving regular file
bytes, modes and literal approved link targets. Materialize missing parents
as `0755` and preserve explicit directory modes. Neither archive root is a
descendant. Only the reviewer owns the exported objects. A separate
`control/` directory inside each export has mode `0700`. Package data
cannot occupy that namespace.

| Format | Required export under `control/` | Archive checks |
| --- | --- | --- |
| DEB | `control`, `preinst`, `postinst`, `prerm` and `md5sums` when present | Ordered ar members, version 2.0, gzip control and data tar streams |
| RPM | Exact binary main header in `rpm-header` with mode `0600`, including scriptlets | RPM v4 lead, main header and compressed payload digests, gzip and newc records |
| APK | `.PKGINFO` and the six pre/post install, upgrade and deinstall hooks | APK v2 signature prefix, original suffix, control stream, compressed data hash and data members |

An export alone cannot distinguish an implied parent from an explicit
directory with the same mode. The reader separately refuses a DEB data
root or any entry claiming a [shared parent](MINIMAL_NATIVE_INSTALL.md#package-command-launchers)
such as `/opt`. It reads the [same inventory](../../scripts/ci/package_deb_shared_directories.py)
as the builder from the trusted reader checkout. Keep the build checks
and native ownership tests in place.

Preserve the original DEB and APK control names and modes. The RPM main
header starts at the first header byte after the aligned signature region
and ends immediately before the compressed payload. Do not substitute
text from a package query. The APK signature stream is bound separately
and never becomes a control file. Native signature verification remains a
prerequisite. A matching signature region alone cannot authenticate a key.

The [comparison](../../scripts/ci/v5_archive_review.py) reads one archive
at a time without writing its members. It rechecks the inspected exports
after decoding. The [member inventory](../../scripts/ci/v5_archive_members.py)
uses the same sorted path, type, mode and content digest as the private
export. Regular file and nonempty control counts must also agree.
The [retirement checks](REPORTING_RETIREMENT.md#inventory-and-verification)
apply independently to decoded controls and data files and to the
inspected export. The export reader also checks each product executable
against the approved build for that package.

The supported profile limits each archive to 256 MiB, expanded records
to 520 MiB, and the exported tree to 512 descendants and 512 MiB of
regular files. Each of the three product binaries may occupy up to
128 MiB. Other files are limited to 8 MiB with tighter control limits.
Duplicate paths, links outside the approved profile, hard links, special
files, additional compressed streams and unsupported formats stop review.
Investigate differences before preparing a new independent export.

## Run the comparison

Set the following inputs from independent records.

| Variable | Value |
| --- | --- |
| `CANDIDATE_REPO` | Absolute local path to the exact candidate repository |
| `PRIVATE_SNAPSHOT` | Absolute path to the approved read-only snapshot |
| `RELEASE_TAG` | Exact candidate tag, for example `v5.00.0` |
| `SOURCE_COMMIT` | Full 40-digit lowercase Git commit ID |
| `APPROVED_PLAN_SHA256` | Independently authenticated digest of `review.json` |
| `FAMILY` | `deb`, `rpm` or `apk` |
| `INSTALLATION` | `fresh`, `syswarden` or `syswarden-base` |

For a fresh installation use `fresh` to select `syswarden-base`.
For a standard upgrade confirm the existing package identity independently
and keep it unchanged. Historical optional profiles require separate review.

```bash
python3 -B scripts/ci/v5_delivery_review.py --compare-archives \
  --repository "${CANDIDATE_REPO:?}" \
  --directory "${PRIVATE_SNAPSHOT:?}" \
  --release "${RELEASE_TAG:?}" \
  --commit "${SOURCE_COMMIT:?}" \
  --plan-sha256 "${APPROVED_PLAN_SHA256:?}" \
  --family "${FAMILY:?}" --installation "${INSTALLATION:?}"
```

Require exit status zero, schema `syswarden-package-archive-result/v1`,
the exact inputs, the expected `selected` filename and all six packages.
The original delivery result without this option does not attest to archive
comparison. Stop on any other result. Keep the private output with the
approved records. If the check is interrupted, discard partial output,
confirm custody and freshness again, then repeat the complete comparison.
A [mirror rehearsal](PACKAGE_ORIGIN_REHEARSAL.md) for the same commit
and plan remains a separate check.

## Remaining acceptance

| Issue | Local evidence | Still required |
| --- | --- | --- |
| #235 | Fresh selection and both upgrade identities with all archives checked | Native transitions, interruption, rollback and removal |
| #236 | Signed updater verification, exact archive digests and observed package regions | Protected native verification, independent provenance and release IVV |
| #252 | Exported hooks, RPM header and payload bytes compared with the inspected tree | Effective configuration, network behavior and installed lifecycle checks |
| #266 | All six local package copies checked even for a single selection | Verified hosting, retention, downloads and recovery |
| #267 | Copyable offline comparison and explicit refusal conditions | Public documentation inventory, deployed examples and coordinated publication |

The [integration tests](../../scripts/ci/v5_archive_review_test.py) use
synthetic containers and native verifier doubles with a real ephemeral
updater signature. They cannot authorize a production release.
