# Offline review of v5 Linux packages

The [delivery reader](../../scripts/ci/v5_delivery_review.py) compares a
proposed download snapshot against an independently approved plan. Use a
trusted copy of the reader, a trusted Go toolchain and a local Linux AMD64
account without elevated privileges. Nothing is installed or published.
The versioned URLs in the result are proposals. No network request is made.

Use the [archive comparison](PACKAGE_ARCHIVE_REVIEW.md) to check that
the six exports match the contents of the actual archives. This requires
the documented control layout and a distinct result schema.

To compare a separate download copy or a restored backup, continue with
the [origin rehearsal](PACKAGE_ORIGIN_REHEARSAL.md). That additional review
binds the source classification, catalog and SBOM before comparing the
complete versioned inventory.

## Keep the evidence separate

1. Obtain the exact candidate commit and release tag from the protected
   build review. The reader checks the committed Git tree, updater version,
   source version and documentation. A worktree edit cannot substitute a
   different embedded key set or a different version.
2. Run the existing [native signature and header qualification](NATIVE_PACKAGE_IDENTITIES.md#selected-native-preparation)
   first. Keep its original combined summary. The reader compares the
   authorized summary with the six package files and the two detached
   Debian signatures. It does not rerun native signature tools.
3. Independently validate the updater public keys and obtain the exact
   manifest digest. The existing [Go verifier](../../scripts/ci/update_manifest.go)
   checks the detached Ed25519 signature, version, dependency retention,
   identities and bytes of all six packages. A checksum alone cannot
   authorize the publisher. The manifest keeps its historical filename
   even though v5 uses schema v3.
4. Under independent custody, inspect every package and export its data
   and control files without running hooks. Bind each archive digest to
   the digest of that complete export and the three executable digests from
   its verified build. Alpine has a separate build. Never copy a digest
   from a different package to fill a missing record.
5. Approve the exact bytes of `review.json` independently. Supply its
   SHA-256 through a separate authenticated channel. Never take the
   expected digest from the download directory itself. Protect freshness,
   access to evidence, revocation and custody outside this reader.

## Private snapshot

Use a private, immutable review directory with mode `0700` and trusted
ancestors. Hold it under exclusive control throughout the review. The
reader rejects missing or additional entries at each inventory boundary.

| Relative name | Contents |
| --- | --- |
| `review.json` | Approved plan below, at most 128 KiB |
| `headers.json` | Exact signed-header qualification summary, at most 128 KiB |
| `assets/` | Six signed [standard packages](NATIVE_PACKAGE_IDENTITIES.md#planned-package-paths), both DEB `.asc` files, `SHA256SUMS.txt`, `syswarden-update-manifest-v1.json` and its `.sig` |
| `payloads/` | One private directory named after each exact package filename, including its suffix |

For the delivery checksum file use compatibility DEB, RPM and APK followed
by base DEB, RPM and APK. Each line contains a lowercase SHA-256 digest,
two spaces, the exact filename and LF. Keep the original qualification
checksum files and signed evidence unchanged.

Each payload directory has mode `0700`. Preserve the installation-relative
paths under its root and put the independently exported package controls
under `control/`. Include metadata and scripts. At least one nonempty
control file is mandatory. A count alone cannot prove extraction coverage.
The [payload inventory](../../scripts/ci/v5_package_payload.py) checks for
[retired reporting](REPORTING_RETIREMENT.md#inventory-and-verification)
throughout the snapshot. It compares all three executable hashes, checks
the observed ELF headers, and inspects literal approved launcher and RPM
build-ID links without following them.

The tree digest starts with the ASCII bytes `syswarden/package-payload/v1`
and a NUL. For each descendant in sorted UTF-8 path order, append the
relative path, six octal digits of file type and permissions, then lowercase
content SHA-256. End **each** field with NUL. For a link, hash the literal
target. For a directory, use a single hyphen in place of the digest.
The snapshot root is excluded. Two matching reads detect observed changes
but cannot replace a trusted immutable export.

Each tree allows up to 512 descendants, 32 path levels and 512 MiB of
regular files. The three program files are limited to 128 MiB each.
Other individual files are limited to 8 MiB. Keep evidence private on
failure and repeat from a known snapshot after resolving any mismatch.

## Approved plan

The UTF-8 JSON object has exactly the following fields. Reject duplicate
keys, placeholders and missing pins. All SHA-256 pins are nonzero lowercase
hexadecimal strings of length 64.

| Field | Authority |
| --- | --- |
| `schema` | `syswarden-package-delivery-review/v1` |
| `release` | The approved v5 tag |
| `commit` | The exact 40-character Git commit ID |
| `headers_sha256` | Digest of the original combined summary |
| `trust_sha256` | Digest of the independently trusted release public key file in the exact commit |
| `manifest_sha256` | Digest of the signed updater manifest bytes |
| `payloads` | Object keyed by all six exact filenames |

Each payload value contains exactly `archive_sha256`, `tree_sha256` and
`executables`. The latter maps `syswarden-cli`, `syswarden-core` and
`syswarden-tui` to their approved build digests. The
[synthetic integration test](../../scripts/ci/v5_delivery_review_test.py)
illustrates this layout with an ephemeral updater key, mock native
verifiers and synthetic package bytes. Its pins do not authorize any release.

## Run the comparison

From the trusted reader checkout, set the shell variables to the local
candidate repository, private snapshot, exact tag, exact commit and
independent plan digest. Use absolute directory paths. This example
selects a fresh Debian installation for review only.

```sh
python3 -B scripts/ci/v5_delivery_review.py \
  --repository "${CANDIDATE_REPO:?}" \
  --directory "${PRIVATE_SNAPSHOT:?}" \
  --release "${RELEASE_TAG:?}" \
  --commit "${SOURCE_COMMIT:?}" \
  --plan-sha256 "${APPROVED_PLAN_SHA256:?}" \
  --family deb --installation fresh
```

Choose `deb`, `rpm` or `apk`. Fresh installations select `syswarden-base`.
For an upgrade, supply the independently confirmed standard installed
identity, `syswarden` or `syswarden-base`. A historical optional profile
requires separate recovery. Stop on any nonzero result. A successful
preview cannot authorize a channel change, installation or promotion.

The command above checks the approved export and the archive pins
individually. It cannot detect an omitted hook if the incomplete export
was approved as supplied. Run the [member comparison](PACKAGE_ARCHIVE_REVIEW.md#run-the-comparison)
for that additional check.

## Check the historical verification instructions

The [guidance reader](../../scripts/ci/v5_package_guidance.py) compares
the complete shell example in the historical operator guide with the
tracked baseline. It checks the unprivileged verifier, trusted checkout,
pinned tag, package directory, manifest and detached signature arguments.
The example must still tell readers to stop on failure and forbid using
a downloaded CLI to authenticate itself. A changed command, extra fenced
block or suppressed error requires review before relying on the example.

The comparison reads committed text without running its commands. It
does not validate the historical downloads, external pages or a v5
installation. Retain the original version scope when auditing examples.
Exercise the eventual public instructions with authenticated final assets
on each supported platform before cutover.

## Remaining acceptance

| Issue | Reviewed here | Outstanding |
| --- | --- | --- |
| #235 | Both identities retain their exact package selection | Native migration, interruption, rollback and removal scenarios |
| #236 | Commit, qualification summary, updater verification and actual files agree | Protected candidate IVV, attestations and signed release acceptance |
| #252 | Reviewed exported controls and payloads, with per-package executable digests | Independent extraction, effective configuration and installed checks after upgrade, restart and rollback |
| #266 | Immutable candidate URLs and the complete local inventory | Hosting, retention, verified publication and end-to-end downloads |
| #267 | Selected README links, historical manual example and planned package table | Complete wiki and website inventory, tested commands and coordinated publication |
