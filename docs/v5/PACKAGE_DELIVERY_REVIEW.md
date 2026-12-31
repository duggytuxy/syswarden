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

## Locate external examples before cutover

Use locally retained, trusted Git repositories and independently
authenticated full commit IDs. Supply one or both surfaces, each once.
The inventory reads committed objects only. It never follows links,
downloads assets, executes commands or publishes content.

```bash
umask 077
python3 -B scripts/ci/v5_package_guidance.py \
  --wiki "${WIKI_REPOSITORY:?}" "${WIKI_COMMIT:?}" \
  --site "${SITE_REPOSITORY:?}" "${SITE_COMMIT:?}" || exit 1
```

Use absolute paths and keep output private. Require zero exit status,
schema `syswarden.external-guidance-inventory.v1` and an inventory
for every requested surface. Check each commit and tree against the
authorized revisions. Any failure withholds the whole report. Do not
remove pages or assets to make an incomplete review succeed.

Each `entry` is the one-based position in recursive Git tree order.
Locate the path privately in the same revision with the following
command. Match both position and `blob`, since several pages can share
the same content. Compare `sha256` with the original file bytes.

```bash
git --no-replace-objects -C "${LOCAL_REPOSITORY:?}" ls-tree --full-tree -r "${REVIEWED_COMMIT:?}" || exit 1
```

Use `lines` to locate literal release references, moving URLs, package
names, verification text, command candidates and visuals. Line numbers
start at one. Multiple matches in one category on the same line produce
one location. The reader includes pages without a match, navigation
files and opaque assets. It uses the [source inventory](SOURCE_REVIEW.md)
limits and stops above one million text lines or 50,000 locations per
surface. Review every page and visual, including generated URLs, templates,
screenshots and media that a literal search can miss.

Record each disposition against the pinned revision, file and line.
Keep historical links within their version scope. Mark any example using
moving downloads, obsolete trust instructions or unsupported installation
paths for correction before cutover. Review the rendered pages and run
the final commands on the supported native matrix. An inventory alone
leaves external guidance and publication checks outstanding.

### Reconcile the private disposition list

Supply **both** external revisions to the inventory command above.
Keep the output private. In each text file, `targets` gives the
one-based line and character column of each recognized literal release
or package URL, plus the SHA-256 of that exact UTF-8 token. Review
each occurrence, including repeated links on a single line. Git LFS
pointers cannot substitute for the underlying files.

Prepare a separate private 0700 directory containing only
`dispositions.json`, a reviewer-owned regular file with mode 0400 or
0600, no links and at most 16 MiB. Use a UTF-8 JSON object with exactly
`schema` set to `syswarden.external-guidance-dispositions.v1`,
`inventory_sha256` from the joint report and a `decisions` array.
The inventory digest covers the complete `inventories` array serialized
as compact JSON with sorted object keys and no trailing newline.
Reject duplicate keys.

Follow inventory order, wiki first. For each file, record a decision for
the whole file, including navigation, visuals and files without markers.
Then visit each distinct line in `lines` or `targets` in ascending order.
Record one decision for the line, followed by one per literal target
on that line in column order. Each decision has exactly these fields.

| Field | Required value |
| --- | --- |
| `surface`, `entry` | `wiki` or `site` and the file's one-based integer position |
| `line`, `column` | Both null for the file, only column null for a line, both integers for a target |
| `action` | `retain`, `historical` for explicitly versioned history or `correct` for unresolved work |
| `version` | Exact tag such as `v4.10.4` for historical guidance, otherwise null |
| `reason` | Private justification in one printable line of 1 to 500 characters |

When a target contains a recognized versioned release or archive path,
`version_sha256` binds any historical decision for it to the literal
tag. Check dynamic and abbreviated targets separately.

Have the reviewer approve the exact file and supply its digest
independently. Rerun the same two-revision command with this option.

```sh
--dispositions "${REVIEW_DIRECTORY:?}" "${DISPOSITIONS_SHA256:?}"
```

Check `dispositions` for counts by action. Treat every `correct` entry
as outstanding and repeat the review after changes. Missing, repeated,
reordered or stale decisions stop the comparison. The check cannot
judge a justification or confirm that a literal token matches its
rendered destination. Review the rendered pages, commands, historical
scope and retained links separately before cutover.

### Compare commands copied from rendered pages

Add `--command-inventory` to the joint inventory to locate simple shell
examples. The optional `command_blocks` list gives the surface, entry,
one-based opening fence line and SHA-256 of the UTF-8 bytes between the
fences, including the final line feed. The original inventory digest
remains unchanged. The reader recognizes backtick and tilde fences
labelled `sh`, `bash`, `shell` or `zsh` in Markdown and MDX files.
Review HTML, templates, nested lists, unlabelled blocks and other formats
separately. Empty examples, blocks over 256 KiB, unclosed fences and
more than 4096 examples stop this additional inventory.

Render both pinned revisions privately. Capture the actual text returned
by each copy control without trimming or changing line endings. Preserve
originals privately. Use a separate comparison directory with the same
permissions and size limits as the disposition review. Include the
identical `dispositions.json` and one new `copies.json` containing these
four fields.

| Field | Required contents |
| --- | --- |
| `schema` | `syswarden.guidance-copies.v1` |
| `inventory_sha256` | Joint wiki and site inventory digest |
| `dispositions_sha256` | Digest of the independently reviewed dispositions |
| `copies` | One object per block in inventory order with `surface`, `entry`, `line` and the copied string in `text` |

Use the joint command with `--dispositions` pointing to this directory
and add `--rendered-commands "${COPIES_SHA256:?}"` with the independently
approved digest. Require a positive `rendered_copies_compared` matching
the number of blocks. A line starting with a dollar sign or number sign
followed by a space or tab raises `possible_prompt` and blocks the copy
comparison. Inspect flagged comments and prompts manually. Preserve
historical material and investigate any difference before retrying.
The reader never runs the examples. Verify rendering, placeholder
instructions, failure handling and execution on the intended native
systems independently. `commands_verified` remains false.

For blocks mentioning `/prod/linux/` or constructing that path with
the supported curl constants, inspect
`package_urls_need_review`. A true value stops the rendered copy check,
even for a byte-for-byte match. The reader permits at most one literal
discovery URL ending in `latest/channel.json` before any immutable
download. All literal package and verification URLs must then use the
same canonical version on the proposed origin. The reader checks exact
names against the [delivery inventory](PACKAGE_ORIGIN_REHEARSAL.md),
including both package identities and the detached Debian signatures.
Treat a root-relative path, template or mixed-version example as a
separate review item. Preserve historical instructions in their original
scope.

Use one standalone discovery transfer or one complete download set,
optionally preceded by discovery. For each set include exactly one
package, the manifest and its signature, checksums, SBOM and, for DEB,
the matching detached signature. The reader uses the same inventory
as the [promotion comparison](PACKAGE_ARCHIVE_RESTORE.md#compare-overlapping-readers).
Missing, repeated or mixed transfers need separate review.

Use the same curl form for literal and variable URLs. Put up to 16 constant
assignments before the first transfer. Use lowercase names starting
with a letter, followed by letters, digits or underscores. Assign each
name exactly once and use it in the block. Values may contain ASCII
letters, digits and `._:/+-`. Inside double quotes, `$name` or `${name}`
may refer to an earlier assignment. The reader never consults the
environment. Use one transfer per line in the form
`curl -fsS -O "$release/$package" || exit 1`.

The same discovery and inventory checks apply to the resulting URLs.
The SHA-256 comparison still covers the original unexpanded text.
Other commands, runtime substitutions, unresolved names and ambiguous
quoting require separate review. Keep each expression and expanded
value within 4096 characters and each expression within 32 references.
The expanded block has the same 256 KiB limit as the original.

This text check cannot link discovery output to a version, verify
that a transfer succeeded or confirm that a script stops
after a failed verification. Review unsupported shell forms and dynamic
origin selection separately.

### Compare rendered downloads with a promotion rehearsal

For #267 use the [sequential reader comparison](PACKAGE_ARCHIVE_RESTORE.md#compare-sequential-downloads-with-the-recorded-interval)
for each documented selection. Independently verify the candidate
revision, discovery digest and request sequences from those reviews.
Keep the same pinned wiki, site, dispositions and rendered command
inputs. For two distinct sequences, append the following single option.

```sh
--promotion-transfers "${CHANNEL_SHA256:?}" "${FIRST_REQUEST_SHA256:?}" "${SECOND_REQUEST_SHA256:?}"
```

Use the reviewed `channel_sha256` followed by one
`reader_request_sha256.after` per distinct sequence from that discovery.
Supply at least one sequence. Every recognized package block, including
one that assembles the origin from constants, must include discovery
first and the full immutable download set. All blocks must select one
version. A different order,
an unexpected selection or a supplied sequence with no matching block
stops comparison. Require `rendered_transfers_compared` equal to the
number of matching blocks, including repeated examples.

Keep historical examples and other command forms under separate review.
The comparison matches expanded URLs to the independently pinned request
order. It cannot prove the commands ran, parsed discovery, authenticated
packages or stopped installation after a verification error.

To check complete coverage for #267, add
`--complete-transfer-matrix "${REVIEWED_VERSION:?}"` once alongside
`--promotion-transfers`. Obtain the canonical version independently.
Across the combined wiki and site copies require at least one reviewed
sequence for each of the full and base DEB, RPM and APK files. Repeated
examples still count toward the number of copies. They cannot fill a
missing package position. Require `complete_transfer_matrix` equal to
the selected version. This review covers rendered download text only.
Exercise verification, installation and recovery on the native matrix
and check the live destinations before publication.

### Compare rendered release links

With both pinned revisions and `--dispositions`, add
`--rendered-links "${LINKS_SHA256:?}"`. Capture each supported link
from the privately rendered page. Keep `links.json` in the disposition
directory with the same permissions and 16 MiB limit. It can coexist
with `copies.json` when comparing rendered commands in the same run.
Obtain the digest independently.

Use a UTF-8 object with `schema` set to `syswarden.guidance-links.v1`,
`inventory_sha256`, `dispositions_sha256` and an array `links`.
For each recognized release or package target immediately following
`](`, `href="` or `href='`, supply one object in inventory order.
Use the original `surface`, `entry`, `line` and `column` plus
`attribute` from the anchor's literal DOM attribute and `destination`
from the browser's resolved URL. Preserve repeated occurrences separately.

This comparison covers simple printable ASCII HTTPS URLs and root-relative
paths up to 4096 characters. Root-relative paths resolve against the wiki
or site origin. Links under `/prod/linux/` must resolve on `syswarden.io`.
Explicit ports, credentials and changed attributes or destinations stop
review. Inspect relative paths, escaped markup, images, templates, example
text and generated links manually. Never change historical evidence to
satisfy the comparison. Require a positive `rendered_links_compared`
matching the reviewed occurrences. The reader follows no links. Check
live availability, redirects, anchors and historical scope independently
before publication.

### Compare active links with all six package examples

For #267 combine `--rendered-links`, `--promotion-transfers` and
`--complete-transfer-matrix` with their inputs above. Add
`--complete-link-matrix` once. Require `complete_link_matrix` equal to
the independently selected version. Use this check when the rendered
pages offer direct package links for all six selections.

Each package needs at least one retained link to its exact promoted
URL across the two surfaces. Repetition cannot replace a missing
variant. Other active download links must match the reviewed transfer
URLs, the discovery directory or the selected immutable directory.
An unresolved correction, a moving package URL or a different release
stops comparison. A historical download needs its own historical
disposition with a matching literal version older than the selection.
For versions before v5 the comparison requires an exact project GitHub
release download URL and filename from that tag's release inventory.
For earlier v5 versions it requires the immutable package directory or
an exact package or verification file from that version. A different
origin, an added query or a filename from another tag stops comparison.
Keep exceptional historical records intact and review them separately.
Filename agreement cannot establish publication or continued availability.
Historical links contribute no current package coverage.

These comparisons read the supplied documents only. Test the actual
browsers, endpoints, verification commands and installation paths
independently before any coordinated publication.

## Remaining acceptance

| Issue | Reviewed here | Outstanding |
| --- | --- | --- |
| #235 | Both identities retain their exact package selection | Native migration, interruption, rollback and removal scenarios |
| #236 | Commit, qualification summary, updater verification and actual files agree | Protected candidate IVV, attestations and signed release acceptance |
| #252 | Reviewed exported controls and payloads, with per-package executable digests | Independent extraction, effective configuration and installed checks after upgrade, restart and rollback |
| #266 | Immutable candidate URLs and the complete local inventory | Hosting, retention, verified publication and end-to-end downloads |
| #267 | Selected README links, historical manual example, planned package table and a tool to locate external examples | Review the actual wiki and site, test commands and coordinate publication |
