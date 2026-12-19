# Review two Debian maintenance decisions offline

Use the [Debian comparison](DEBIAN_MIGRATION_REVIEW.md) with an independent
reviewer when one attempt was interrupted and a later attempt repeated the
upgrade. The first approval ends after the first restore. A repeat requires
a new decision that identifies the observed restore. A reviewer can attest
to the retained decisions but cannot issue either decision through this tool.

## Assemble the private copy

Prepare the [43 original files](DEBIAN_MIGRATION_REVIEW.md#keep-the-evidence-together)
and the approved mirror, support directory and candidate repository. Preserve
original evidence outside the checkout. Use a separate mode 0700 directory
with 47 single-link files owned by the reviewer, each mode 0400 or 0600.
Keep the original v1 campaign intact. A new v2 campaign uses the same fields
with `schema` set to `syswarden.migration-review.v2` and an additional
`repeat_approval_sha256`. Keep its digest under separate custody.

| Additional file | Verification |
| --- | --- |
| `repeat-approval.bin` | Exact second decision, bound to the restored stage |
| `review-seal.json` | Canonical review document, at most 1,024 bytes |
| `review-seal.sig` | Detached 64-byte Ed25519 signature |
| `reviewer.der` | 44-byte Ed25519 SubjectPublicKeyInfo matching an independently trusted SHA-256 pin |

Compare the full original DEB against the
[public release record](../releases/v4.10.4/PUBLIC_RELEASE_VERIFICATION.json).
It must be 17,015,594 bytes with SHA-256
`228c19d73a9191fc01942c741eb6d6bfb1a90381d096f2fb6d18af8988777cdf`.
Only that archive gets the historical shared-directory and fourth-hook
exceptions. Neither exception establishes ownership of a shared directory.
The full candidate must identify `syswarden` version `5.00.0` for `amd64`,
with the catalog, three executables and the three expected control hooks.
Keep independent native signature verification and installed behavior checks.

Plain UTF-8 logs and configuration exports may contain tabs and LF or CRLF
line breaks. Preserve rejected bytes for review. The lexical screen includes
common escaped spellings of retired reporting settings. It cannot infer
network behavior or interpret arbitrary nested encodings.

## Check the decisions and seal

Both `approval.bin` and `repeat-approval.bin` contain UTF-8 JSON. Hash the
exact original bytes. The first hash goes in `history.approval_sha256`.
Use the following fields and no additional fields.

| Field | Required value |
| --- | --- |
| `schema`, `profile` | `syswarden.deb-maintenance-review.v1`, `DEB-13` |
| `host_sha256`, `baseline_sha256`, `source_sha256`, `package_sha256`, `backup_sha256` | Same machine, baseline, original DEB, selected DEB and backup throughout |
| `maintenance_authorized`, `reboot_authorized`, `restore_authorized` | Boolean true for all three |
| `approved_unix_ms`, `expires_unix_ms` | Integer Unix milliseconds with exclusive expiry |
| `scope` | First `interruption-and-recovery`, then `repeat-after-restore` |
| `restored_sha256` | Second decision only, the first restored observation's evidence digest |

The first start must equal the history approval time and cover the
interrupted attempt through the observed restore. The repeat starts at or
after the first expiry and strictly before the repeat observation window.
It must cover the final restore. Compare each decision with its original
operator authorization independently. The signature authenticates the
reviewer's comparison. The two decision files are records of consent.

Check the [seal format](../../scripts/ci/v5_migration_seal.py) and
[synthetic example](../../scripts/ci/v5_migration_seal_test.py). The Ed25519
message contains the ASCII domain `syswarden.migration-review-seal.v1`,
one zero byte and the exact canonical JSON. The seal binds the campaign,
binding, channel, commit, reviewer key and final observation. Review must
follow the last observation while the channel is current. The seal is valid
for at most 24 hours. Both channel and seal must remain current through the
last read. Obtain the current reviewer pin, revocations and trusted time
independently. Never use an updater key or derive trust from the supplied DER.

## Verify the first observation

Use the [trusted input setup](DEBIAN_MIGRATION_REVIEW.md#decide-whether-the-inputs-are-trustworthy)
and an approved reviewer pin. Pass one `--revoked-key-sha256` per revoked pin
from the current independent list. The example assumes an empty list.

```bash
python3 -B scripts/ci/v5_migration_review.py \
  --repository "${CANDIDATE_REPO:?}" --directory "${PRIVATE_SNAPSHOT:?}" \
  --support "${REVIEW_SUPPORT:?}" --origin "${MIRROR:?}" \
  --evidence "${MIGRATION_RECORDS:?}" --evidence-sha256 "${EVIDENCE_SHA256:?}" \
  --commit "${SOURCE_COMMIT:?}" --binding-sha256 "${BINDING_SHA256:?}" \
  --channel-sha256 "${CHANNEL_SHA256:?}" --first \
  --trusted-key-sha256 "${REVIEWER_KEY_SHA256:?}"
```

For later observations replace `--first` with `--previous` and the absolute
checkpoint directory plus `--previous-sha256` and its trusted digest.
Recover a missing checkpoint before retrying. Renewed channels require a
new seal. A failure produces no report. Retain the originals and investigate.

Require `syswarden.migration-comparison.v2`, `review_signature_verified`
set to true and `reviewed_approvals` equal to 2. Compare the returned
commit and digests with independent pins. The v1 reader remains available
for historical comparison without reviewer trust. It cannot satisfy a v2
request. Neither result authorizes a host change or publication.

## Reproduce the component checks

```bash
GOMAXPROCS=2 python3 -B -m unittest scripts/ci/{v5_deb_identity,v5_migration_review,v5_rpm_review,retired_reporting_inventory}_test.py
GOMAXPROCS=2 go test -p=1 -count=1 -race ./src/core/syswarden-core/response ./src/core/syswarden-cli/pkg/firewall
```

The [firewalld checks](FIREWALL_ZONE_RECHECK.md) and
[live inventory checks](ENFORCEMENT_HEALTH.md#local-runtime-claims)
have independent acceptance criteria. A retained migration snapshot cannot
establish present packet filtering.

## Remaining acceptance

| Issue | Component result | Outstanding work |
| --- | --- | --- |
| #221 | The full DEB comparison pins the published v4.10.4 archive and one upgrade lineage. | Confirm continuity of the LTS line on the published release and run release IVV. |
| #222 | The report distinguishes a verified comparison, an interruption and the two operator decisions. | Review funding, outstanding work packages and milestone acceptance separately. |
| #223 | An independent reviewer key must differ from every updater root. The reader grants no runtime authority. | Review deployment boundaries, custody, recovery and the complete threat model. |
| #224 | Versioned campaign and result schemas prevent silent fallback to an unsigned review. | Test other producers and consumers against the original records. |
| #230 | Separate maintenance decisions cover recovery and repeat. Ordinary response review rejects changed inputs. | Exercise real operator decisions, interruption, rollback and safe retries on installed systems. |
| #232 | An Ed25519 seal binds the campaign to its channel. Response review checks the capsule and trust data again. | Qualify independent capsule production, key rotation and verifier distribution. |
| #235 | The DEB reader checks the original four hooks and candidate three-hook profile separately. | Execute native upgrades, recovery, both restores and all removal paths. |
| #236 | The reviewed commit, six archives and three embedded build records must agree. | Complete the selected IVV matrix, protected acceptance and public asset verification. |
| #252 | The reader screens eight logs and four configuration exports for malformed text and escaped markers. | Check installed migration, runtime, network and removal behavior. |
| #264 | The approved source, headers and binaries must agree on one Go patch. Evaluation builds stay separate. | Compare eligible toolchains across the full performance, compatibility, security and native matrix before adoption. |
| #266 | Review time must fall inside the discovery interval. Renewal requires the independent prior checkpoint. | Test the public origin, continuity, availability and recovery at cutover. |
| #267 | The guide separates private candidate verification from public download instructions. | Update canonical guidance, wiki and stable references after verified publication. |
| #337 | Both readers check privately owned single-link records through one directory descriptor and recheck all entries. | Exercise local interference across deployed systems, mounts and restarts. |
| #376 | The CLI rechecks every interface in the selected firewalld zone through reconciliation. | Verify native container traffic, reload, reboot and preservation of administrator policy. |
| #451 | Failed inventory reads degrade diagnostics. Live collection rejects stale, late and expired claims. | Verify real packet outcomes, independent services, authorized repair and post-reboot behavior. |
