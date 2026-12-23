# Managed feed sources for v5

Development contract, pending the v5.00.0 IVV acceptance campaign.

Fresh native installations select **No lists** and defer activation. To choose a
source, run `sudo syswarden config` and edit the network module or user
override. In the same `[network.blocklists]` table, set the integer
`selector_version = 2` and a quoted `list_choice`. The master TOML
`schema_version` is 2 for new installations. Historical masters keep their
existing schema during a reviewed module edit.

| `list_choice` | Selection | Source |
| --- | --- | --- |
| `"1"` | Standard Data-Shield | Maintainer-curated IPv4 list, verified through independent mirror quorum and canonical address validation. |
| `"2"` | Custom feeds | Choose one verified HTTPS feed per family and optionally include Standard IPv4. |
| `"3"` | No lists | Selects zero remote threat lists. Existing owned feed state can require reconciliation on activation. |

The Standard mirror set contains GitHub Raw, the jsDelivr CDN, GitLab and
Codeberg. GitHub and jsDelivr share one logical origin. At least two
independent origins must agree on the canonical content. The withdrawn
Bitbucket mirror is no longer queried and has no vote, including when
Custom includes Standard IPv4.

An older snapshot can still be used offline if two remaining independent
origins attested it and the other validation checks pass. Otherwise,
refresh it online before relying on offline operation. SYSwarden recognizes
the exact former source in retained records to preserve replacement size
checks. Do not edit these records. Explicit Custom URLs remain subject to
their own validation.

The following TOML selects Standard Data-Shield.

```toml
[network.blocklists]
selector_version = 2
list_choice = "1"
```

## Custom feeds and SHA-256 verification

Select at least one family. Each HTTPS feed requires exactly one verification
method. The two families can use different methods.

| Family | Feed | Operator pin | Downloaded checksum |
| --- | --- | --- | --- |
| IPv4 | `custom_url` | `custom_hash` | `custom_sha256_sidecar` |
| IPv6 | `custom_url_ipv6` | `custom_hash_ipv6` | `custom_sha256_sidecar_ipv6` |

Keep a trusted pin when you can verify changes independently. Existing pins
continue to work unchanged. A pin authenticates the expected bytes you chose.
A checksum on the feed server only shows that the two responses agree. A
compromised server could replace both. Even a separate HTTPS endpoint does
not sign the list or establish that its entries are safe.

The example below opts into automatic updates for both families. Replace the
example URLs with reviewed sources. IPv4 uses `deny4.txt.sha256` next to the
feed. IPv6 uses an independently configured checksum URL.

```toml
[network.blocklists]
selector_version = 2
list_choice = "2"
custom_url = "https://feeds.example/deny4.txt"
custom_sha256_sidecar = "auto"
custom_url_ipv6 = "https://feeds.example/deny6.txt"
custom_sha256_sidecar_ipv6 = "https://checks.example/deny6.sha256"
```

- In a later override, explicitly clear an inherited pin with `custom_hash = ""`
  or `custom_hash_ipv6 = ""` when switching to a sidecar. To switch back,
  clear the corresponding sidecar and supply the reviewed pin. Both values
  together cause a validation error. Do not opt in while a v4.10.4 reader
  can still run. Migrate with pins first and enable sidecars in v5 TOML.
- Use `"auto"` only for a URL ending in a simple filename without a query.
  The name starts with an ASCII letter or digit and may also contain dots,
  underscores and hyphens. Use an explicit HTTPS URL for a feed with a query.
  Configure any required query separately on each endpoint. The client
  rejects redirects, user information, fragments and ambiguous paths,
  including percent-encoded paths. It does not copy feed cookies or queries.
- Publish one checksum record of at most 4 KiB, with an optional LF or CRLF.
  Use 64 hexadecimal characters, optionally followed by two spaces or a
  space and an asterisk, then the exact feed basename. For example, run
  `sha256sum deny4.txt > deny4.txt.sha256` in the publisher's feed directory.
  Paths, additional lines, comments and mixed manifests are rejected.
  Verification always computes SHA-256 over the feed bytes before parsing,
  sorting and deduplication. No external checksum tool is needed on the host.

Run `sudo syswarden config validate` and `sudo syswarden config preview`.
The preview describes the modes without displaying URLs or digests. Review
`sudo syswarden config activate` and follow the printed approval command.

## Use Standard IPv4 with Custom feeds

The three choices keep their existing numbers. Custom alone remains the
default behavior for choice `"2"`. To **require both** Standard Data-Shield
IPv4 and your own feeds, use the following table in a v5 module. Replace
the example URLs with your reviewed endpoints.

```toml
[network.blocklists]
selector_version = 2
list_choice = "2"
include_standard = true
custom_url = "https://feeds.example/deny4.txt"
custom_sha256_sidecar = "auto"
custom_url_ipv6 = "https://feeds.example/deny6.txt"
custom_sha256_sidecar_ipv6 = "auto"
```

- Keep the selector version, choice and opt-in in the same table. A later
  selector declaration must explicitly renew the opt-in or set
  `include_standard = false`. Use the validation and activation steps above.
  The preview should show Custom and the required Standard IPv4 quorum.
- Either Custom family can be omitted. For Custom IPv6 alone, remove the
  Custom IPv4 URL and verification setting. Clear inherited fields with
  empty strings. Standard still supplies IPv4. For Custom IPv4 alone, no
  IPv6 list is inferred. An opt-in without any Custom source is invalid.
- When migrating, keep historical numbers and pins until v5 has migrated
  the configuration. Validate the migrated Custom selection first. Enable
  combined mode only in modular TOML after retiring older readers. Flat
  configuration cannot express this opt-in. The retired Critical list and
  historical OSINT supplements remain unavailable.

Standard requires at least two independent mirror origins to agree on the
canonical IPv4 list. A CDN alias and its upstream count once. Each source
must pass its own size and replacement checks before the publisher combines
the current entries. Exact duplicate prefixes appear once in the effective
list. For example, if both sources contain one address and Custom withdraws
it, Standard still contributes that address. An independent manual entry or
a broader matching prefix can also continue to block it.

## Changing or disabling a source

To keep only Custom, set `include_standard = false`. To keep only Standard,
select `"1"` and explicitly turn the opt-in off. To stop using both, select
`"3"` and turn the opt-in off. For each change, keep `selector_version = 2`,
review the preview and activate the intended configuration. A change of
source requires a matching verified publication. An old union cannot stand
in for either source, even if its contents happen to match.

The updater rebuilds each list from the accepted inputs. It never subtracts
one input from another. A removed URL or a deleted file on the publisher's
server is a refresh failure, not a request to disable protection. Configure
withdrawal on the host. A firewall update retires only verified, owned
artifacts of deselected families after applying the policy. Manually edited
files or ambiguous ownership can require operator review. On HA systems,
configure and check each peer separately. `ha-sync` exchanges local blocklist
entries. It does not replicate managed snapshots or their source evidence.

## Refresh, consistency and recovery

The hourly job runs `syswarden update-feeds` only after a completed
activation of the approved configuration. It checks each sidecar once before
the downloads and once more after validating all selected feeds. The feed
request has at most three attempts and a 16 MiB response limit. Requests have
a 30-second timeout within the overall refresh deadline. Invalid addresses,
the wrong address family, unsafe prefixes and implausible replacements still
block publication. Separate publishers cannot guarantee a common release
number. Matching checksums across these reads establish observed consistency.

When both families are selected, the updater prepares both snapshots under
one directory lock. One atomic provenance replacement selects both snapshots.
If interrupted, readers use the previous pair or the complete new pair. The
next writer finishes the individual records. Compatibility copies may lag
during recovery. Do not edit them or use them as a recovery source.

Before a combined refresh writes either family, it checks that existing
compatibility files and provenance records belong to SYSwarden. If the
check fails, leave the files in place and review their origin. A matching
filename or identical content does not establish ownership. Preserve any
administrator data separately before retrying with a reviewed configuration.

If a checksum is missing, malformed, mismatched or changes during refresh,
the refresh fails and preserves the previous committed snapshots. Check the
publisher's files and retry `sudo syswarden update-feeds` after they agree.
Never disable verification to bypass a failed update. If activation was
interrupted, finish the reviewed activation first. Offline qualification
requires existing attested snapshots bound to the selected sources and
verification method. It never fetches a sidecar. A previous pin or a
different checksum endpoint cannot authorize a replacement.

For a manual check, run the following commands separately and check the
exit status of the first command even if the previous policy still works.

```sh
sudo syswarden update-feeds
sudo syswarden audit
```

For a combined IPv4 publication, look for `standard-plus-custom` and the
separate Standard and Custom observations. Compare their retrieval times,
accepted counts and verification methods. The aggregate uses the older
retrieval time. After two hours a current observation reports `expired`.
Age is a warning, not a per-address deletion timer. An unavailable source,
lost quorum or failed checksum cannot silently publish a reduced selection.
The update reports failure and may reapply the previous verified data for
the same selection. Investigate the publisher and retry. The audit describes
the committed files. Check the actual firewall separately after any error.

## Existing configurations

The former paid Critical Data-Shield list is retired. A historical choice
`"2"` blocks configuration loading and refresh until the operator explicitly
selects a replacement. Custom feeds also reject the known retired Critical
resource, even when a digest is supplied. Keep the running protection in
place during review. In a modular installation, use the configuration editor to
change the declaring file or publish a later override with both selector
fields together. A later unversioned declaration cannot borrow an earlier
module's version. If the loader reports ambiguity, make the intended choice
explicit in the effective document.

Resolve a retired selection before rebooting an enforcing host. On an
AlmaLinux v5 test installation, changing an approved Custom selection to
the historical Critical value stopped refresh requests. The saved policy
and feed caches survived reboot, but SYSwarden's kernel table did not
return. The independent administrator filter continued to work. A separate
boot with the original Custom selection restored the product table.

After recording your replacement choice, run the three checks below in order.

```sh
sudo syswarden config validate
sudo syswarden config preview
sudo syswarden config activate
```

Review the listed effects and use the exact approval command printed by
the last invocation. With **No lists** explicitly approved on the test
installation, the services and independent filter worked after reboot,
with no product feed or refresh schedule. Check both SYSwarden and your
independent filtering rules when returning your own system to service.

While v4.10.4 is running, its CLI and scheduled jobs still use the old
numbers. They ignore `selector_version`. To replace Critical on that
installation, keep the original numbering. Select `"1"` for Standard, `"3"` for
Custom with its HTTPS and SHA-256 pairs, or `"4"` for No lists. Writing
the v5 value `"2"` for Custom into the live v4 configuration would select
Critical again. Keep the historical encoding while either reader can run.

When using the v5 migrator on a retained copy of a legacy flat file,
set `SYSWARDEN_LIST_SELECTOR_VERSION=2` and set
`SYSWARDEN_LIST_CHOICE` to the intended current value. For example,
`SYSWARDEN_LIST_CHOICE=3` together with this marker explicitly chooses
No lists. An unmarked flat file still uses the old numbering. Run
`sudo syswarden migrate-config --dry-run`, review the result, then migrate
and validate the published TOML before requesting activation.

## Retired supplements and independent sources

The historical `network.blocklists.osint_enabled` TOML field remains readable
for compatibility. Both values leave the former CINS and blocklist.de
supplement inactive. A historical combined snapshot requires a fresh verified
Data-Shield download before Standard can accept it offline. Standard publishes
only IPv4. Provenance and protected publication checks govern reconciliation,
including retirement of stale owned IPv6 feed state.

LAN mode suppresses remote threat feeds. Embedded GeoIP, separately selected
ASN features, administrator-managed address lists and independent BunkerWeb
decisions retain their own configuration.
