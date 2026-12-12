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
| `"2"` | Custom feeds | Choose an HTTPS feed and a SHA-256 pin or sidecar for IPv4, IPv6, or both. |
| `"3"` | No lists | Selects zero remote threat lists. Existing owned feed state can require reconciliation on activation. |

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

## Refresh, consistency and recovery

The scheduled job runs `syswarden update-feeds` only after a completed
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

If a checksum is missing, malformed, mismatched or changes during refresh,
the refresh fails and preserves the previous committed snapshots. Check the
publisher's files and retry `sudo syswarden update-feeds` after they agree.
Never disable verification to bypass a failed update. If activation was
interrupted, finish the reviewed activation first. Offline qualification
requires existing attested snapshots bound to the selected sources and
verification method. It never fetches a sidecar. A previous pin or a
different checksum endpoint cannot authorize a replacement.

Standard and Custom remain separate selections. Selecting a different family
or No lists retires only verified, owned feed data after the firewall policy
is applied. Locally modified files require review.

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
