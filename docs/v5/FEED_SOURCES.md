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
| `"2"` | Custom feeds | Supply an HTTPS URL and its expected SHA-256 digest for IPv4, IPv6, or both. |
| `"3"` | No lists | Selects zero remote threat lists. Existing owned feed state can require reconciliation on activation. |

The following TOML selects Standard Data-Shield.

```toml
[network.blocklists]
selector_version = 2
list_choice = "1"
```

For Custom feeds, use `custom_url` and `custom_hash` for IPv4, or
`custom_url_ipv6` and `custom_hash_ipv6` for IPv6. At least one complete pair
is required. Review the expected digest before each content change.
`sudo syswarden config preview` shows the effective choice and its effects
without printing feed endpoints or digests. Review the separate activation
plan before applying the change.

The scheduled job runs `syswarden update-feeds`. It checks that the current
approved TOML has a completed activation record before downloading or applying
feed data. If activation was interrupted, inspect its result and finish the
reviewed activation before attempting a refresh.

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
