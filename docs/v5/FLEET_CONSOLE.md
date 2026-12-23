# Review fleet coverage offline

The [console work package](https://github.com/duggytuxy/syswarden/issues/315)
now has an offline HTML renderer for one selected fleet. This development
component runs in memory. It opens no listener, contacts no agent and ships
no browser credentials. There is no console RPM or installation command yet.

## Navigate the dashboard

Open **Overview** and use **Collapse sidebar** to keep just the icons.
Use Tab and Space to switch modes. Each link keeps its accessible name.
On a narrow screen the controls move above the cards. **Sign-in & identity**
and **Roles & access** display the planned policies without accepting
credentials, changing an account or approving a request.

Each ring partitions the exact eligible population into matched, other,
unknown and stale outcomes. Read the text equivalents next to each ring.
An exclusion is never a sector. A zero or insufficient sample shows no
ring or outcome counts. One inconsistent partition withholds the page.

## Read the panel

The [synthetic test](../../src/core/syswarden-core/contracts/v5/fleet_console_linux_amd64_test.go)
selects the twelve Internal nodes from a population of twenty-four.

| Indicator | Result | Interpretation |
| --- | --- | --- |
| Reporting coverage | 12 of 12, 100.00% | All eligible nodes reported. This says nothing about the other indicators. |
| Verified protection | 9 of 12, 75.00% | One other outcome, one unknown and one stale observation remain in the denominator. |
| Policy conformity | 9 of 10, 90.00% | Two independently excluded nodes do not contribute to this measure. |

Rounding applies to each share independently. The three remaining protection
shares each read 8.33%. Raising the conformity minimum to eleven replaces the
result with `Not available` and withholds its outcome breakdown. A valid
empty selection also has no percentage. A denied read yields no panel at all.

## Authorize a single read

1. Authenticate the caller and resolve current group membership, policy,
   permissions and independent report references outside the renderer.
   Apply scope before selecting All, External, Internal or Needs classification.
   Never let the browser supply its own grant or assessment time.
2. Use the existing [checked projections](FLEET_RATE_PROJECTION.md).
   Pass the selected view, trusted read instant, three reports, current
   `FleetRateGrant` and independently resolved `Access` to `fleetconsole.RenderRates`.
   Both rate and breakdown permissions are required. The exact policy,
   scope, selection and three named reports must match. Grant expiry
   and maximum measurement age are exclusive. A new report cannot refresh an old measurement.
3. Treat returned bytes as private. No stable node, collector or report
   identifier is displayed. The template escapes values and embeds the
   local shield artwork and a hash-bound stylesheet. It uses no script,
   network resource or external font request. Review the data quality,
   eligible population, minimum, exclusions and both timestamps together.
4. Discard output on a scope change. Reauthorize at delivery and never
   reuse this snapshot after revocation. A saved document cannot revoke
   itself. The component grants no export, configuration or response rights.

~~~sh
GOMAXPROCS=2 go test -p=1 -count=1 -race -run '^TestFleet(RatePanel|RatePage|RateSectors|Console)' \
  ./src/core/syswarden-core/contracts/v5 ./src/core/syswarden-core/internal/fleetconsole
~~~

## Login and identity management

The offline panel checks trusted session evidence for one read. Browser
login, account administration, authenticator enrollment and recovery remain
planned. [V5-T04](THREAT_MODEL.md#observation-integration-and-fleet-boundaries)
requires a separate authority for changes. Reject browser-supplied grants.

For [role-based access control (RBAC)](SCOPE_AND_AUTHORITY.md#roles-and-approved-operations),
check the identity profile and the fingerprints of the issuer, subject and
session. Match one effective role and the current policy revision to the
scoped grant. Deny expired or revoked access.

- **Read-only** (`read-only`) may use a password plus a time-based one-time
  password (TOTP) only when policy explicitly permits it.
- **Administrator** (`admin`) and **Supervisor** (`supervisor`) require a
  phishing-resistant step-up within five minutes for a scoped read. Require
  user verification with a WebAuthn passkey or a FIDO2 hardware key such as
  a compatible YubiKey. Legacy OTP mode cannot satisfy this check.
- **Approver** (`approver`) alone cannot open the fleet panel. Review exact
  plans separately. Reject self-approval across roles and sessions.

Test the [session limits](FLEET_WORKLOAD.md#boundaries-to-test) at 15 minutes
idle, eight hours absolute and 60 seconds since the last upstream check.
Background refresh cannot extend idle time.

Prefer enterprise OIDC with authorization code and PKCE S256. Enable
standalone named accounts explicitly in a separate namespace. Never link
by email or fall back on provider failure. Test immediate revocation after
role changes and independently authorized recovery after a lost key. Audit
both without secrets. Require fresh phishing-resistant verification before
restoring privileged access.

## Native installation review proposed for AlmaLinux 10.x and later

The management host is separate from enrolled nodes. Start with one
AlmaLinux 10.x x86_64 VM on existing hardware, systemd and enforcing SELinux.
Record the exact minor release, kernel and service policy. Qualify later
major releases independently. The following steps are review targets.

1. Review synthetic light and dark screens, keyboard operation and error
   states before installation. Pin the official fonts, logo and visual
   regressions. Confirm management DNS, time, TLS trust and a recovery path.
2. Verify a separate signed x86_64 console RPM, provenance, SBOM, digest
   and DNF transaction preview. Install the Go service with local assets
   without enabling it. Check its dedicated non-root identity, private data,
   SELinux labels and unchanged firewall. No Docker, Python application
   or Bash installation script is planned.
3. Configure management-only HTTPS, local storage, named accounts, MFA and
   the four scoped roles. Keep critical approval independent. Test denied
   and empty reads, restart and identity-provider outage before enrollment.
4. Use [separate enrollment](FLEET_ADMISSION_ADR.md) for one test node.
   Check its locally generated key, independent admission and outbound
   mutual TLS. Exercise expiry, revocation and reconnection. Stop the console
   and verify local protection and BunkerWeb operation independently.
5. Exercise backup, restore without replay, upgrade, rollback and separate
   uninstall, remove and purge paths. Preserve node protection and unrelated
   settings across reload and reboot.

The existing [node package inventory](NATIVE_PACKAGE_IDENTITIES.md) does
not include this RPM. Keep fresh [node staging](MINIMAL_NATIVE_INSTALL.md)
inactive. Review the separate delivery contract, browser security, service
isolation, map, reports and [workload limits](FLEET_WORKLOAD.md) before
deployment. A component fixture establishes no measured capacity or release
acceptance.

## Read a historical alert page

The offline [alert reader](../../src/core/syswarden-core/internal/fleetconsole/alerts_linux_amd64.go)
takes one canonical [coverage page](FLEET_COVERAGE.md). The alert document
and the indicator document have distinct permissions. Neither contains the
other page hidden in its markup.

1. Authenticate the collector, its membership and epoch, the signed evidence
   and the authorized event pins before creating the page. Hold a private
   lease over the viewer, session, policy and current selection. Require an
   independently resolved digest, revision, group, scope and selection.
   Reject a superseded revision at the authority, including on reconnect.
2. Call `fleetconsole.RenderAlerts` with the exact bytes and a trusted resolver.
   The role needs explicit rights to the full receipt timeline, grouping
   and source coverage. The same session assurance checks as the indicator
   view apply. Approver alone confers no read access. The lease lasts at most
   90 seconds and can end sooner on page, session or policy expiry.
3. Refresh the decision and clock when the renderer requests them again.
   A changed assignment, expired factor, revoked grant, clock rollback,
   altered page or missing authority withholds the entire document. Discard
   it at expiry or revocation. A static document cannot retract a delivered
   copy. Provide a trusted delivery boundary before enabling a live reader.
4. Compare the [receipt timeline](FLEET_RECEIPT_TIMELINE.md) with the five
   source rows. A stale receipt can have a present rating. A partial rating
   stays qualified. Missing assessments include collector gaps and must
   not be added to them. No source count establishes current protection.

The synthetic page has four receipts in three groups, two selected peers
and one missing assessment. One optional diagnostic was deferred. Even an
empty page retains the collector and source counts. The renderer exposes
neither event keys nor the private grouping identifiers. It provides no
acknowledgement action, export permission or browser sign-in.
