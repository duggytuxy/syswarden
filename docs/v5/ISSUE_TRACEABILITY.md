# v5.00.0 issue traceability

The v5.00.0 milestone contained the 36 open issues below on December 2,
2026. PR452 consolidated #422. After PR508, each pull request groups
five issues and records progress and outstanding work separately for each.
Final release IVV is tracked in
[#236](https://github.com/duggytuxy/syswarden/issues/236).

| Issue | Scope | Validation state |
| --- | --- | --- |
| [#220](https://github.com/duggytuxy/syswarden/issues/220) | [V5] Support SHA-256 sidecars for custom IPv4 and IPv6 feeds | [Verification and recovery](FEED_SOURCES.md) covered by component tests, IVV pending |
| [#221](https://github.com/duggytuxy/syswarden/issues/221) | [V5] Adopt single-branch LTS releases and IVV for every release | [Single-chain version checks](PACKAGE_ORIGIN_REHEARSAL.md#remaining-acceptance) tested, acceptance pending |
| [#222](https://github.com/duggytuxy/syswarden/issues/222) | [V5] Product roadmap, funding work packages and LTS release acceptance | Open, acceptance pending |
| [#223](https://github.com/duggytuxy/syswarden/issues/223) | [V5 WP01] Freeze scope, threat model and sovereign operation boundaries | [Optional RHEL extensions retired](SCOPE_AND_AUTHORITY.md#source-repository-boundary), final scope review pending. [Display authority and limits](INTEGRITY_PAGE.md#remaining-acceptance) tested |
| [#224](https://github.com/duggytuxy/syswarden/issues/224) | [V5 WP02] Define shared versioned schemas and authoritative verdicts | [Common comparison frame](INTEGRITY_REVIEW.md#remaining-acceptance) tested and [Shared alert frame](ALERT_INVESTIGATION.md#remaining-acceptance) tested. [Feed manifest](FLEET_FEED_REVIEW.md#remaining-acceptance) tested. [V2 forwarding receipt](FORWARD_OBSERVATION.md#remaining-acceptance) tested. [Fleet triage format](FLEET_TRIAGE.md#remaining-acceptance) tested. [Coverage wire contract](FLEET_COVERAGE.md#remaining-acceptance) tested, acceptance pending. [Private page format](INTEGRITY_PAGE.md#remaining-acceptance) tested |
| [#225](https://github.com/duggytuxy/syswarden/issues/225) | [V5 WP03] Build a bounded durable evidence journal | [Verified window reader](INTEGRITY_REVIEW.md#remaining-acceptance) tested. [Bound journal read](INTEGRITY_PROOF.md#remaining-acceptance) tested. [Response journal binding](RESPONSE_INCIDENT.md#remaining-acceptance) tested. [Interrupted location records](INTEGRITY_LOCATION.md#remaining-acceptance) tested, acceptance pending. [Authorized window replay](INTEGRITY_PAGE.md#remaining-acceptance) tested |
| [#226](https://github.com/duggytuxy/syswarden/issues/226) | [V5 WP04] Establish operator-approved file integrity baselines | [Approval replay](INTEGRITY_REVIEW.md#remaining-acceptance) tested. [Approval substitution checks](INTEGRITY_PROOF.md#remaining-acceptance) tested. [Location checks at approval](INTEGRITY_LOCATION.md#remaining-acceptance) tested, acceptance pending. [Baseline binding after recovery](INTEGRITY_PAGE.md#remaining-acceptance) tested |
| [#227](https://github.com/duggytuxy/syswarden/issues/227) | [V5 WP05] Implement FIM observation and authoritative reconciliation | [Monitor restart comparison](INTEGRITY_REVIEW.md#remaining-acceptance) tested. [Restart change matrix](INTEGRITY_PROOF.md#remaining-acceptance) tested. [Root movement and restart](INTEGRITY_LOCATION.md#remaining-acceptance) tested, acceptance pending. [Retained location gaps](INTEGRITY_PAGE.md#remaining-acceptance) tested |
| [#228](https://github.com/duggytuxy/syswarden/issues/228) | [V5 WP06] Correlate deterministic incidents and causal timelines | [Incident review adapters](INTEGRITY_REVIEW.md#remaining-acceptance) tested and [Selected evaluation replay](ALERT_INVESTIGATION.md#remaining-acceptance) tested. [Shared missing-file explanation](INTEGRITY_PROOF.md#remaining-acceptance) tested. [Incident selection](RESPONSE_INCIDENT.md#remaining-acceptance) tested. [Signed location gap replay](INTEGRITY_LOCATION.md#remaining-acceptance) tested, acceptance pending. [Incident display parity](INTEGRITY_PAGE.md#remaining-acceptance) tested |
| [#229](https://github.com/duggytuxy/syswarden/issues/229) | [V5 WP07] Evaluate optional audit-only eBPF observation | [Independent native coverage](FLEET_COVERAGE.md#remaining-acceptance) tested, acceptance pending |
| [#230](https://github.com/duggytuxy/syswarden/issues/230) | [V5 WP08] Implement approved reversible response transactions | [Lost acknowledgement diagnosis](RESPONSE_INVESTIGATION.md#remaining-acceptance) tested. [Independent preview approval](FLEET_FEED_REVIEW.md#remaining-acceptance) tested. [Interrupted append matrix](RESPONSE_INCIDENT.md#remaining-acceptance) tested, acceptance pending |
| [#231](https://github.com/duggytuxy/syswarden/issues/231) | [V5 WP09] Deliver three typed and signed response playbooks | [Signed playbook replay](RESPONSE_INVESTIGATION.md#remaining-acceptance) tested. [Incident-bound proposals](RESPONSE_INCIDENT.md#remaining-acceptance) tested, acceptance pending |
| [#232](https://github.com/duggytuxy/syswarden/issues/232) | [V5 WP10] Produce signed evidence capsules and offline verification | [Bounded evidence review](RESPONSE_INVESTIGATION.md#remaining-acceptance) tested. [Offline integrity verifier](INTEGRITY_PROOF.md#remaining-acceptance) tested. [Redacted incident history](RESPONSE_INCIDENT.md#remaining-acceptance) tested, acceptance pending. [Separate proof and display authority](INTEGRITY_PAGE.md#remaining-acceptance) tested |
| [#233](https://github.com/duggytuxy/syswarden/issues/233) | [V5 WP11] Establish an authenticated multi-node read plane | [Peer reauthorization](RESPONSE_INVESTIGATION.md#remaining-acceptance) tested. [Paired membership review](FLEET_FEED_REVIEW.md#remaining-acceptance) tested. [Full batch reauthorization](FLEET_TRIAGE.md#remaining-acceptance) tested, acceptance pending |
| [#234](https://github.com/duggytuxy/syswarden/issues/234) | [V5 WP12] Deliver an accessible and responsive multi-node TUI | [Terminal evidence detail](RESPONSE_INVESTIGATION.md#remaining-acceptance) tested and [Alert detail](ALERT_INVESTIGATION.md#remaining-acceptance) tested. [Selected forwarding status](FORWARD_OBSERVATION.md#remaining-acceptance) tested. [Grouped keyboard navigation](FLEET_TRIAGE.md#remaining-acceptance) tested. [Terminal source table](FLEET_COVERAGE.md#remaining-acceptance) tested, acceptance pending. [Keyboard integrity review](INTEGRITY_PAGE.md#remaining-acceptance) tested |
| [#235](https://github.com/duggytuxy/syswarden/issues/235) | [V5 WP13] Prepare reversible migration, release supply chain and operator docs | [RPM ownership boundary](NATIVE_PACKAGE_IDENTITIES.md#planned-package-paths) enforced, migration IVV pending. [Same-identity selection](PACKAGE_DELIVERY_REVIEW.md#remaining-acceptance) tested. [Forward identity selection](PACKAGE_ORIGIN_REHEARSAL.md#remaining-acceptance) tested. [Package identity coverage](PACKAGE_ARCHIVE_REVIEW.md#remaining-acceptance) tested |
| [#236](https://github.com/duggytuxy/syswarden/issues/236) | [V5 WP14] Validate the exact candidate under IVV and publish the signed release | [Unsigned inventory check](NATIVE_PACKAGE_IDENTITIES.md#unsigned-workflow-inventory) added, signed IVV pending. [Signed inventory comparison](PACKAGE_DELIVERY_REVIEW.md#remaining-acceptance) tested. [Source and SBOM binding](PACKAGE_ORIGIN_REHEARSAL.md#remaining-acceptance) tested. [Observed archive regions](PACKAGE_ARCHIVE_REVIEW.md#remaining-acceptance) tested |
| [#237](https://github.com/duggytuxy/syswarden/issues/237) | [V5] Add custom IPv4 and IPv6 feeds alongside Data-Shield | [Combined feeds](FEED_SOURCES.md#use-standard-ipv4-with-custom-feeds), implementation in review, IVV pending |
| [#242](https://github.com/duggytuxy/syswarden/issues/242) | [V5 WP15] Expand attack detection and blocking coverage with PayloadsAllTheThings | Open, acceptance pending |
| [#252](https://github.com/duggytuxy/syswarden/issues/252) | [V5 WP16] Retire external abuse reporting and reputation links | [Migration and inventory](REPORTING_RETIREMENT.md), native IVV pending. [Exported payload review](PACKAGE_DELIVERY_REVIEW.md#remaining-acceptance) tested. [Control and data comparison](PACKAGE_ARCHIVE_REVIEW.md#remaining-acceptance) tested |
| [#255](https://github.com/duggytuxy/syswarden/issues/255) | [V5 WP17] Redesign real-time L2-L7 alerts and align them with the new TUI | [Local source and address filters](ALERT_INVESTIGATION.md#remaining-acceptance) tested. [Independent forwarding counter](FORWARD_OBSERVATION.md#remaining-acceptance) tested. [Standalone fleet reader](FLEET_TRIAGE.md#remaining-acceptance) tested. [Standalone coverage view](FLEET_COVERAGE.md#remaining-acceptance) tested, acceptance pending. [Standalone integrity display](INTEGRITY_PAGE.md#remaining-acceptance) tested |
| [#264](https://github.com/duggytuxy/syswarden/issues/264) | [V5] Qualify and adopt Go 1.27.x (initial evaluation: 1.27.1) | Open, acceptance pending |
| [#265](https://github.com/duggytuxy/syswarden/issues/265) | [V5] Qualify hardened Debian 13 | Open, acceptance pending |
| [#266](https://github.com/duggytuxy/syswarden/issues/266) | [V5] Distribute verified Linux packages from syswarden.io | [Offline package URL preview](NATIVE_PACKAGE_IDENTITIES.md#planned-package-paths) added, repository deployment pending. [Local delivery preview](PACKAGE_DELIVERY_REVIEW.md#remaining-acceptance) tested. [Mirror restoration](PACKAGE_ORIGIN_REHEARSAL.md#remaining-acceptance) tested. [Six local archives](PACKAGE_ARCHIVE_REVIEW.md#remaining-acceptance) tested |
| [#267](https://github.com/duggytuxy/syswarden/issues/267) | [V5] Align README and wiki with the official package repository | [Package table](NATIVE_PACKAGE_IDENTITIES.md#planned-package-paths) checked, public documentation validation pending. [Offline guidance checks](PACKAGE_DELIVERY_REVIEW.md#remaining-acceptance) tested. [Offline origin procedure](PACKAGE_ORIGIN_REHEARSAL.md#remaining-acceptance) tested. [Offline member check](PACKAGE_ARCHIVE_REVIEW.md#remaining-acceptance) tested |
| [#315](https://github.com/duggytuxy/syswarden/issues/315) | [V5 WP18] Deliver a secure lightweight internal fleet dashboard | [Reauthorized fleet review](ALERT_INVESTIGATION.md#remaining-acceptance) tested. [Scoped feed status](FLEET_FEED_REVIEW.md#remaining-acceptance) tested. [Forwarding disclosure](FORWARD_OBSERVATION.md#remaining-acceptance) tested. [Fleet reporting gaps](FLEET_TRIAGE.md#remaining-acceptance) tested. [Authorized coverage totals](FLEET_COVERAGE.md#remaining-acceptance) tested, acceptance pending |
| [#337](https://github.com/duggytuxy/syswarden/issues/337) | [V5 WP19] Verify resistance to unprivileged local tampering | [Directory substitution controls](INTEGRITY_LOCATION.md#remaining-acceptance) tested, acceptance pending. [Display descriptor custody](INTEGRITY_PAGE.md#remaining-acceptance) tested |
| [#376](https://github.com/duggytuxy/syswarden/issues/376) | Fix : preserve firewalld and container interoperability in v5.00.0 | Open, acceptance pending |
| [#384](https://github.com/duggytuxy/syswarden/issues/384) | Fix : attest bounded LXC service compatibility in v5.00.0 | Open, acceptance pending |
| [#390](https://github.com/duggytuxy/syswarden/issues/390) | [BUG] WAF log bridge failed: owner UID 999 does not match expected UID 0 | Open, acceptance pending |
| [#391](https://github.com/duggytuxy/syswarden/issues/391) | [BUG] add logrotate for files in /var/log/syswarden/ | Open, acceptance pending |
| [#422](https://github.com/duggytuxy/syswarden/issues/422) | [V5 WP21] Stage inactive native installation with explicit TOML activation | Open, acceptance pending |
| [#451](https://github.com/duggytuxy/syswarden/issues/451) | [V5] Bind firewall enforcement health to fresh runtime evidence and safe recovery | [Forwarding observation](FORWARD_OBSERVATION.md#remaining-acceptance) tested, acceptance pending |
| [#453](https://github.com/duggytuxy/syswarden/issues/453) | Feature: optional MaxMind country provider for GeoIP allow and block policies | Open, acceptance pending |
| [#454](https://github.com/duggytuxy/syswarden/issues/454) | Feature: optional ANSSI-informed hybrid post-quantum SSH policy | Open, acceptance pending |
| [#455](https://github.com/duggytuxy/syswarden/issues/455) | [V5] Centralize optional feed downloads and verified fleet distribution | [Offline feed verification](FLEET_FEED_REVIEW.md#remaining-acceptance) tested, acceptance pending |

## Contributing SSH pull requests

Issue #422 also depends on the earlier SSH development chain below. These are
merged pull requests, not additional issues in the milestone. Their component
work does not establish integrated migration, removal or v5.00.0 acceptance.

| Pull request | Contribution | Merge date (UTC) |
| --- | --- | --- |
| [#410](https://github.com/duggytuxy/syswarden/pull/410) | Refactor : prepare dedicated v5 SSH hardening policies | 2026-10-19 |
| [#411](https://github.com/duggytuxy/syswarden/pull/411) | Refactor : attest v5 SSH configuration inventories | 2026-10-19 |
| [#412](https://github.com/duggytuxy/syswarden/pull/412) | Refactor : preserve v5 SSH vendor policy aliases | 2026-10-19 |
| [#413](https://github.com/duggytuxy/syswarden/pull/413) | Refactor : plan reviewed v5 SSH migrations | 2026-10-19 |
| [#414](https://github.com/duggytuxy/syswarden/pull/414) | Refactor : verify v5 SSH candidates with the installed daemon | 2026-10-19 |
| [#415](https://github.com/duggytuxy/syswarden/pull/415) | Refactor : prepare durable v5 SSH transaction records | 2026-10-19 |
| [#416](https://github.com/duggytuxy/syswarden/pull/416) | Refactor : provision independently owned v5 SSH state | 2026-10-19 |
| [#417](https://github.com/duggytuxy/syswarden/pull/417) | Refactor : recover interrupted v5 SSH state safely | 2026-10-20 |
| [#418](https://github.com/duggytuxy/syswarden/pull/418) | Refactor : refresh v5 Plumber control coverage | 2026-10-20 |
| [#419](https://github.com/duggytuxy/syswarden/pull/419) | Refactor : verify intermediate v5 SSH publication states | 2026-10-20 |
| [#420](https://github.com/duggytuxy/syswarden/pull/420) | Refactor : publish v5 SSH configurations with recovery evidence | 2026-10-20 |
| [#421](https://github.com/duggytuxy/syswarden/pull/421) | Refactor : recover v5 SSH configuration rollback | 2026-10-20 |

The following merged changes extend that SSH work through the base of PR452.

| Pull requests | Contribution used by #422 |
| --- | --- |
| [#423](https://github.com/duggytuxy/syswarden/pull/423), [#424](https://github.com/duggytuxy/syswarden/pull/424), [#425](https://github.com/duggytuxy/syswarden/pull/425) | Compose configuration transactions, observe the port separately and bind publication to the explicit TOML selection. |
| [#429](https://github.com/duggytuxy/syswarden/pull/429), [#430](https://github.com/duggytuxy/syswarden/pull/430), [#431](https://github.com/duggytuxy/syswarden/pull/431), [#432](https://github.com/duggytuxy/syswarden/pull/432) | Recover unpublished preparations, retire aborted or restored journals and verify owned publication. |
| [#433](https://github.com/duggytuxy/syswarden/pull/433), [#435](https://github.com/duggytuxy/syswarden/pull/435), [#436](https://github.com/duggytuxy/syswarden/pull/436), [#437](https://github.com/duggytuxy/syswarden/pull/437), [#438](https://github.com/duggytuxy/syswarden/pull/438) | Observe service and process identities, compare listening and configured endpoints, and establish ownership. |
| [#439](https://github.com/duggytuxy/syswarden/pull/439), [#440](https://github.com/duggytuxy/syswarden/pull/440), [#441](https://github.com/duggytuxy/syswarden/pull/441), [#442](https://github.com/duggytuxy/syswarden/pull/442), [#443](https://github.com/duggytuxy/syswarden/pull/443), [#444](https://github.com/duggytuxy/syswarden/pull/444) | Verify startup selection, retain the activation target, observe listener replacement and assess interrupted activation. |
| [#445](https://github.com/duggytuxy/syswarden/pull/445), [#446](https://github.com/duggytuxy/syswarden/pull/446), [#447](https://github.com/duggytuxy/syswarden/pull/447), [#448](https://github.com/duggytuxy/syswarden/pull/448), [#449](https://github.com/duggytuxy/syswarden/pull/449), [#450](https://github.com/duggytuxy/syswarden/pull/450) | Verify isolated reload and fresh access, bind signed controller observations and retain the one-time access evidence. |

The following changes landed on `main` after the SSH series and are included in
PR452's base integration. Package and workflow review also covers these inputs.

| Pull requests | Contribution |
| --- | --- |
| [#464](https://github.com/duggytuxy/syswarden/pull/464), [#472](https://github.com/duggytuxy/syswarden/pull/472), [#476](https://github.com/duggytuxy/syswarden/pull/476) | Dependency and action updates, including the Go compiler used to build the candidate. |
| [#477](https://github.com/duggytuxy/syswarden/pull/477) | File-origin tests for unsafe snapshot directories. |
| [#482](https://github.com/duggytuxy/syswarden/pull/482), [#483](https://github.com/duggytuxy/syswarden/pull/483), [#484](https://github.com/duggytuxy/syswarden/pull/484) | Scorecard publishing, SARIF upload and pinned CI actions. |

Before publication, compare this index with the final merged changes and the
protected IVV record. Record additional contributing issues and the disposition
of deferred scope.
