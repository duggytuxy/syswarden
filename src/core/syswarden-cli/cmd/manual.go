package cmd

import (
	"fmt"
	"syswarden-cli/pkg/platformpaths"

	"github.com/spf13/cobra"
)

const (
	ansiCyan                       = "\033[1;36m"
	ansiGreen                      = "\033[1;32m"
	ansiYellow                     = "\033[1;33m"
	ansiRed                        = "\033[1;31m"
	ansiWhite                      = "\033[1;37m"
	ansiReset                      = "\033[0m"
	haAuthenticationManualContract = "All HA routes require the bearer token. Enabling HA requires a non-empty bearer token at configuration validation; a rejected reload leaves the previous valid configuration active."
)

var manualCmd = &cobra.Command{
	Use:   "manual",
	Short: "Display the built-in operator reference",
	Long:  "Displays the current product-command inventory, configuration layout, exposed ports, and lifecycle warnings. Cobra help and completion utilities remain available through --help.",
	Run: func(cmd *cobra.Command, args []string) {
		fmt.Printf("%s================================================================================%s\n", ansiCyan, ansiReset)
		fmt.Printf("%s                       SYSwarden OPERATOR REFERENCE                            %s\n", ansiCyan, ansiReset)
		fmt.Printf("%s================================================================================%s\n\n", ansiCyan, ansiReset)

		fmt.Printf("%s--- 1. CLI COMMANDS REFERENCE ---%s\n", ansiYellow, ansiReset)
		fmt.Printf("  %salerts%s             : Displays kernel and WAAP events in an alert dashboard.\n", ansiGreen, ansiReset)
		fmt.Printf("  %sallow-ssh%s           : Adds an address to the SSH exception registry; verify the resulting kernel rule.\n", ansiGreen, ansiReset)
		fmt.Printf("  %saudit%s               : Runs a local operational diagnostic; it is not a compliance certification.\n", ansiGreen, ansiReset)
		fmt.Printf("  %sblock%s               : Adds one or more addresses or CIDRs to the persistent blocklist.\n", ansiGreen, ansiReset)
		fmt.Printf("  %scheck%s               : Inspects the recorded firewall state for one address.\n", ansiGreen, ansiReset)
		fmt.Printf("  %sconfig%s              : Reviews and publishes TOML edits; preview, validate, migrate and recover-edit do not activate host policy.\n", ansiGreen, ansiReset)
		fmt.Printf("  %sconfig-get%s          : Reads one key from the merged modular configuration.\n", ansiGreen, ansiReset)
		fmt.Printf("  %sha-fence%s            : Administers the root-only native-sync migration fence.\n", ansiGreen, ansiReset)
		fmt.Printf("  %sha-sync%s             : Pushes missing local blocklist entries to each configured peer.\n", ansiGreen, ansiReset)
		fmt.Printf("  %sinstall%s             : Fresh native hooks stage inactive TOML. Explicit installation can apply dependencies, firewall, integrations, services and scheduling; SSH/CIS/OS hardening stays separate.\n", ansiGreen, ansiReset)
		fmt.Printf("  %slist%s                : Displays manual IP registries and active HA bans with provenance and expiry.\n", ansiGreen, ansiReset)
		fmt.Printf("  %smanual%s              : Displays this operator reference.\n", ansiGreen, ansiReset)
		fmt.Printf("  %smigrate-config%s      : Compatibility alias for transactional modular migration.\n", ansiGreen, ansiReset)
		fmt.Printf("  %sprepare-apk-removal%s : Assesses signed inactive APK preparation; approved apply fences images, holds the first native hook, restores modes and aborts without package erasure.\n", ansiGreen, ansiReset)
		fmt.Printf("  %srecover-removal%s     : Inspects bounded historical removal recovery; apply only an exact reviewed plan.\n", ansiGreen, ansiReset)
		fmt.Printf("  %srecover-wireguard%s   : Dry-runs exact historical WireGuard recovery; mutation requires the reviewed plan SHA-256.\n", ansiGreen, ansiReset)
		fmt.Printf("  %sreload%s              : Reapplies policy, repairs cron jobs and normally restarts the core.\n", ansiGreen, ansiReset)
		fmt.Printf("  %srepair%s              : Reviews an exact DEB reinstall from a completed signed update; apply and no-replay recovery require separate reviewed digests.\n", ansiGreen, ansiReset)
		fmt.Printf("  %srevoke-ssh%s          : Removes an address from the SSH exception registry.\n", ansiGreen, ansiReset)
		fmt.Printf("  %sssh-policy%s          : Plans and verifies SSH policy; explicit activate/restore-accepted commands require exact qualified systemd/OpenSSH builds, administrator approval and fresh independent authenticated access.\n", ansiGreen, ansiReset)
		fmt.Printf("  %stui%s                 : Launches the local terminal dashboard; it opens no network listener.\n", ansiGreen, ansiReset)
		fmt.Printf("  %sunblock%s             : Removes one or more addresses or CIDRs from the blocklist.\n", ansiGreen, ansiReset)
		fmt.Printf("  %sruntime-unblock%s     : Removes local runtime claims through the authenticated core; persistent and independent HA claims remain.\n", ansiGreen, ansiReset)
		fmt.Printf("  %suninstall%s           : Removes standalone SYSwarden state; native packages require their package manager.\n", ansiGreen, ansiReset)
		fmt.Printf("  %sunwhitelist%s         : Removes one or more addresses or CIDRs from the whitelist.\n", ansiGreen, ansiReset)
		fmt.Printf("  %supdate%s              : Installs an update only after signed-manifest and package verification.\n", ansiGreen, ansiReset)
		fmt.Printf("  %supdate-feeds%s        : Refreshes remote feeds, validates embedded GeoIP data and reapplies firewall policy.\n", ansiGreen, ansiReset)
		fmt.Printf("  %sverify-deb%s          : Verifies a sealed Debian archive descriptor against its signed release bundle and prints its identity as JSON. Installation requires separate package-manager authorization.\n", ansiGreen, ansiReset)
		fmt.Printf("  %swhitelist%s           : Adds canonical addresses or CIDRs, optionally scoped by --port to one TCP service.\n", ansiGreen, ansiReset)
		fmt.Printf("  %swhitelist-infra%s     : Detects and adds local infrastructure addresses.\n\n", ansiGreen, ansiReset)

		fmt.Printf("%s--- 2. GLOBAL FLAGS ---%s\n", ansiYellow, ansiReset)
		fmt.Printf("  %s--config <path>%s : Overrides the legacy flat file path. The default is %s.\n", ansiGreen, ansiReset, platformpaths.LegacyConfig)
		fmt.Printf("  %s--help%s          : Displays Cobra help for the selected command.\n\n", ansiGreen, ansiReset)

		fmt.Printf("%s--- 3. MODULAR CONFIGURATION (TOML) ---%s\n", ansiYellow, ansiReset)
		fmt.Printf("Master file: /etc/syswarden/config/config.toml\n")
		fmt.Printf("Modules: /etc/syswarden/config/modules/00-core.toml through 99-user.toml\n")
		fmt.Printf("Later filenames have higher precedence. Back up the complete directory before editing.\n")
		fmt.Println("New modular configurations use schema_version = 2. Schema 1 and an absent schema_version identify historical input.")
		fmt.Printf("syswarden config validate --path /etc/syswarden/config is read-only and reports unknown and deprecated keys.\n")
		fmt.Printf("syswarden config activate reviews the live activation plan; repeat with its exact --approve-plan digest only after review.\n")
		fmt.Printf("New reload policy also requires --approve-plan. --no-restart only consumes existing approval and cannot create it.\n")
		fmt.Printf("syswarden config migrate --dry-run performs zero source or destination writes.\n")
		fmt.Printf("syswarden config migrate --retire-reporting --dry-run reviews retired settings. Remove --dry-run to clean installed TOML without activation.\n")
		fmt.Printf("syswarden migrate-config remains the compatibility alias for flat-file conversion.\n")
		fmt.Printf("The CLI validator and core loader share the choice/URL/hash, Wazuh, interval, SHA-256 prefix and HA-peer validation matrix.\n\n")

		fmt.Printf("%s[core]%s firewall_backend, hardening_enabled, cis_l2_hardening, secure_wipe_conf, ssh_port\n", ansiCyan, ansiReset)
		fmt.Printf("firewall_backend accepts keep, nftables or iptables; keep is the default and performs no operator-managed firewall service transition.\n")
		fmt.Printf("keep refuses policy mutation while an iptables-services or netfilter-persistent service is active or enabled.\n")
		fmt.Printf("Operational mutation requires an active, unambiguous supported service manager; offline package hooks defer install and reload.\n")
		fmt.Printf("nftables requires an active and enabled nftables service and refuses active or enabled firewalld, UFW, iptables-services or netfilter-persistent frontends.\n")
		fmt.Printf("iptables is parseable but refused by operational policy mutation paths.\n")
		fmt.Printf("SYSwarden commits authoritative nftables policy and may reconcile one already active firewalld or UFW compatibility frontend.\n")
		fmt.Printf("WireGuard requires the explicit nftables backend and is not opened through the firewalld or UFW compatibility path.\n")
		fmt.Printf("%s[network]%s whitelist_infra, lan_subnets, whitelist_ips, interfaces\n", ansiCyan, ansiReset)
		fmt.Printf("%s[network.geo]%s enabled, blocked_countries, allowed_countries\n", ansiCyan, ansiReset)
		fmt.Printf("%s[network.asn]%s enabled, blocked_asns, allowed_asns\n", ansiCyan, ansiReset)
		fmt.Println(threatListSelectionHelp)
		fmt.Println("A sidecar checks byte integrity, not publisher identity. Prefer a trusted pin when available.")
		fmt.Println("Custom feeds require custom_url and exactly one of custom_hash (pin) or custom_sha256_sidecar (auto or HTTPS URL). Append _ipv6 to each key for IPv6.")
		fmt.Println("To add Standard Data-Shield IPv4 to Custom feeds, set selector_version = 2, list_choice = \"2\" and include_standard = true in the same [network.blocklists] table.")
		fmt.Println("Combined updates require mirror quorum and verification of every custom feed. LAN mode suppresses remote downloads and scheduled refresh.")
		fmt.Printf("%s[network.saas]%s allow_monitors (official key; default false)\n", ansiCyan, ansiReset)
		fmt.Printf("%s[network.wireguard]%s enabled, port, subnet\n", ansiCyan, ansiReset)
		fmt.Printf("%s[security]%s honeyports; %s[security.l2]%s enable_l2, arp_protect, lan_mode\n", ansiCyan, ansiReset, ansiCyan, ansiReset)
		fmt.Printf("%s[waap]%s enforcement_mode, bruteforce_logs, bruteforce_threshold, bruteforce_window_seconds, modsec_logs\n", ansiCyan, ansiReset)
		fmt.Printf("%s[integrations.ha]%s enabled, peer_ips, peer_port, token\n", ansiCyan, ansiReset)
		fmt.Printf("%s[integrations.bunkerweb]%s enabled (default false; requires authenticated HA)\n", ansiCyan, ansiReset)
		fmt.Printf("%s[integrations.siem]%s enabled, ip, port, protocol, tls_ca\n", ansiCyan, ansiReset)
		fmt.Printf("%s[integrations.webhooks]%s enabled, discord_url, teams_url, slack_url\n", ansiCyan, ansiReset)
		fmt.Printf("%s[user]%s profile_name and operator-defined overrides\n\n", ansiCyan, ansiReset)

		fmt.Printf("%s--- 4. NETWORK EXPOSURE AND HA ---%s\n", ansiYellow, ansiReset)
		fmt.Printf("  Native TUI: no listening port.\n")
		fmt.Printf("  HA API: configurable TCP port, default 62026, persistent self-signed TLS 1.3 identity.\n")
		fmt.Printf("  HA identity: /var/lib/syswarden/ha/server.crt and /var/lib/syswarden/ha/server.key. Never copy server.key to a client.\n")
		fmt.Printf("  HA certificate lifetime: one year; replace the identity before expiry and redistribute only server.crt.\n")
		fmt.Printf("  TUI and ha-sync trust: /etc/syswarden/ha-ca.pem when present, otherwise system roots. Restart clients after trust changes.\n")
		fmt.Printf("  An explicit HA CA bundle is exclusive and must contain only valid CERTIFICATE blocks; malformed input fails closed.\n")
		fmt.Printf("  Transfer server.crt through a trusted out-of-band channel and verify its fingerprint before trusting it.\n")
		fmt.Printf("  %s\n", haAuthenticationManualContract)
		fmt.Printf("  Exact peer IPs are outbound destinations; canonical CIDRs authorize inbound peers only and are never dialed.\n")
		fmt.Printf("  Enriched temporary-ban batches are limited to 500 entries with TTLs from one second to 30 days.\n")
		fmt.Printf("  BunkerWeb can use the authenticated HA API; docker_protect covers forwarded container traffic.\n")
		fmt.Printf("  Disabling BunkerWeb gates only partner extensions; secure node-to-node HA still exchanges durable L7/WAAP bans.\n")
		fmt.Printf("  Each exact peer receives a bounded one-way push every 30 minutes; schedule both nodes for A-to-B and B-to-A exchange.\n\n")
		fmt.Printf("  SaaS monitor precedence: network.saas.allow_monitors, then deprecated integrations.saas.enabled, then false.\n")
		fmt.Printf("  SaaS feeds require bounded TLS 1.3 HTTPS without redirects; required-feed failure retains the previous atomic IPv4/IPv6 pair.\n")
		fmt.Printf("  Persistent lists accept exact canonical IP/CIDR entries and a service port only where supported; malformed input fails closed.\n")
		fmt.Printf("  whitelist --port scopes the entry to one TCP service; omission creates an address-wide entry.\n")
		fmt.Printf("  SSH exceptions are rendered only for the effective SSH port; a changed-port mismatch blocks candidate policy application.\n\n")
		fmt.Printf("  WAAP log patterns use canonical single-space separation; the core revalidates exact regular files without following links on every rotation.\n")
		fmt.Printf("  Rsyslog inputs are generated only for initially validated paths; protect parent directories because rsyslog reopens names itself.\n")
		fmt.Printf("  Rsyslog strings and WireGuard values are validated and encoded for their destination grammars.\n\n")
		fmt.Printf("  With WireGuard and HA enabled, the configured HA peer port must differ from the configured SSH port.\n\n")
		fmt.Printf("  Fence capability native_sync_fence_v1 announces schema support only; the dynamic status object proves live state.\n")
		fmt.Printf("  Fence epoch and digest values are opaque, case-sensitive strings for an integrator; compare them without recalculating canonical data.\n")
		fmt.Printf("  Legacy cleanup sends X-SysWarden-HA-Fence-Condition exactly as attested; HTTP 428, 400 and 412 perform no mutation.\n\n")

		fmt.Printf("%s--- 5. SAFETY LIMITS ---%s\n", ansiYellow, ansiReset)
		fmt.Printf("  %sNATIVE REPAIR:%s repair native requires an explicit active or inactive policy and a completed update origin. It preserves existing activation authority. Fresh-install origins, changed payload and partly configured packages are refused. It does not reset lifecycle state or replay an uncertain package transaction.\n", ansiRed, ansiReset)
		fmt.Printf("  %sRELOAD:%s the Linux nftables candidate is committed atomically and verified; compatibility-wrapper failure leaves nftables authoritative and returns an error. The core normally restarts, so keep console access and a ruleset backup.\n", ansiRed, ansiReset)
		fmt.Printf("  %sUPDATE:%s v4.02.9+ requires a trusted Ed25519 release manifest; v4.02.8 needs a separately verified manual first hop to the qualified v4.03.2 Linux package.\n", ansiRed, ansiReset)
		fmt.Printf("  %sUNINSTALL:%s standalone removal deletes owned configuration, data, logs, services and firewall state; it is not a rollback. Native installations require apt-get remove/purge, dnf remove or apk del for syswarden.\n", ansiRed, ansiReset)
		fmt.Printf("  %sWIREGUARD RECOVERY:%s recover-wireguard --retire-legacy-wg0 inspects exact historical wg0 retirement, including coexistence with manifest-owned wg-syswarden. Confirm independent access before stopping affected VPN services, repeat the dry run, and authorize only its current plan digest. The private archive preserves keys; never publish it.\n", ansiRed, ansiReset)
		fmt.Printf("  %sWIREGUARD MIGRATION:%s recover-wireguard --migrate-legacy-wg-syswarden inspects exact unmanifested generated files. After explicit legacy retirement, migration preserves client keys in private backups and replaces historical hooks with manifest-bound hooks. Services must remain stopped and disabled while the reviewed plan is applied.\n", ansiRed, ansiReset)
		fmt.Printf("  %sREMOVAL RECOVERY:%s recover-removal inspects one selected historical inventory before a separate --apply --plan-sha256 operation. Fail2ban recovery also requires its exact --file-plan-sha256. Review the declared service effects and preserve private originals. Changed or ambiguous evidence remains blocked; never clear a removal barrier to force completion.\n", ansiRed, ansiReset)
		fmt.Printf("  %sALPINE:%s dedicated CGO-free static APK binaries are built for x86_64; install only an exact release-qualified artifact.\n", ansiRed, ansiReset)
		fmt.Printf("  %sPLATFORMS:%s The current source targets the Linux DEB, RPM and APK AMD64 package matrix only.\n\n", ansiRed, ansiReset)

		fmt.Printf("%s================================================================================%s\n", ansiCyan, ansiReset)
		fmt.Printf("%sRead README.md and the command-specific --help output before a host-mutating action.%s\n", ansiWhite, ansiReset)
		fmt.Printf("%s================================================================================%s\n", ansiCyan, ansiReset)
	},
}

func init() {
	rootCmd.AddCommand(manualCmd)
}
