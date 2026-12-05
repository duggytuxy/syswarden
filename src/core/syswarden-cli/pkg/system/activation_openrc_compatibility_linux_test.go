//go:build linux

package system

import (
	"context"
	"crypto/sha1" // #nosec G505 -- inert native checksum fixture
	"encoding/base64"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func activationOpenRCIPTablesFixture(t *testing.T) (nativeOpenRCObserver, nativeOpenRCCoreObserver, nativeOpenRCCoreObserver) {
	t.Helper()
	return activationOpenRCIPTablesFixtureForVersion(t, "1.8.11-r1")
}

func activationOpenRCIPTablesFixtureForVersion(t *testing.T, version string) (nativeOpenRCObserver, nativeOpenRCCoreObserver, nativeOpenRCCoreObserver) {
	t.Helper()
	host, core, cronie := activationOpenRCFixture(t)
	files := []struct {
		name, owner, content string
		mode                 os.FileMode
	}{
		{"etc/init.d/iptables", "iptables-openrc", activationIPTablesFixtureDefinition, 0755},
		{"etc/init.d/ip6tables", "iptables-openrc", activationIPTablesFixtureDefinition, 0755},
		{"etc/conf.d/iptables", "iptables-openrc", activationIPTablesFixtureConfiguration, 0644},
		{"etc/conf.d/ip6tables", "iptables-openrc", activationIP6TablesFixtureConfiguration, 0644},
		{"usr/sbin/xtables-nft-multi", "iptables", "inert native nft compatibility executable", 0755},
	}
	database := string(activationOpenRCReadFixture(t, host, "lib/apk/db/installed"))
	for _, item := range files {
		nativeOpenRCWrite(t, host, item.name, item.content, item.mode)
		sum := sha1.Sum([]byte(item.content)) // #nosec G401 -- fixture for native installed metadata
		database += "P:" + item.owner + "\nV:" + version + "\nF:" + filepath.ToSlash(filepath.Dir(item.name)) + "\nR:" + filepath.Base(item.name) + "\nZ:Q1" + base64.StdEncoding.EncodeToString(sum[:]) + "\n\n"
	}
	nativeOpenRCWrite(t, host, "lib/apk/db/installed", database, 0644)
	for _, name := range []string{"iptables", "ip6tables"} {
		for _, suffix := range []string{"", "-save", "-restore"} {
			nativeOpenRCLink(t, host, "usr/sbin/"+name+suffix, "xtables-nft-multi")
		}
	}
	return host, core, cronie
}

func TestActivationOpenRCStockDormantIPTablesReview(t *testing.T) {
	for _, version := range []string{"1.8.11-r1", "1.8.13-r0"} {
		t.Run(version, func(t *testing.T) {
			testActivationOpenRCStockDormantIPTablesReview(t, version)
		})
	}
}

func testActivationOpenRCStockDormantIPTablesReview(t *testing.T, version string) {
	host, core, cronie := activationOpenRCIPTablesFixtureForVersion(t, version)
	t.Setenv("PATH", t.TempDir())
	nativeOpenRCWrite(t, host, "etc/nftables.d/administrator.nft", "# independently owned persistent protection\n", 0644)
	before := activationOpenRCReadFixture(t, host, "etc/nftables.d/administrator.nft")
	result, err := observeActivationOpenRCWith(t.Context(), "keep", host, core, cronie)
	if err != nil {
		t.Fatal(err)
	}
	wanted := []activationHostService{
		{Name: "iptables", Load: "loaded", Active: "inactive", Enabled: "disabled"},
		{Name: "ip6tables", Load: "loaded", Active: "inactive", Enabled: "disabled"},
	}
	if result.ProofSHA256 == "" || len(result.Services) != 5 || !reflect.DeepEqual(result.Services[2:4], wanted) {
		t.Fatalf("retained compatibility services are missing from review: %#v", result)
	}
	again, err := observeActivationOpenRCWith(t.Context(), "keep", host, core, cronie)
	if err != nil || !reflect.DeepEqual(result, again) {
		t.Fatal("stable dormant evidence changed", err)
	}
	if !reflect.DeepEqual(before, activationOpenRCReadFixture(t, host, "etc/nftables.d/administrator.nft")) {
		t.Fatal("unrelated persistent rules changed")
	}
	review, err := captureActivationHostWith(t.Context(), func(_ context.Context) (activationHostState, error) {
		return activationHostState{Manager: "openrc", Backend: "keep", Services: result.Services, PlatformProofSHA256: result.ProofSHA256}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"iptables", "ip6tables"} {
		if !strings.Contains(strings.Join(review.Summary(), "\n"), name+": load=loaded, active=inactive, enablement=disabled.") {
			t.Fatal("operator review omits retained compatibility service", name)
		}
	}
}

func TestActivationOpenRCStockDormantIPTablesRefusals(t *testing.T) {
	for _, version := range []string{"1.8.11-r1", "1.8.13-r0"} {
		t.Run(version, func(t *testing.T) {
			testActivationOpenRCStockDormantIPTablesRefusals(t, version)
		})
	}
}

func testActivationOpenRCStockDormantIPTablesRefusals(t *testing.T, version string) {
	for _, kind := range []string{
		"nft-backend", "partial-pair", "started", "enabled", "pending", "scheduled", "daemon", "options", "local-override",
		"definition", "configuration", "configuration-mode", "definition-mode", "symlink", "hardlink", "writable-parent",
		"init-variant", "configuration-variant", "runlevel-variant", "runtime-variant", "definition-alias", "runlevel-alias", "indirect-alias", "cyclic-alias", "dangling-alias",
		"rules", "rules6", "executable-checksum", "owner", "duplicate", "version-disagreement", "version-drift", "legacy-frontend",
	} {
		t.Run(kind, func(t *testing.T) {
			host, core, cronie := activationOpenRCIPTablesFixtureForVersion(t, version)
			backend := "keep"
			database := string(activationOpenRCReadFixture(t, host, "lib/apk/db/installed"))
			remove := func(name string) {
				t.Helper()
				if err := os.Remove(filepath.Join(host.root, name)); err != nil {
					t.Fatal(err)
				}
			}
			switch kind {
			case "nft-backend":
				backend = "nftables"
			case "partial-pair":
				remove("etc/init.d/ip6tables")
			case "started":
				nativeOpenRCLink(t, host, "run/openrc/started/iptables", "/etc/init.d/iptables")
			case "enabled":
				nativeOpenRCLink(t, host, "etc/runlevels/custom/ip6tables", "../../init.d/ip6tables")
			case "pending":
				nativeOpenRCLink(t, host, "run/openrc/starting/iptables", "/etc/init.d/iptables")
			case "scheduled":
				nativeOpenRCLink(t, host, "run/openrc/scheduled/localmount/iptables", "/etc/init.d/iptables")
			case "daemon", "options":
				directory := "daemons"
				if kind == "options" {
					directory = "options"
				}
				nativeOpenRCWrite(t, host, "run/openrc/"+directory+"/iptables/001", "retained state", 0644)
			case "local-override":
				nativeOpenRCWrite(t, host, "usr/local/etc/init.d/iptables", activationIPTablesFixtureDefinition, 0755)
			case "definition":
				nativeOpenRCWrite(t, host, "etc/init.d/iptables", "#!/bin/sh\nprintf changed > sentinel\n", 0755)
			case "configuration":
				nativeOpenRCWrite(t, host, "etc/conf.d/iptables", activationIPTablesFixtureConfiguration+"IPFORWARD=yes\n", 0644)
			case "configuration-mode":
				nativeOpenRCWrite(t, host, "etc/conf.d/ip6tables", activationIP6TablesFixtureConfiguration, 0755)
			case "definition-mode":
				nativeOpenRCWrite(t, host, "etc/init.d/ip6tables", activationIPTablesFixtureDefinition, 0644)
			case "symlink":
				remove("etc/init.d/ip6tables")
				nativeOpenRCLink(t, host, "etc/init.d/ip6tables", "iptables")
			case "hardlink":
				if err := os.Link(filepath.Join(host.root, "etc/init.d/iptables"), filepath.Join(host.root, "etc/init.d/alias")); err != nil {
					t.Fatal(err)
				}
			case "writable-parent":
				if err := os.Chmod(filepath.Join(host.root, "etc/conf.d"), 0777); err != nil { // #nosec G302 -- unsafe fixture verifies refusal.
					t.Fatal(err)
				}
			case "init-variant":
				nativeOpenRCWrite(t, host, "etc/init.d/iptables.custom", activationIPTablesFixtureDefinition, 0755)
			case "configuration-variant":
				nativeOpenRCWrite(t, host, "etc/conf.d/ip6tables.default", "# custom\n", 0644)
			case "runlevel-variant":
				nativeOpenRCLink(t, host, "etc/runlevels/default/iptables.custom", "../../init.d/iptables")
			case "runtime-variant":
				nativeOpenRCLink(t, host, "run/openrc/started/ip6tables.custom", "/etc/init.d/ip6tables")
			case "definition-alias":
				nativeOpenRCLink(t, host, "etc/init.d/alternate", "iptables")
			case "runlevel-alias":
				nativeOpenRCLink(t, host, "etc/runlevels/default/alternate", "/etc/init.d/ip6tables")
			case "indirect-alias":
				nativeOpenRCLink(t, host, "opt/admin/alternate", "/etc/init.d/ip6tables")
				nativeOpenRCLink(t, host, "etc/init.d/alternate", "/opt/admin/alternate")
			case "cyclic-alias":
				nativeOpenRCLink(t, host, "opt/admin/alternate", "/etc/init.d/alternate")
				nativeOpenRCLink(t, host, "etc/init.d/alternate", "/opt/admin/alternate")
			case "dangling-alias":
				nativeOpenRCLink(t, host, "etc/init.d/alternate", "/opt/admin/missing")
			case "rules", "rules6":
				name := "rules-save"
				if kind == "rules6" {
					name = "rules6-save"
				}
				nativeOpenRCWrite(t, host, "etc/iptables/"+name, "# retained administrator rules\n", 0600)
			case "executable-checksum":
				nativeOpenRCWrite(t, host, "usr/sbin/xtables-nft-multi", "changed executable", 0755)
			case "owner":
				nativeOpenRCWrite(t, host, "lib/apk/db/installed", strings.Replace(database, "P:iptables-openrc\n", "P:other\n", 1), 0644)
			case "duplicate":
				nativeOpenRCWrite(t, host, "lib/apk/db/installed", database+database, 0644)
			case "version-disagreement":
				nativeOpenRCWrite(t, host, "lib/apk/db/installed", strings.Replace(database, "P:iptables\nV:"+version, "P:iptables\nV:1.8.99-r0", 1), 0644)
			case "version-drift":
				nativeOpenRCWrite(t, host, "lib/apk/db/installed", strings.ReplaceAll(database, "V:"+version, "V:1.8.99-r0"), 0644)
			case "legacy-frontend":
				remove("usr/sbin/ip6tables-save")
				nativeOpenRCLink(t, host, "usr/sbin/ip6tables-save", "xtables-legacy-multi")
			}
			if _, err := observeActivationOpenRCWith(t.Context(), backend, host, core, cronie); err == nil {
				t.Fatal("unsupported compatibility state accepted")
			}
			if _, err := os.Lstat(filepath.Join(host.root, "sentinel")); !os.IsNotExist(err) {
				t.Fatal("compatibility script was executed", err)
			}
		})
	}
}

func TestActivationOpenRCStockDormantIPTablesChangedBetweenCaptures(t *testing.T) {
	for _, version := range []string{"1.8.11-r1", "1.8.13-r0"} {
		t.Run(version, func(t *testing.T) {
			testActivationOpenRCStockDormantIPTablesChangedBetweenCaptures(t, version)
		})
	}
}

func testActivationOpenRCStockDormantIPTablesChangedBetweenCaptures(t *testing.T, version string) {
	host, core, _ := activationOpenRCIPTablesFixtureForVersion(t, version)
	calls := 0
	cronie := func(*nativeOpenRCRead) (string, error) {
		calls++
		if calls == 1 {
			name := filepath.Join(host.root, "etc/conf.d/iptables")
			if err := os.Rename(name, name+".previous"); err != nil {
				t.Fatal(err)
			}
			nativeOpenRCWrite(t, host, "etc/conf.d/iptables", activationIPTablesFixtureConfiguration, 0644)
			if err := os.Remove(name + ".previous"); err != nil {
				t.Fatal(err)
			}
		}
		return "42:100:/usr/sbin/crond:-n", nil
	}
	if _, err := observeActivationOpenRCWith(t.Context(), "keep", host, core, cronie); err == nil || !strings.Contains(err.Error(), "changed during observation") {
		t.Fatal("identical-byte compatibility inode replacement accepted", err)
	}
}

func TestActivationOpenRCStockDormantIPTablesVersionPairs(t *testing.T) {
	for _, item := range []struct {
		name, executable, service, want string
	}{
		{"old-executable-new-service", "1.8.11-r1", "1.8.13-r0", "package provenance disagree"},
		{"new-executable-old-service", "1.8.13-r0", "1.8.11-r1", "package provenance disagree"},
		{"equal-unknown-version", "1.8.99-r0", "1.8.99-r0", "package version requires separate review"},
	} {
		t.Run(item.name, func(t *testing.T) {
			host, core, cronie := activationOpenRCIPTablesFixtureForVersion(t, item.executable)
			database := string(activationOpenRCReadFixture(t, host, "lib/apk/db/installed"))
			database = strings.ReplaceAll(database, "P:iptables-openrc\nV:"+item.executable+"\n", "P:iptables-openrc\nV:"+item.service+"\n")
			nativeOpenRCWrite(t, host, "lib/apk/db/installed", database, 0644)
			if _, err := observeActivationOpenRCWith(t.Context(), "keep", host, core, cronie); err == nil || !strings.Contains(err.Error(), item.want) {
				t.Fatal("unsupported native package version pair was not refused for the intended reason", err)
			}
		})
	}
}

// Exact stock Alpine package files retained verbatim as external test inputs.
const activationIPTablesFixtureDefinition = "#!/sbin/openrc-run\n# Copyright 1999-2011 Gentoo Foundation\n# Distributed under the terms of the GNU General Public License v2\n# $Header: /var/cvsroot/gentoo-x86/net-firewall/iptables/files/iptables-1.4.11.init,v 1.2 2011/12/04 10:15:59 swegener Exp $\n\ndescription=\"IPv4/IPv6 packet filtering and NAT\"\ndescription_save=\"Save firewall state\"\ndescription_panic=\"Drop all packets\"\ndescription_reload=\"Reload configuration\"\n\nextra_commands=\"check save panic\"\nextra_started_commands=\"reload\"\n\niptables_name=${SVCNAME}\ncase \"$iptables_name\" in\n\tiptables|ip6tables) ;;\n\t*) iptables_name=\"iptables\" ;;\nesac\n\niptables_bin=\"/usr/sbin/${iptables_name}\"\ncase ${iptables_name} in\n\tiptables)\n\t\t#shellcheck disable=SC2153\n\t\tiptables_save=\"${IPTABLES_SAVE}\"\n\t\tsysctl_ipfwd=net.ipv4.ip_forward\n\t\t;;\n\tip6tables)\n\t\tiptables_save=\"${IP6TABLES_SAVE}\"\n\t\tsysctl_ipfwd=net.ipv6.conf.all.forwarding\n\t\t;;\nesac\n\n# Add ip netns if configured to run in a netns namespace\nif [ -n \"$netns\" ]; then\n\tiptables_bin=\"ip netns exec $netns $iptables_bin\"\nfi\n\ndepend() {\n\tneed localmount # in case IPTABLES_SAVE=/var/...\n\tbefore net\n\tafter sysctl\n\tuse logger\n\tprovide firewall\n}\n\nset_table_policy() {\n\tlocal chains table=\"$1\" policy=\"$2\"\n\tcase ${table} in\n\t\tnat)    chains=\"PREROUTING POSTROUTING OUTPUT\";;\n\t\tmangle) chains=\"PREROUTING INPUT FORWARD OUTPUT POSTROUTING\";;\n\t\tfilter) chains=\"INPUT FORWARD OUTPUT\";;\n\t\t*)      chains=\"\";;\n\tesac\n\tlocal chain\n\tfor chain in ${chains} ; do\n\t\t${iptables_bin} --wait 5 --table \"${table}\" --policy \"${chain}\" \"${policy}\"\n\tdone\n}\n\nget_tables() {\n\t# shellcheck disable=SC2086\n\t${iptables_bin}-save | /bin/sed -n 's/^\\*//p'\n}\n\ncheckconfig() {\n\tif [ ! -f \"${iptables_save}\" ] ; then\n\t\teerror \"Not starting ${iptables_name}.  First create some rules then run:\"\n\t\teerror \"/etc/init.d/${iptables_name} save\"\n\t\treturn 1\n\tfi\n\treturn 0\n}\n\nstart_pre() {\n\tcheckconfig || return 1\n\tif [ -n \"$netns\" ] && ! test -e \"/run/netns/$netns\"; then\n\t\tip netns add \"$netns\"\n\tfi\n}\n\nstart() {\n\tebegin \"Loading ${iptables_name} state and starting firewall\"\n\t# shellcheck disable=SC2086\n\t${iptables_bin}-restore ${SAVE_RESTORE_OPTIONS} < \"${iptables_save}\"\n\teend $?\n\tif yesno \"${IPFORWARD}\"; then\n\t\tebegin \"Enabling forwarding\"\n\t\t/sbin/sysctl -w \"${sysctl_ipfwd}=1\" > /dev/null\n\t\teend $?\n\tfi\n}\n\nstop() {\n\tif yesno \"${IPFORWARD}\"; then\n\t\tebegin \"Disabling forwarding\"\n\t\t/sbin/sysctl -w \"${sysctl_ipfwd}=0\" > /dev/null\n\t\teend $?\n\tfi\n\tif yesno \"${SAVE_ON_STOP}\"; then\n\t\tsave || return 1\n\tfi\n\tebegin \"Stopping firewall\"\n\tlocal a\n\tfor a in $(get_tables) ; do\n\t\tset_table_policy \"$a\" ACCEPT\n\n\t\t${iptables_bin} --wait 5 --flush --table \"$a\"\n\t\t${iptables_bin} --wait 5 --delete-chain --table \"$a\"\n\tdone\n\teend $?\n}\n\nreload() {\n\tcheckrules || return 1\n\tebegin \"Flushing firewall\"\n\tlocal a\n\tfor a in $(get_tables) ; do\n\t\t${iptables_bin} --wait 5 --flush --table \"$a\"\n\t\t${iptables_bin} --wait 5 --delete-chain --table \"$a\"\n\tdone\n\teend $?\n\n\tstart\n}\n\ncheckrules() {\n\tebegin \"Checking rules\"\n\t# shellcheck disable=SC2086\n\t${iptables_bin}-restore --test ${SAVE_RESTORE_OPTIONS} < \"${iptables_save}\"\n\teend $?\n}\n\ncheck() {\n\t# Short name for users of init.d script.\n\tcheckrules\n}\n\nsave() {\n\tebegin \"Saving ${iptables_name} state\"\n\tcheckpath -fm 0600 \"${iptables_save}\"\n\tlocal exitcode tmp\n\n\ttmp=\"$(mktemp)\"\n\t# shellcheck disable=SC2086\n\t${iptables_bin}-save ${SAVE_RESTORE_OPTIONS} > \"${tmp}\"\n\texitcode=$?\n\tif [ \"$exitcode\" -eq 0 ]; then\n\t\t# command succeeded, so overwrite\n\t\tmv \"${tmp}\" \"${iptables_save}\"\n\telse\n\t\tewarn \"${iptables_bin}-save failed!\"\n\t\trm -f \"${tmp}\"\n\tfi\n\teend $exitcode\n}\n\npanic() {\n\tif service_started \"${iptables_name}\"; then\n\t\trc-service \"${iptables_name}\" stop\n\tfi\n\n\tlocal a\n\tebegin \"Dropping all packets\"\n\tfor a in $(get_tables) ; do\n\t\t${iptables_bin} --wait 5 --flush --table \"$a\"\n\t\t${iptables_bin} --wait 5 --delete-chain --table \"$a\"\n\n\t\tset_table_policy \"$a\" DROP\n\tdone\n\teend $?\n}\n"

const activationIPTablesFixtureConfiguration = "# /etc/conf.d/iptables\n\n# Location in which iptables initscript will save set rules on \n# service shutdown\nIPTABLES_SAVE=\"/etc/iptables/rules-save\"\n\n# Options to pass to iptables-save and iptables-restore \nSAVE_RESTORE_OPTIONS=\"-c\"\n\n# Save state on stopping iptables\nSAVE_ON_STOP=\"yes\"\n\n# Enable/disable IPv4 forwarding with the rules\nIPFORWARD=\"no\"\n"

const activationIP6TablesFixtureConfiguration = "# /etc/conf.d/ip6tables\n\n# Location in which ip6tables initscript will save set rules on \n# service shutdown\nIP6TABLES_SAVE=\"/etc/iptables/rules6-save\"\n\n# Options to pass to ip6tables-save and ip6tables-restore \nSAVE_RESTORE_OPTIONS=\"-c\"\n\n# Save state on stopping iptables\nSAVE_ON_STOP=\"yes\"\n\n# Enable/disable IPv6 forwarding with the rules\nIPFORWARD=\"no\"\n"
