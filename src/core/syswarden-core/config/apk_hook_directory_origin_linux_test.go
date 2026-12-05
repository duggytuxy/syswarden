//go:build linux

package config

import (
	"encoding/json"
	"strings"
	"syscall"
	"testing"
)

func TestAPKHookDirectoryOriginRequiresExactHistoricalInventory(t *testing.T) {
	for _, change := range []string{"original", "missing", "alternate", "extra", "different-device", "different-inode", "different-mode", "missing-handle", "unknown-schema", "unknown-disposition"} {
		t.Run(change, func(t *testing.T) {
			origin := APKHookDirectoryOrigin{APKHookDirectoryOriginSchema, APKHookDirectoryDisposition, 42, 1003, strings.Repeat("a", 64), 1794788800, 250}
			var inventory apkDebtNativeHookProposal
			for i, name := range []string{".", "etc", "etc/apk", "etc/apk/commit_hooks.d", "lib", "lib/apk", "lib/apk/commit_hooks.d"} {
				entry := apkDebtTransitionHostEntry{Path: name}
				if i == 6 {
					entry.Absent = true
				} else {
					entry.Identity = nativeDebtFileIdentity{Device: 42, Inode: uint64(1000 + i), Mode: syscall.S_IFDIR | 0755}
				}
				inventory.Entries = append(inventory.Entries, entry)
			}
			switch change {
			case "unknown-disposition":
				origin.Disposition = "unknown"
			case "missing":
				inventory.Entries[3].Absent = true
			case "alternate":
				inventory.Entries[6].Absent = false
			case "extra":
				inventory.Entries = append(inventory.Entries, apkDebtTransitionHostEntry{Path: "etc/apk/commit_hooks.d/administrator"})
			case "different-device":
				origin.Device++
			case "different-inode":
				origin.Inode++
			case "different-mode":
				inventory.Entries[3].Identity.Mode = syscall.S_IFDIR | 0700
			case "missing-handle":
				origin.HandleSHA256 = ""
			case "unknown-schema":
				origin.Schema = "unknown"
			}
			raw, err := json.Marshal(inventory)
			if err != nil {
				t.Fatal(err)
			}
			if err := VerifyAPKHookDirectoryOriginInventory(&origin, append(raw, '\n')); (err == nil) != (change == "original") {
				t.Fatalf("unexpected original directory disposition: %v", err)
			}
		})
	}
}
