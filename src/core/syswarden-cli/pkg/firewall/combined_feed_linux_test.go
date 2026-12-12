//go:build linux

package firewall

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"syswarden-cli/config"
	"syswarden-cli/pkg/network"
)

func TestPopulateSetPreservesManualBlocksAcrossCombinedFeedChanges(t *testing.T) {
	combined := network.ThreatIntelSelection{
		ListChoice: config.ThreatListCustom, IncludeStandard: true,
		CustomURL: "https://feed.invalid/list4", CustomSHA256Sidecar: "auto",
		CustomURLIPv6: "https://feed.invalid/list6", CustomSHA256SidecarIPv6: "auto",
	}
	disabled := network.ThreatIntelSelection{ListChoice: config.ThreatListNone}

	for _, tc := range []struct {
		family                         int
		suffix, setName                string
		covered, shared, manualOnly    string
		prefix, withdrawn, replacement string
	}{
		{
			family: 4, suffix: "ipv4", setName: "syswarden_blacklist",
			covered: "192.0.2.9", shared: "198.51.100.10", manualOnly: "198.51.100.42",
			prefix: "192.0.2.0/24", withdrawn: "203.0.113.8", replacement: "203.0.113.88",
		},
		{
			family: 6, suffix: "ipv6", setName: "syswarden_blacklist6",
			covered: "2001:db8:1::9", shared: "2001:db8:2::10", manualOnly: "2001:db8:2::42",
			prefix: "2001:db8:1::/64", withdrawn: "2001:db8:3::8", replacement: "2001:db8:3::88",
		},
	} {
		t.Run(tc.suffix, func(t *testing.T) {
			dir := t.TempDir()
			root, err := os.OpenRoot(dir)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = root.Close() }()
			manualPath := filepath.Join(dir, "syswarden_blacklist."+tc.suffix)
			feedPath := filepath.Join(dir, "syswarden_threatintel."+tc.suffix)
			manual := "# Operator entries\n" + tc.manualOnly + "\n" + tc.shared + "\n" + tc.covered + "\n"
			if err := os.WriteFile(manualPath, []byte(manual), 0600); err != nil {
				t.Fatal(err)
			}

			previous := readSelectedNFTFeed
			t.Cleanup(func() { readSelectedNFTFeed = previous })
			var feed string
			readSelectedNFTFeed = func(path string, selection network.ThreatIntelSelection) ([]byte, network.FeedProvenanceStatus, error) {
				if path != feedPath || selection != combined {
					t.Fatalf("unexpected managed source for %s", tc.setName)
				}
				if feed == "" {
					return nil, network.FeedProvenanceStatus{}, os.ErrNotExist
				}
				return []byte(feed), network.FeedProvenanceStatus{State: "current"}, nil
			}
			check := func(stage string, selection network.ThreatIntelSelection, wantErr error, want ...string) {
				t.Helper()
				sources := []nftListSource{{path: manualPath}}
				if selection.IncludesFamily(tc.family) {
					sources = append(sources, nftListSource{
						path: feedPath, attested: true, required: true, feedSelection: &selection,
					})
				}
				got, err := populateSet(t.Context(), sources, tc.setName)
				if !errors.Is(err, wantErr) {
					t.Fatalf("%s: got error %v, want %v", stage, err, wantErr)
				}
				if err == nil && !slices.Equal(got.entries, want) {
					t.Fatalf("%s: got %v, want %v", stage, got.entries, want)
				}
				if raw, err := root.ReadFile(filepath.Base(manualPath)); err != nil || string(raw) != manual {
					t.Fatalf("%s: manual list changed or missing, read error %v", stage, err)
				}
			}

			// A feed prefix masks one manual host and a second host has two owners.
			feed = tc.prefix + "\n" + tc.shared + "\n" + tc.withdrawn + "\n"
			check("overlap", combined, nil, tc.prefix, tc.shared, tc.manualOnly, tc.withdrawn)
			feed = tc.replacement + "\n"
			check("refresh", combined, nil, tc.covered, tc.shared, tc.manualOnly, tc.replacement)
			feed = ""
			check("missing required feed", combined, os.ErrNotExist)
			check("disabled", disabled, nil, tc.covered, tc.shared, tc.manualOnly)
		})
	}
}
