//go:build linux

package network

import (
	"errors"
	"os"
	"testing"

	"golang.org/x/sys/unix"
)

func TestCombinedRetainsReplacedSourceEvidence(t *testing.T) {
	for _, test := range []string{"copied contributor marker", "unmarked pointer before staging", "unmarked anchor during staging", "unmarked pointer during recovery"} {
		t.Run(test, func(t *testing.T) {
			base := t.TempDir()
			s := sidecarSelection()
			s.IncludeStandard = true
			refresh := func(start int) error {
				data := combinedResponses(combinedIPv4Range(start, start+15), "9.9.9.9\n", "2606:4700:4700::1111\n")
				return refreshCustomFeeds(t.Context(), customClient(t, data, ""), s, base)
			}
			if err := refresh(1); err != nil {
				t.Fatal(err)
			}
			v4 := feedFileTarget{directory: base, name: "syswarden_threatintel.ipv4"}
			v6 := feedFileTarget{directory: base, name: "syswarden_threatintel.ipv6"}
			recovery := test == "unmarked pointer during recovery"
			if recovery {
				previous := feedPublicationHook
				stop := errors.New("stop before writing the standalone pointer")
				feedPublicationHook = func(stage string) error {
					if stage == "pair-durable" {
						return stop
					}
					return nil
				}
				err := refresh(2)
				feedPublicationHook = previous
				if !errors.Is(err, stop) {
					t.Fatal(err)
				}
			}
			root, err := os.OpenRoot(base)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = root.Close() }()
			name := provenanceTarget(v6).name
			late := test == "unmarked anchor during staging"
			if late {
				name = provenanceTarget(v4).name
			}
			copyMarker := test == "copied contributor marker"
			if copyMarker {
				name = feedSnapshotPrefix(v4) + rawSHA256("9.9.9.9/32\n")
			}
			content, err := root.ReadFile(name)
			if err != nil {
				t.Fatal(err)
			}
			const replacement = "administrator-file"
			if err := root.WriteFile(replacement, content, 0600); err != nil {
				t.Fatal(err)
			}
			if copyMarker {
				original, err := root.Open(name)
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = original.Close() }()
				copyFile, err := root.Open(replacement)
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = copyFile.Close() }()
				const attribute = "user.syswarden.feed-origin-v1"
				marker := make([]byte, 1024)
				n, err := unix.Fgetxattr(int(original.Fd()), attribute, marker)
				if err != nil {
					t.Fatal(err)
				}
				if err := unix.Fsetxattr(int(copyFile.Fd()), attribute, marker[:n], 0); err != nil {
					t.Fatal(err)
				}
			}
			before, err := root.Stat(replacement)
			if err != nil {
				t.Fatal(err)
			}
			if late {
				previous := feedPublicationHook
				t.Cleanup(func() { feedPublicationHook = previous })
				swapped := false
				feedPublicationHook = func(stage string) error {
					if stage == "compatibility-durable" && !swapped {
						swapped = true
						return root.Rename(replacement, name)
					}
					return nil
				}
			} else if err := root.Rename(replacement, name); err != nil {
				t.Fatal(err)
			}
			if recovery {
				err = removeFeedTargets(v4, v6)
			} else {
				err = refresh(3)
			}
			if err == nil {
				t.Fatal("unverified replacement accepted")
			}
			after, err := root.Stat(name)
			if err != nil || !os.SameFile(before, after) {
				t.Fatalf("unverified replacement changed: %v", err)
			}
			if got, err := root.ReadFile(name); err != nil || string(got) != string(content) {
				t.Fatalf("unverified bytes changed: %v", err)
			}
		})
	}
}

func TestCombinedPreservesUnmarkedCompatibilityFiles(t *testing.T) {
	const v6 = "2606:4700:4700::1111\n"
	only6 := ThreatIntelSelection{ListChoice: "2", IncludeStandard: true, CustomURLIPv6: customURL6, CustomHashIPv6: rawSHA256(v6)}
	both := sidecarSelection()
	both.IncludeStandard = true
	for _, tc := range []struct {
		name      string
		selection ThreatIntelSelection
		target    string
		late      bool
	}{
		{"new Standard beside Custom IPv6", only6, "syswarden_threatintel.ipv4", false},
		{"second family before staging", both, "syswarden_threatintel.ipv6", false},
		{"combined IPv4 alone", combinedSelection4(), "syswarden_threatintel.ipv4", false},
		{"appeared after preparation", only6, "syswarden_threatintel.ipv4", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			base := t.TempDir()
			root, err := os.OpenRoot(base)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = root.Close() }()
			const private = "# Local operator file\n"
			var original os.FileInfo
			insert := func() {
				t.Helper()
				if err := root.WriteFile(tc.target, []byte(private), 0600); err != nil {
					t.Fatal(err)
				}
				original, err = root.Stat(tc.target)
				if err != nil {
					t.Fatal(err)
				}
			}
			if tc.late {
				previous := feedPublicationHook
				t.Cleanup(func() { feedPublicationHook = previous })
				feedPublicationHook = func(stage string) error {
					if stage == "snapshot-durable" && original == nil {
						insert()
					}
					return nil
				}
			} else {
				insert()
			}
			data := combinedResponses(combinedIPv4Range(1, 16), "9.9.9.9\n", v6)
			if err := refreshCustomFeeds(t.Context(), customClient(t, data, ""), tc.selection, base); err == nil {
				t.Error("refresh accepted an unmarked compatibility file")
			}
			after, err := root.Stat(tc.target)
			if err != nil || original == nil || !os.SameFile(original, after) {
				t.Fatalf("operator inode replaced: %v", err)
			}
			if raw, err := root.ReadFile(tc.target); err != nil || string(raw) != private {
				t.Fatal("operator content changed", err)
			}
			if !tc.late {
				entries, err := os.ReadDir(base)
				if err != nil || len(entries) != 1 {
					t.Fatal("staging began before checking both families", err)
				}
			}
		})
	}
}
