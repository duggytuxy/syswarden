//go:build linux

package network

import (
	"errors"
	"os"
	"testing"

	"golang.org/x/sys/unix"
)

func TestCombinedRetainsReplacedSourceEvidence(t *testing.T) {
	for _, test := range []string{"copied contributor marker", "unmarked pointer before staging", "unmarked pointer during recovery"} {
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
			if err := root.Rename(replacement, name); err != nil {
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
