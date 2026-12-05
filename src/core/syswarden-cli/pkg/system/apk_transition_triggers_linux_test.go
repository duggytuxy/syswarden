//go:build linux

package system

import (
	"bytes"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestAPKTransitionTriggersCoverRetiredAndNewDirectoryAncestry(t *testing.T) {
	database := []byte(apkRetentionFixtureDatabase() + "P:busybox\nV:1-r0\nC:Q1AAAAAAAAAAAAAAAAAAAAAAAAAAA=\n\n")
	for _, test := range []struct {
		name, pattern, source, added string
		refuse                       bool
	}{
		{"disjoint", "/usr/bin", "", "usr/lib/syswarden/cron-writer.lock", false},
		{"retired", "/usr/bin", "F:usr/bin\nR:syswarden\n", "", true},
		{"candidate", "/usr/bin", "", "usr/bin/syswarden", true},
		{"source-parent", "/opt", "", "", true},
		{"candidate-parent", "/usr/lib", "", "usr/lib/syswarden/cron-writer.lock", true},
		{"wildcard", "/usr/*/bin", "", "usr/local/bin/syswarden", true},
		{"slash-boundary", "/usr/*", "", "usr/local/bin/syswarden", true},
		{"unrelated-module", "/lib/modules/*", "", "opt/syswarden/bin/syswarden-cli", false},
		{"unsupported-negation", "/usr/[!a]*", "", "", true},
	} {
		t.Run(test.name, func(t *testing.T) {
			raw := bytes.Replace(database, []byte("R:fixture\n"), []byte("R:fixture\n"+test.source), 1)
			inventory := []apkTransitionMember{}
			if test.added != "" {
				inventory = append(inventory, apkTransitionMember{Stream: "apk-data", Path: test.added})
			}
			directories, err := apkTransitionTriggerDirectories(raw, "syswarden", inventory)
			if err != nil {
				t.Fatal(err)
			}
			registry := []byte("Q1AAAAAAAAAAAAAAAAAAAAAAAAAAA= " + test.pattern + "\n")
			copy := bytes.Clone(registry)
			_, err = apkTransitionTriggerRows(registry, raw, "syswarden", directories)
			if (err != nil) != test.refuse {
				t.Fatal("unexpected trigger matching", err, directories)
			}
			if !bytes.Equal(registry, copy) {
				t.Fatal("trigger review changed native bytes")
			}
		})
	}
}

func TestAPKTransitionTriggerRowsBindExactForeignOwners(t *testing.T) {
	database := []byte(apkRetentionFixtureDatabase() + "P:busybox\nV:1-r0\nC:Q1AAAAAAAAAAAAAAAAAAAAAAAAAAA=\n\nP:certs\nV:1-r0\nC:Q1AQEBAQEBAQEBAQEBAQEBAQEBAQE=\n\n")
	valid := "Q1AAAAAAAAAAAAAAAAAAAAAAAAAAA= /usr/bin /bin\nQ1AQEBAQEBAQEBAQEBAQEBAQEBAQE= /etc/ssl/certs\n"
	original, err := apkTransitionTriggerRows([]byte(valid), database, "syswarden", map[string]bool{"/opt/syswarden": true})
	if err != nil {
		t.Fatal(err)
	}
	reordered := "Q1AQEBAQEBAQEBAQEBAQEBAQEBAQE= /etc/ssl/certs\nQ1AAAAAAAAAAAAAAAAAAAAAAAAAAA= /bin /usr/bin\n"
	current, err := apkTransitionTriggerRows([]byte(reordered), database, "syswarden", map[string]bool{"/opt/syswarden": true})
	if err != nil || !reflect.DeepEqual(current, original) {
		t.Fatal("native ordering altered semantic witness", err)
	}
	for _, raw := range []string{valid + "\n", strings.TrimSuffix(valid, "\n"), valid + strings.Split(valid, "\n")[0] + "\n", apkRetentionFixtureChecksum + " /unrelated\n", "Q1AgICAgICAgICAgICAgICAgICAgI= /unrelated\n", "Q1AAAAAAAAAAAAAAAAAAAAAAAAAAA= /bin /bin\n", "Q1AAAAAAAAAAAAAAAAAAAAAAAAAAA= /bin\\*\n", "Q1AAAAAAAAAAAAAAAAAAAAAAAAAAA= /bin\t/unrelated\n"} {
		if _, err := apkTransitionTriggerRows([]byte(raw), database, "syswarden", nil); err == nil {
			t.Fatal("ambiguous trigger registry accepted", raw)
		}
	}
}

func TestAPKTransitionRealAlpineTriggerRegistryReadOnly(t *testing.T) {
	directory := os.Getenv("SYSWARDEN_TEST_ALPINE_TRIGGER_BASELINE")
	if directory == "" {
		t.Skip("requires explicit read-only Alpine native registry evidence")
	}
	if !filepath.IsAbs(directory) {
		t.Fatal("baseline path is not absolute")
	}
	database, err := os.ReadFile(filepath.Join(directory, "installed")) // #nosec G304 G703 -- Read-only access to the explicitly selected absolute native fixture database.
	if err != nil {
		t.Fatal(err)
	}
	registry, err := os.ReadFile(filepath.Join(directory, "triggers")) // #nosec G304 G703 -- Read-only access to the explicitly selected absolute native fixture trigger registry.
	if err != nil {
		t.Fatal(err)
	}
	if apkTransitionDigest(database) != "1c03463cfe0b868dbea456ad2c9c0dfe8af18275f1f75922dfa2d049c35a7844" || apkTransitionDigest(registry) != "46b1652fccaf89ad6d32cc9cefa2555f2284787c41e02dcc0db297b007b3767c" {
		t.Fatal("baseline evidence differs")
	}
	// A synthetic product registration exercises matching against the actual
	// foreign native registry. It is never written to a package database.
	database = append(bytes.Clone(database), []byte("P:syswarden\nV:4.10.4\nA:x86_64\nC:"+apkRetentionFixtureChecksum+"\nF:usr/local/bin\nR:syswarden\nF:opt/syswarden/bin\nR:syswarden-cli\n\n")...)
	for _, added := range []string{"usr/lib/syswarden/cron-writer.lock", "usr/bin/syswarden"} {
		directories, err := apkTransitionTriggerDirectories(database, "syswarden", []apkTransitionMember{{Stream: "apk-data", Path: added}})
		if err != nil {
			t.Fatal(err)
		}
		rows, err := apkTransitionTriggerRows(registry, database, "syswarden", directories)
		if (err == nil) != (added != "usr/bin/syswarden") {
			t.Fatal("real baseline trigger match differs", err)
		}
		if err == nil && len(rows) != 4 {
			t.Fatal("native trigger inventory was not complete")
		}
	}
}
