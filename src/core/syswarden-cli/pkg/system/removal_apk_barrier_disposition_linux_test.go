//go:build linux

package system

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestErasedAPKBarrierDispositionInterruptionAndOriginalCustody(t *testing.T) {
	for _, scenario := range []string{"complete", "after-approval", "after-rename", "after-closure", "conflicting-approval", "occupied-archive", "source-replaced", "source-replaced-at-rename", "archive-replaced", "extra-link"} {
		t.Run(scenario, func(t *testing.T) {
			statePath, privatePath := t.TempDir(), t.TempDir()
			state, err := openExistingPinnedServiceDirectory(statePath)
			if err != nil {
				t.Fatal(err)
			}
			defer state.close()
			storage, err := openExistingPinnedServiceDirectory(privatePath)
			if err != nil {
				t.Fatal(err)
			}
			defer storage.close()
			source := filepath.Join(statePath, removalTombstoneName)
			create := func(path string, text string) {
				t.Helper()
				if err := os.WriteFile(path, []byte(text), 0600); err != nil {
					t.Fatal(err)
				}
			}
			create(source, RemovalTombstoneRecord)
			file, err := state.root.Open(removalTombstoneName)
			if err != nil {
				t.Fatal(err)
			}
			defer file.Close()
			info, err := file.Stat()
			if err != nil {
				t.Fatal(err)
			}
			id, err := apkLauncherIdentity(info)
			if err != nil {
				t.Fatal(err)
			}
			handle, err := apkLauncherHandleDigest(int(file.Fd()), "", unix.AT_EMPTY_PATH)
			if errors.Is(err, unix.EOPNOTSUPP) {
				if _, _, _, e := openErasedAPKBarrier(state, removalTombstoneName, apkLauncherEvidence{Identity: id, ContentSHA256: apkTransitionDigest([]byte(RemovalTombstoneRecord))}, "", false); e == nil {
					t.Fatal("accepted missing filesystem generation")
				}
				t.Skip("test filesystem cannot export a file handle; unsupported production boundary refused")
			}
			if err != nil {
				t.Fatal(err)
			}
			p := ErasedAPKBarrierPlan{Schema: apkErasedBarrierSchema, Execution: apkTransitionDigest([]byte("fixture execution")), Barrier: apkLauncherEvidence{Identity: id, ContentSHA256: apkTransitionDigest([]byte(RemovalTombstoneRecord))}, FilesystemHandle: handle}
			wire, err := apkExecutionJSON(p)
			if err != nil {
				t.Fatal(err)
			}
			saved := filepath.Join(privatePath, barrierRecordName(p.Execution, "original"))
			intent := filepath.Join(privatePath, barrierRecordName(p.Execution, "approved.json"))
			closed := filepath.Join(privatePath, barrierRecordName(p.Execution, "closed.json"))
			m := &erasedAPKBarrierDisposition{plan: p, state: state, private: storage}
			// Reconstruct each stage from disk, including the exact source or moved
			// generation and independent closure. No synthetic phase bit persists.
			check := func() error {
				_, e := state.root.Lstat(removalTombstoneName)
				moved := errors.Is(e, os.ErrNotExist)
				parent, name := state, removalTombstoneName
				if moved {
					parent, name = storage, filepath.Base(saved)
				} else if e != nil {
					return e
				} else if _, e := os.Lstat(saved); !errors.Is(e, os.ErrNotExist) {
					return errors.New("conflicting original names")
				}
				f, actual, _, e := openErasedAPKBarrier(parent, name, p.Barrier, handle, moved)
				if e != nil {
					return e
				}
				return errors.Join(f.Close(), m.readStage(p, wire, actual, moved))
			}
			interrupted := errors.New("synthetic interruption")
			guard := func() error {
				if err := check(); err != nil {
					return err
				}
				if scenario == "after-approval" && m.stage == "approved" || scenario == "after-rename" && m.stage == "archived" || scenario == "after-closure" && m.stage == "closed" {
					return interrupted
				}
				return nil
			}
			switch scenario {
			case "conflicting-approval":
				create(intent, "other approval")
			case "occupied-archive":
				create(saved, "administrator bytes")
			case "source-replaced":
				if err := os.Rename(source, filepath.Join(statePath, "original-held")); err != nil {
					t.Fatal(err)
				}
				create(source, RemovalTombstoneRecord)
			case "extra-link":
				if err := os.Link(source, filepath.Join(statePath, "extra")); err != nil {
					t.Fatal(err)
				}
			}
			rename := unix.Renameat2
			if scenario == "source-replaced-at-rename" {
				first := true
				rename = func(a int, an string, b int, bn string, flags uint) error {
					if first {
						first = false
						if e := os.Rename(source, filepath.Join(statePath, "original-held")); e != nil {
							return e
						}
						create(source, "administrator bytes")
					}
					return unix.Renameat2(a, an, b, bn, flags)
				}
			}
			err = m.finish(wire, guard, rename)
			if err == nil {
				err = guard()
			}
			switch scenario {
			case "source-replaced-at-rename", "source-replaced", "extra-link", "occupied-archive", "conflicting-approval":
				if err == nil {
					t.Fatal("accepted an ambiguous disposition")
				}
				if _, e := os.Lstat(closed); !errors.Is(e, os.ErrNotExist) {
					t.Fatal("published closure after refusal", e)
				}
				if scenario == "source-replaced-at-rename" || scenario == "occupied-archive" {
					reader, name := state.root, removalTombstoneName
					if scenario == "occupied-archive" {
						reader, name = storage.root, filepath.Base(saved)
					}
					raw, e := reader.ReadFile(name)
					if e != nil || string(raw) != "administrator bytes" {
						t.Fatal("foreign object was not preserved", e)
					}
				}
				return
			case "after-approval", "after-rename", "after-closure":
				if !errors.Is(err, interrupted) {
					t.Fatal("missing intended durable cutpoint", err)
				}
				// A new observation knows only the approved plan and the two
				// original parent descriptors. Repeat publication without replay.
				m = &erasedAPKBarrierDisposition{plan: p, state: state, private: storage}
				if err := check(); err != nil {
					t.Fatal(err)
				}
				if m.stage != "closed" {
					if err := m.finish(wire, check, unix.Renameat2); err != nil {
						t.Fatal(err)
					}
				}
			default:
				if err != nil {
					t.Fatal(err)
				}
			}
			if err := check(); err != nil || m.stage != "closed" {
				t.Fatal(m.stage, err)
			}
			moved, e := os.Stat(saved)
			if e != nil || !os.SameFile(info, moved) {
				t.Fatal("lost original inode", e)
			}
			if _, e := os.Lstat(source); !errors.Is(e, os.ErrNotExist) {
				t.Fatal("recreated active marker", e)
			}
			if scenario == "archive-replaced" {
				if err := os.Rename(saved, saved+".held"); err != nil {
					t.Fatal(err)
				}
				create(saved, RemovalTombstoneRecord)
				if err := check(); err == nil {
					t.Fatal("accepted a copied archived marker")
				}
			}
		})
	}
}

func TestAPKBarrierResidualLayoutUsesApprovedFilesAndClosedDirectories(t *testing.T) {
	for _, tc := range []struct {
		name                  string
		dirs, files, expected []string
		refuse                bool
	}{
		{"master-only", nil, []string{"config.toml"}, []string{"etc/syswarden=config", "etc/syswarden/config=config.toml"}, false},
		{"master-and-module", []string{"config/modules", "tls"}, []string{"config.toml", "modules/20-policy.toml"}, []string{"etc/syswarden=config,tls", "etc/syswarden/config=config.toml,modules", "etc/syswarden/config/modules=20-policy.toml", "etc/syswarden/tls="}, false},
		{"optional-empty", []string{"config/modules", "lists"}, []string{"modules/custom.toml"}, []string{"etc/syswarden=config,lists", "etc/syswarden/config=modules", "etc/syswarden/config/modules=custom.toml", "etc/syswarden/lists="}, false},
		{"missing-module-directory", nil, []string{"modules/custom.toml"}, nil, true},
		{"unknown-config-name", nil, []string{"other.toml"}, nil, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var snapshot []apkTransitionHostEntry
			for _, n := range tc.dirs {
				snapshot = append(snapshot, apkTransitionHostEntry{Path: "etc/syswarden/" + n})
			}
			approved := OperatorConfigurationRetentionPlan{}
			for _, n := range tc.files {
				approved.Files = append(approved.Files, LegacyLogRetentionFile{Path: "/etc/syswarden/config/" + n})
			}
			plan, err := apkBarrierResidualLayout(snapshot, approved)
			if tc.refuse {
				if err == nil {
					t.Fatal("accepted unbound directory or file")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			var layout []string
			for _, d := range plan {
				layout = append(layout, d.path+"="+strings.Join(d.entries, ","))
			}
			if !slices.Equal(layout, tc.expected) {
				t.Fatalf("unexpected retention layout: %v", layout)
			}
		})
	}
}

func TestErasedAPKBarrierServicesRevalidateArchivedOriginalAroundProcessScan(t *testing.T) {
	for _, scenario := range []string{"archived", "missing-original", "changed-during-scan", "active-core"} {
		t.Run(scenario, func(t *testing.T) {
			base, root, _ := standalonePayloadFixture(t)
			if err := root.Rename("syswarden", "retained"); err != nil {
				t.Fatal(err)
			}
			if err := root.Mkdir("proc", 0700); err != nil {
				t.Fatal(err)
			}
			source := filepath.Join(base, removalTombstoneName)
			archive := filepath.Join(base, "archived-original")
			if err := os.WriteFile(source, []byte(RemovalTombstoneRecord), 0600); err != nil {
				t.Fatal(err)
			}
			held, err := root.Open(removalTombstoneName)
			if err != nil {
				t.Fatal(err)
			}
			defer held.Close()
			original, err := held.Stat()
			if err != nil {
				t.Fatal(err)
			}
			if err := os.Rename(source, archive); err != nil {
				t.Fatal(err)
			}
			if scenario == "missing-original" {
				if err := os.Remove(archive); err != nil {
					t.Fatal(err)
				}
			}
			changed := errors.New("archived original changed")
			verify := func() error {
				if _, err := os.Lstat(source); !errors.Is(err, os.ErrNotExist) {
					return changed
				}
				entry, err := os.Lstat(archive)
				if err != nil || !os.SameFile(original, entry) {
					return changed
				}
				return nil
			}
			proc := filepath.Join(base, "proc")
			if scenario == "active-core" {
				path := filepath.Join(base, "retained/bin/syswarden-core")
				writeFirewallRemovalProcessFixture(t, proc, "501", path, []string{path}, true)
			}
			scanned := false
			retained := func(proof func() error) (firewallRemovalProcessScanner, error) {
				scanner := newFirewallRemovalProcessScannerForTest(t, proc, filepath.Join(base, "syswarden/bin/syswarden-cli"), 999, "")
				scanner.readDir = func(path string) ([]os.DirEntry, error) {
					scanned = true
					if scenario == "changed-during-scan" {
						if err := os.Rename(archive, archive+".held"); err != nil {
							return nil, err
						}
						if err := os.WriteFile(archive, []byte(RemovalTombstoneRecord), 0600); err != nil {
							return nil, err
						}
					}
					return os.ReadDir(path)
				}
				return bindRetainedStandaloneProcessScanner(scanner, filepath.Join(base, "retained")), proof()
			}
			host := newFirewallRemovalTestHost(t, &fakeFirewallRemovalManager{}, false)
			host.classifyRuntime = func(bool) (serviceManagerState, error) { return serviceManagerOffline, nil }
			host.wireGuardInterface = func() (bool, error) { return false, nil }
			err = reattestErasedAPKBarrierServices(host, verify, retained)
			switch scenario {
			case "archived":
				if err != nil || !scanned {
					t.Fatal("closed successor did not attest processes", err)
				}
			case "missing-original", "changed-during-scan":
				if !errors.Is(err, changed) || scanned != (scenario == "changed-during-scan") {
					t.Fatal("missing or replaced original did not refuse at the observation boundary", err)
				}
			case "active-core":
				if !scanned || err == nil || !strings.Contains(err.Error(), "core is active as process 501") {
					t.Fatal("archived original admitted a running core", err)
				}
			}
		})
	}
}
