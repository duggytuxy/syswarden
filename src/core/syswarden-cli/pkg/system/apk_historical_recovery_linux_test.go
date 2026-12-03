//go:build linux

package system

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func TestAPKHistoricalRecoveryRefusesAttemptedEffectsWithoutMutation(t *testing.T) {
	for _, name := range []string{"native-started.json", "native-child.json", "native-result.json", "native-hook-pre-commit.json", "native-hook-pre-upgrade.json", "native-hook-post-upgrade.json", "native-hook-post-commit.json", "launcher-custody.json", "intent-launcher-created-cli.json", "completed.json", "terminal-closed.json"} {
		for _, kind := range []string{"regular", "symlink", "directory"} {
			t.Run(name+"/"+kind, func(t *testing.T) {
				path := t.TempDir()
				directory, err := openExistingPinnedServiceDirectory(path)
				if err != nil {
					t.Fatal(err)
				}
				defer directory.close()
				if err := apkHistoricalUnattempted(directory); err != nil {
					t.Fatal(err)
				}
				selected := filepath.Join(path, name)
				switch kind {
				case "regular":
					err = os.WriteFile(selected, []byte("retained native evidence\n"), 0600)
				case "symlink":
					err = os.Symlink("absent-target", selected)
				case "directory":
					err = os.Mkdir(selected, 0700)
				}
				if err != nil {
					t.Fatal(err)
				}
				before, err := os.Lstat(selected)
				if err != nil {
					t.Fatal(err)
				}
				if err := apkHistoricalUnattempted(directory); err == nil {
					t.Fatal("attempted or ambiguous native effect admitted as unattempted")
				}
				after, err := os.Lstat(selected)
				if err != nil || apkTransitionStat(before.Sys().(*syscall.Stat_t)) != apkTransitionStat(after.Sys().(*syscall.Stat_t)) {
					t.Fatal("refusal changed retained evidence", err)
				}
			})
		}
	}
}

func TestAPKHistoricalRecoveryRequiresExactUnattemptedEvent(t *testing.T) {
	for _, state := range []string{"armed", "pre-dispatch-refused"} {
		for _, change := range []string{"none", "plan", "approval", "state", "schema", "accepted", "receipt", "observation", "fence", "handoff", "failure"} {
			t.Run(state+"/"+change, func(t *testing.T) {
				plan, effects, handoff, intentRaw, fencedRaw := apkHistoricalFenceFixture(t)
				handoffRaw, err := apkExecutionJSON(handoff)
				if err != nil {
					t.Fatal(err)
				}
				approval := strings.Repeat("c", 64)
				event := apkExecutionEvent{Schema: apkExecutionSchema, State: state, PlanSHA256: handoff.PlanSHA256, ApprovalSHA256: approval}
				if state == "armed" {
					event.SourceFenceSHA256 = apkTransitionDigest(fencedRaw)
					event.NativeHandoffSHA256 = apkTransitionDigest(handoffRaw)
				} else {
					event.Failure = "bounded pre-dispatch refusal"
				}
				switch change {
				case "plan":
					event.PlanSHA256 = strings.Repeat("d", 64)
				case "approval":
					event.ApprovalSHA256 = strings.Repeat("d", 64)
				case "state":
					event.State = "native-started"
				case "schema":
					event.Schema = "unknown"
				case "accepted":
					event.ProductAccepted = true
				case "receipt":
					event.LauncherReceiptSHA256 = strings.Repeat("d", 64)
				case "observation":
					event.ObservationSHA256 = strings.Repeat("d", 64)
				case "fence":
					event.SourceFenceSHA256 = strings.Repeat("d", 64)
				case "handoff":
					event.NativeHandoffSHA256 = strings.Repeat("d", 64)
				case "failure":
					if state == "armed" {
						event.Failure = "unexpected"
					} else {
						event.Failure = ""
					}
				}
				path := t.TempDir()
				eventRaw, err := apkExecutionJSON(event)
				if err != nil {
					t.Fatal(err)
				}
				records := map[string][]byte{"source-fence-intent.json": intentRaw, "source-fenced.json": fencedRaw, "native-handoff.json": handoffRaw, state + ".json": eventRaw}
				for name, content := range records {
					if err := os.WriteFile(filepath.Join(path, name), content, 0600); err != nil {
						t.Fatal(err)
					}
				}
				directory, err := openExistingPinnedServiceDirectory(path)
				if err != nil {
					t.Fatal(err)
				}
				defer directory.close()
				err = validateAPKHistoricalUnattemptedEvents(directory, handoff.PlanSHA256, approval, apkTransitionDigest(handoffRaw), plan, effects.Installed.CLI)
				if (err == nil) != (change == "none") {
					t.Fatal("unexpected unattempted event admission", err)
				}
				for name, expected := range records {
					actual, err := os.ReadFile(filepath.Join(path, name)) // #nosec G304 -- This path is confined to the test-owned temporary fixture or its deliberate replacement; it is not supplied by a running service or an administrator.
					if err != nil || !bytes.Equal(actual, expected) {
						t.Fatal("review changed original evidence", err)
					}
				}
			})
		}
	}
}

func TestAPKTransitionInventoryRejectsCandidateTriggers(t *testing.T) {
	for _, extra := range []string{"", "triggers = /usr/local/bin\n", "triggers = \n", "TrIgGeRs = /opt/syswarden/*\n"} {
		t.Run(strings.TrimSpace(extra), func(t *testing.T) {
			controls := apkTransitionFixtureControls()
			for i := range controls {
				if controls[i].header.Name == ".PKGINFO" {
					controls[i].content = append(controls[i].content, []byte(extra)...)
					controls[i].header.Size = int64(len(controls[i].content))
				}
			}
			wire := apkTransitionFixtureArchiveWithControls(t, apkTransitionFixtureMembers(), controls, true)
			file := openQualificationPayloadFixture(t, "candidate.apk", wire)
			if _, _, err := readAPKTransitionInventory(t.Context(), file); (err == nil) != (extra == "") {
				t.Fatal("candidate introduced unreviewed trigger metadata", err)
			}
		})
	}
}

// Changing to another permitted supplementary group models actual foreign
// directory authority without root, native package actions or mock metadata.
func TestAPKNativeHookDirectoryAuthorityRefusesActualSubstitution(t *testing.T) {
	for _, kind := range []string{"foreign-group", "directory-symlink"} {
		t.Run(kind, func(t *testing.T) {
			host := apkHookInventoryFixture(t)
			proposal, err := captureAPKNativeHooks(t.Context(), host)
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(host, apkTransitionGateDirectory)
			if kind == "foreign-group" {
				groups, err := os.Getgroups()
				if err != nil {
					t.Fatal(err)
				}
				other := -1
				for _, gid := range groups {
					if gid != os.Getegid() {
						other = gid
						break
					}
				}
				if other < 0 && os.Geteuid() == 0 {
					other = 1
				}
				if other < 0 {
					t.Skip("requires another permitted group or the isolated root fixture")
				}
				if err := os.Chown(path, -1, other); err != nil {
					t.Fatal(err)
				}
			} else {
				if err := os.Rename(path, path+".original"); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink("commit_hooks.d.original", path); err != nil {
					t.Fatal(err)
				}
			}
			before, err := os.Lstat(path)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := captureAPKNativeHooks(t.Context(), host); err == nil {
				t.Fatal("substituted native hook directory admitted")
			}
			if err := revalidateAPKNativeHookProposal(t.Context(), host, proposal); err == nil {
				t.Fatal("retained review admitted changed directory authority")
			}
			after, err := os.Lstat(path)
			if err != nil || apkTransitionStat(after.Sys().(*syscall.Stat_t)) != apkTransitionStat(before.Sys().(*syscall.Stat_t)) {
				t.Fatal("refusal changed original directory authority", err)
			}
		})
	}
}
