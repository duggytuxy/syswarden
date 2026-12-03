//go:build linux

package system

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// These fixtures enter after authenticated admission. They exercise the actual
// filesystem/controller state machine, not signatures or native acceptance.
type nativeRepairRecoveryControllerFixture struct {
	updateRoot, directory *pinnedServiceDirectory
	execution             nativeRepairExecution
	digest                string
	observation           nativeUpdateObservation
	registration          nativeRepairRegistration
	control               nativeRepairRecoveryControl
	calls                 []string
	refuse                string
	failure               error
	unrelated             string
}

func newNativeRepairRecoveryControllerFixture(t *testing.T) *nativeRepairRecoveryControllerFixture {
	t.Helper()
	f := &nativeRepairRecoveryControllerFixture{
		updateRoot: nativeRepairTestDirectory(t), directory: nativeRepairTestDirectory(t),
		execution: nativeRepairContractFixture(), failure: errors.New("test preservation custody refused"),
	}
	f.observation, f.registration = f.execution.Source.Observation, f.execution.Registration
	raw, err := apkExecutionJSON(f.execution)
	if err != nil {
		t.Fatal(err)
	}
	f.digest = apkTransitionDigest(raw)
	if err := writeAPKTransitionBytes(f.directory, "execution-plan.json", raw); err != nil {
		t.Fatal(err)
	}
	if err := nativeUpdateWrite(f.directory, "execution-approval.json", nativeRepairApproval{"syswarden-native-repair-approval/v1", f.digest, nativeRepairApprovalPurpose}); err != nil {
		t.Fatal(err)
	}
	f.unrelated = filepath.Join(t.TempDir(), "administrator.conf")
	if err := os.WriteFile(f.unrelated, []byte("unrelated administrator protection\n"), 0640); err != nil { // #nosec G306 -- Exact positive or adversarial permission metadata is required inside the private test fixture; changing it would invalidate the scenario.
		t.Fatal(err)
	}
	check := func(ctx context.Context, stage string) error {
		f.calls = append(f.calls, stage)
		if err := ctx.Err(); err != nil {
			return err
		}
		if f.refuse == stage {
			return f.failure
		}
		return nil
	}
	f.control = nativeRepairRecoveryControl{
		hold: func(ctx context.Context, execution nativeRepairExecution, positive bool) (*nativeRepairRecoveryCustody, error) {
			if err := check(ctx, "hold"); err != nil {
				return nil, err
			}
			if positive || execution.PreparationSHA256 != f.execution.PreparationSHA256 {
				t.Fatal("unattempted controller fixture was treated as native completion")
			}
			return &nativeRepairRecoveryCustody{
				observe: func(ctx context.Context) (nativeUpdateObservation, error) {
					return f.observation, check(ctx, "observe")
				},
				registration: func(ctx context.Context) (nativeRepairRegistration, error) {
					return f.registration, check(ctx, "registration")
				},
				revalidate: func(ctx context.Context) error { return check(ctx, "revalidate") },
				preserve:   func(ctx context.Context) error { return check(ctx, "preserve") },
				close: func() error {
					f.calls = append(f.calls, "close")
					return nil
				},
			}, nil
		},
		otherDebt: func(ctx context.Context, digest string) error {
			if digest != f.digest {
				t.Fatal("recovery exempted foreign execution debt")
			}
			return check(ctx, "other-debt")
		},
		completedDebt: func(ctx context.Context) error { return check(ctx, "completed-debt") },
	}
	return f
}

func (f *nativeRepairRecoveryControllerFixture) run(ctx context.Context, approval string) (*NativeRepairReview, error) {
	return recoverNativeRepairAfterAdmission(ctx, f.updateRoot, f.directory, f.digest, approval, f.execution, f.control)
}

func nativeRepairControllerFiles(t *testing.T, path string) map[string]string {
	t.Helper()
	entries, err := os.ReadDir(path)
	if err != nil {
		t.Fatal(err)
	}
	values := map[string]string{}
	for _, entry := range entries {
		raw, err := os.ReadFile(filepath.Join(path, entry.Name())) // #nosec G304 -- This path is confined to the test-owned temporary fixture or its deliberate replacement; it is not supplied by a running service or an administrator.
		if err != nil {
			t.Fatal(err)
		}
		values[entry.Name()] = string(raw)
	}
	return values
}

func (f *nativeRepairRecoveryControllerFixture) assertPreserved(t *testing.T, original map[string]string, unrelated os.FileInfo) {
	t.Helper()
	current := nativeRepairControllerFiles(t, f.directory.file.Name())
	for name, value := range original {
		if current[name] != value {
			t.Fatal("recovery rewrote original execution evidence", name)
		}
	}
	for _, name := range []string{nativeRepairHelper, nativeRepairSocket, "armed.json", "native-started.json", "native-result.json", "native-output.log", "terminal-closed.json"} {
		if _, existed := original[name]; existed {
			continue
		}
		if _, err := f.directory.root.Lstat(name); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("recovery created native replay or success evidence", name, err)
		}
	}
	if _, err := f.updateRoot.root.Lstat("active-hook"); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("recovery published a dispatcher", err)
	}
	info, err := os.Stat(f.unrelated)
	raw, readErr := os.ReadFile(f.unrelated)
	if err != nil || readErr != nil || !os.SameFile(info, unrelated) || info.Mode() != unrelated.Mode() || info.ModTime() != unrelated.ModTime() || string(raw) != "unrelated administrator protection\n" {
		t.Fatal("recovery changed unrelated administrator state", err, readErr)
	}
}

func TestNativeRepairRecoveryControllerReviewApprovalAndRetryWithoutReplay(t *testing.T) {
	for _, state := range []string{"exact", "wrong-approval", "retained-approval", "foreign-approval", "observation-changed", "registration-changed", "custody-refused", "other-debt", "preservation-interrupted", "final-debt", "cancelled"} {
		t.Run(state, func(t *testing.T) {
			f := newNativeRepairRecoveryControllerFixture(t)
			original := nativeRepairControllerFiles(t, f.directory.file.Name())
			unrelated, err := os.Stat(f.unrelated)
			if err != nil {
				t.Fatal(err)
			}
			review, err := f.run(t.Context(), "")
			if err != nil || review == nil || !review.ActivationAuthorityUnchanged {
				t.Fatal("exact review failed", err)
			}
			if !reflect.DeepEqual(original, nativeRepairControllerFiles(t, f.directory.file.Name())) || !reflect.DeepEqual(f.calls, []string{"hold", "observe", "registration", "revalidate", "other-debt", "close"}) {
				t.Fatal("review wrote state or changed preservation order", f.calls)
			}
			approval := review.SHA256
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			switch state {
			case "wrong-approval":
				approval = strings.Repeat("f", 64)
			case "retained-approval", "foreign-approval":
				raw := review.Record
				if state == "foreign-approval" {
					raw = []byte("{}\n")
				}
				if err := writeAPKTransitionBytes(f.directory, "recovery-approval.json", raw); err != nil {
					t.Fatal(err)
				}
			case "observation-changed":
				f.observation.HostSHA256 = strings.Repeat("e", 64)
			case "registration-changed":
				f.registration.State = "half-configured"
			case "custody-refused":
				f.refuse = "revalidate"
			case "other-debt":
				f.refuse = "other-debt"
			case "preservation-interrupted":
				f.refuse = "preserve"
			case "final-debt":
				f.refuse = "completed-debt"
			case "cancelled":
				cancel()
			}
			beforeApply := nativeRepairControllerFiles(t, f.directory.file.Name())
			f.calls = nil
			applied, err := f.run(ctx, approval)
			accepted := state == "exact" || state == "retained-approval"
			if (err == nil) != accepted || accepted && (applied == nil || applied.SHA256 != review.SHA256) || !accepted && applied != nil {
				t.Fatal("controller accepted unsupported recovery", state, err)
			}
			if state == "preservation-interrupted" {
				if !errors.Is(err, f.failure) {
					t.Fatal("preservation failure was lost", err)
				}
				if _, err := f.directory.root.Lstat("recovery-approval.json"); err != nil {
					t.Fatal("interrupted recovery lost its approved intent", err)
				}
				if _, err := f.directory.root.Lstat("recovery-closed.json"); !errors.Is(err, os.ErrNotExist) {
					t.Fatal("failed preservation published closure", err)
				}
				f.refuse = ""
				applied, err = f.run(ctx, approval)
				if err != nil || applied == nil || applied.SHA256 != review.SHA256 {
					t.Fatal("exact unattempted retry failed", err)
				}
				accepted = true
			}
			if accepted || state == "final-debt" {
				if _, err := f.directory.root.Lstat("recovery-closed.json"); err != nil {
					t.Fatal("bounded cancellation closure missing", err)
				}
				closed := nativeRepairControllerFiles(t, f.directory.file.Name())
				f.refuse, f.calls = "", nil
				if _, err := f.run(ctx, approval); err == nil || len(f.calls) != 0 || !reflect.DeepEqual(closed, nativeRepairControllerFiles(t, f.directory.file.Name())) {
					t.Fatal("closed cancellation replayed", err, f.calls)
				}
			} else if !reflect.DeepEqual(beforeApply, nativeRepairControllerFiles(t, f.directory.file.Name())) {
				t.Fatal("refused controller mutated execution state")
			}
			f.assertPreserved(t, original, unrelated)
		})
	}
}

func TestNativeRepairRecoveryControllerRefusesRetainedPartialEffectsBeforeCustody(t *testing.T) {
	for _, name := range []string{nativeRepairHelper, nativeRepairSocket, "armed.json", "native-started.json", "native-result.json", "native-hook-pre-remove.json", ".repair-retiring-unknown", "terminal-closed.json", "recovery-closed.json"} {
		t.Run(name, func(t *testing.T) {
			f := newNativeRepairRecoveryControllerFixture(t)
			if err := writeAPKTransitionBytes(f.directory, name, []byte("retained uncertain state\n")); err != nil {
				t.Fatal(err)
			}
			before := nativeRepairControllerFiles(t, f.directory.file.Name())
			unrelated, err := os.Stat(f.unrelated)
			if err != nil {
				t.Fatal(err)
			}
			if result, err := f.run(t.Context(), strings.Repeat("f", 64)); err == nil || result != nil || len(f.calls) != 0 {
				t.Fatal("partial native work entered recovery custody", err, f.calls)
			}
			if !reflect.DeepEqual(before, nativeRepairControllerFiles(t, f.directory.file.Name())) {
				t.Fatal("partial work was replayed, removed or relabeled")
			}
			f.assertPreserved(t, before, unrelated)
		})
	}
}
