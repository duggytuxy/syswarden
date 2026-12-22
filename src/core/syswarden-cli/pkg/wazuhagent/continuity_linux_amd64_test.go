//go:build linux && amd64

package wazuhagent

import (
	"context"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestFirstInstallRejectsInWindowClockRollback(t *testing.T) {
	for _, phase := range []string{"preview", "approval", "preflight", "handoff"} {
		t.Run(phase, func(t *testing.T) {
			f := newFirstInstall(t, "deb")
			f.clock = f.clock.Add(500 * time.Millisecond)
			token := f.token
			if phase == "preview" {
				token = ""
			}
			copyArchive := f.engine.copy
			f.engine.copy = func(dir *os.File, a artifact, uid uint32) (*os.File, error) {
				if phase == "preview" || phase == "approval" {
					f.clock = f.clock.Add(-time.Nanosecond)
				} else {
					// Later regressions stay ahead of the first observation.
					f.clock = f.clock.Add(time.Second)
				}
				return copyArchive(dir, a, uid)
			}
			f.preflight = func() error {
				if phase == "preflight" {
					f.clock = f.clock.Add(-time.Nanosecond)
				}
				return nil
			}
			run := f.engine.run
			f.engine.run = func(ctx context.Context, plan review, file *os.File, check bool, confirm func() error) error {
				if !check && phase == "handoff" {
					f.clock = f.clock.Add(-time.Nanosecond)
				}
				return run(ctx, plan, file, check, confirm)
			}
			text, err := f.attempt(t.Context(), token)
			if !errors.Is(err, errStale) || strings.Contains(text, "--approve-plan") || strings.Contains(text, " installed.") {
				t.Fatal("backward wall clock step accepted", err)
			}
			var calls []string
			if phase == "preflight" || phase == "handoff" {
				calls = []string{"check"}
			}
			if !slices.Equal(f.calls, calls) || errors.Is(err, errPending) != (phase == "handoff") {
				t.Fatal("unexpected native action or recovery state", f.calls, err)
			}
			if phase == "handoff" {
				f.assertFiles(intentName)
			} else {
				f.assertFiles()
			}
		})
	}
}

func TestFirstInstallRechecksReviewAfterLockInspection(t *testing.T) {
	for _, change := range []string{"partial rollback", "expiry", "lock lost"} {
		t.Run(change, func(t *testing.T) {
			f := newFirstInstall(t, "rpm")
			run := f.engine.run
			checked := false
			want := errStale
			if change == "lock lost" {
				want = errGuard
			}
			f.engine.run = func(ctx context.Context, plan review, file *os.File, check bool, confirm func() error) error {
				if check {
					return run(ctx, plan, file, check, confirm)
				}
				start := f.clock
				f.clock = start.Add(2 * time.Second)
				return confirmNativeLock(confirm, func() bool {
					checked = true
					switch change {
					case "partial rollback":
						f.clock = start.Add(time.Second)
					case "expiry":
						f.clock = time.Unix(plan.ValidUntil, 0)
					case "lock lost":
						return false
					}
					return true
				})
			}
			text, err := f.attempt(t.Context(), f.token)
			if !checked || !errors.Is(err, errPending) || !errors.Is(err, want) ||
				strings.Contains(text, " installed.") || !slices.Equal(f.calls, []string{"check"}) {
				t.Fatal("invalid lock handoff accepted", err)
			}
			f.assertFiles(intentName)
		})
	}
}

func TestFirstInstallRegisteredObservationRequiresContinuity(t *testing.T) {
	for _, change := range []string{"canceled", "policy", "host", "inspection", "late cancellation", "late policy", "stage appeared", "stage replaced", "new intent", "new result"} {
		t.Run(change, func(t *testing.T) {
			f := newFirstInstall(t, "rpm")
			f.host.Version, f.host.ConfigPresent = nativeVersion, true
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			want := errStale
			if change == "stage appeared" {
				stage := f.engine.stage
				first := true
				f.engine.stage = func() (*os.File, error) {
					if first {
						first = false
						return nil, os.ErrNotExist
					}
					return stage()
				}
			}
			var record string
			inspections := 0
			f.engine.inspect = func(context.Context) (Host, error) {
				inspections++
				observed := f.host
				if inspections == 1 {
					switch change {
					case "canceled":
						want = context.Canceled
						cancel()
					case "policy":
						want, f.guardErr = os.ErrPermission, os.ErrPermission
					case "host":
						f.host.ConfigPresent = false
					}
					return observed, nil
				}
				switch change {
				case "inspection":
					return Host{}, os.ErrPermission
				case "late cancellation":
					want = context.Canceled
					cancel()
				case "late policy":
					want, f.guardErr = os.ErrPermission, os.ErrPermission
				case "stage replaced":
					f.activeDir = t.TempDir()
				case "new intent", "new result":
					want, record = errPending, intentName
					if change == "new result" {
						record = outcomeName
					}
					if err := fixtureRoot(t, f.dir).WriteFile(record, f.request, 0600); err != nil {
						t.Fatal(err)
					}
				}
				return observed, nil
			}
			text, err := f.attempt(ctx, "")
			if !errors.Is(err, want) || text != "" || len(f.calls) != 0 || f.file != nil {
				t.Fatal("stale registration reported or package action attempted", err)
			}
			if record != "" {
				f.assertFiles(record)
			} else {
				f.assertFiles()
			}
		})
	}
}

func TestFirstInstallRegisteredObservationPinsCompletedRecords(t *testing.T) {
	for _, name := range []string{intentName, outcomeName} {
		t.Run(name, func(t *testing.T) {
			f := newFirstInstall(t, "deb")
			if _, err := f.attempt(t.Context(), f.token); err != nil {
				t.Fatal(err)
			}
			root := fixtureRoot(t, f.dir)
			inspections := 0
			f.engine.inspect = func(context.Context) (Host, error) {
				inspections++
				if inspections == 2 {
					raw, err := root.ReadFile(name)
					if err != nil {
						t.Fatal(err)
					}
					if err := root.WriteFile("copy", raw, 0600); err != nil {
						t.Fatal(err)
					}
					if err := root.Rename("copy", name); err != nil {
						t.Fatal(err)
					}
				}
				return f.host, nil
			}
			text, err := f.attempt(t.Context(), "")
			if inspections != 2 || !errors.Is(err, errPending) || text != "" || !slices.Equal(f.calls, []string{"check", "apply"}) {
				t.Fatal("registration accepted a substituted record", err)
			}
			f.assertFiles(intentName, outcomeName)
		})
	}
}
