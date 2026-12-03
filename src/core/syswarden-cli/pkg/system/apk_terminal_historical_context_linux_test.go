//go:build linux

package system

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// This fixture uses authenticated inert effect records and the actual OpenRC
// historical directory observer. It grants no native execution or host authority.
func apkTerminalHistoricalContextFixture(t *testing.T) (*verifiedPreparedAPKTransition, nativeOpenRCObserver, nativeActivationBindingPlan, []byte, func(context.Context) (nativeActivationPolicyObservation, error)) {
	t.Helper()
	prepared, binding, _, _ := apkTerminalLifecycleFixture(t)
	host, historical := nativeInactiveHistoricalFixture(t)
	original := binding.plan
	original.Installed = historical.Installed
	original.InstalledVersion = historical.InstalledVersion
	original.HistoricalSource = historical.HistoricalSource
	original.RuntimePolicy = inactivePolicyFixture()
	original.Schema = original.RuntimePolicy.effectSchema()
	ctx, err := withNativeInactiveHistorical(t.Context(), host.root, original)
	if err != nil {
		t.Fatal(err)
	}
	original.HostObservationSHA256, err = observeNativeInactiveOpenRCWith(ctx, host)
	if err != nil {
		t.Fatal(err)
	}
	prepared.services.hostRoot = host.root
	prepared.plan.InstalledVersion = original.InstalledVersion
	prepared.plan.InstalledCLISHA256 = original.Installed.CLI.SHA256
	prepared.plan.Policy = original.RuntimePolicy
	prepared.plan.HistoricalSource = original.HistoricalSource
	raw, err := apkExecutionJSON(original)
	if err != nil {
		t.Fatal(err)
	}
	prepared.plan.EffectPlanSHA256 = apkTransitionDigest(raw)
	policy := func(check context.Context) (nativeActivationPolicyObservation, error) {
		return captureNativeInactivePolicyWith(check, func(ctx context.Context) (apkTransitionPolicyBinding, error) {
			return original.RuntimePolicy, ctx.Err()
		}, func(ctx context.Context) (string, error) { return observeNativeInactiveOpenRCWith(ctx, host) })
	}
	return prepared, host, original, raw, policy
}

func TestAPKTerminalHistoricalContextPreservesExactAdmissionAcrossChecks(t *testing.T) {
	prepared, host, original, raw, policy := apkTerminalHistoricalContextFixture(t)
	if _, err := policy(t.Context()); err == nil {
		t.Fatal("plain host observation adopted historical directories")
	}
	installedCalls := 0
	boundary, err := openAPKTerminalLifecycleWith(t.Context(), prepared, func() ([]byte, error) { return bytes.Clone(raw), nil }, policy, func(ctx context.Context) error {
		installedCalls++
		present, err := nativeInactiveHistoricalSource(ctx, host)
		if err != nil || !present {
			return errors.Join(errors.New("terminal installed check lost original historical authority"), err)
		}
		return ctx.Err()
	})
	if err != nil {
		t.Fatal(err)
	}
	defer boundary.Close()
	// Both ordinary caller contexts and the identical explicit context must work.
	explicit, err := withNativeInactiveHistorical(t.Context(), host.root, original)
	if err != nil {
		t.Fatal(err)
	}
	for _, ctx := range []context.Context{context.Background(), t.Context(), explicit} {
		if err := boundary.AttestResult(ctx); err != nil {
			t.Fatal("terminal revalidation lost exact historical admission", err)
		}
	}
	if installedCalls != 4 {
		t.Fatal("terminal checks omitted installed verification", installedCalls)
	}
	if t.Context().Value(nativeInactiveHistoricalKey{}) != nil {
		t.Fatal("terminal evidence escaped into the caller context")
	}
}

func TestAPKTerminalHistoricalContextRefusesSourceHostAndDirectoryDrift(t *testing.T) {
	for _, change := range []string{"record", "prepared-source", "invalid-source", "foreign-host-context", "foreign-source-context", "foreign-runtime-context", "host-root", "directory-data", "directory-identity", "during-installed"} {
		t.Run(change, func(t *testing.T) {
			prepared, host, original, raw, policy := apkTerminalHistoricalContextFixture(t)
			installedCalls := 0
			mutateDuringInstalled := false
			boundary, err := openAPKTerminalLifecycleWith(t.Context(), prepared, func() ([]byte, error) { return bytes.Clone(raw), nil }, policy, func(ctx context.Context) error {
				installedCalls++
				if mutateDuringInstalled {
					nativeOpenRCWrite(t, host, "var/lib/syswarden/ui/data.json", "{}\n", 0600)
				}
				return ctx.Err()
			})
			if err != nil {
				t.Fatal(err)
			}
			defer boundary.Close()
			ctx := t.Context()
			switch change {
			case "record":
				raw = append(raw, ' ')
			case "prepared-source", "invalid-source":
				changed := *original.HistoricalSource
				changed.RegistrationSHA256 = strings.Repeat("c", 64)
				if change == "invalid-source" {
					changed.Contract = "unrecognized"
					original.HistoricalSource = &changed
					prepared.plan.HistoricalSource = &changed
					raw, err = apkExecutionJSON(original)
					if err != nil {
						t.Fatal(err)
					}
					prepared.plan.EffectPlanSHA256 = apkTransitionDigest(raw)
				} else {
					prepared.plan.HistoricalSource = &changed
				}
				if _, err := openAPKTerminalLifecycleWith(ctx, prepared, func() ([]byte, error) { return raw, nil }, policy, func(ctx context.Context) error { return ctx.Err() }); err == nil {
					t.Fatal("terminal accepted mismatched or invalid original source")
				}
				return
			case "foreign-host-context":
				ctx, err = withNativeInactiveHistorical(ctx, t.TempDir(), original)
			case "foreign-source-context":
				changed := *original.HistoricalSource
				changed.RegistrationSHA256 = strings.Repeat("c", 64)
				original.HistoricalSource = &changed
				ctx, err = withNativeInactiveHistorical(ctx, host.root, original)
			case "foreign-runtime-context":
				original.Installed.Directory.Inode++
				ctx, err = withNativeInactiveHistorical(ctx, host.root, original)
			case "host-root":
				other, _ := nativeInactiveHistoricalFixture(t)
				boundary.policy = func(check context.Context) (nativeActivationPolicyObservation, error) {
					return captureNativeInactivePolicyWith(check, func(ctx context.Context) (apkTransitionPolicyBinding, error) {
						return original.RuntimePolicy, ctx.Err()
					}, func(ctx context.Context) (string, error) { return observeNativeInactiveOpenRCWith(ctx, other) })
				}
			case "directory-data":
				nativeOpenRCWrite(t, host, "var/lib/syswarden/ui/data.json", "{}\n", 0600)
			case "directory-identity":
				ui := filepath.Join(host.root, "var/lib/syswarden/ui")
				if err := os.Rename(ui, ui+"-original"); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(ui, 0750); err != nil {
					t.Fatal(err)
				}
				if err := os.Chmod(ui, 0750); err != nil { // #nosec G302 -- Exact positive or adversarial permission metadata is required inside the private test fixture; changing it would invalidate the scenario.
					t.Fatal(err)
				}
				if err := os.Remove(ui + "-original"); err != nil {
					t.Fatal(err)
				}
			case "during-installed":
				mutateDuringInstalled = true
			}
			if err != nil {
				t.Fatal("conflict fixture is invalid", err)
			}
			if err := boundary.AttestResult(ctx); err == nil {
				t.Fatal("terminal accepted historical authority or host drift")
			}
			if change != "during-installed" && installedCalls != 1 {
				t.Fatal("terminal continued installed verification after failed admission")
			}
		})
	}
}

func TestAPKTerminalFinalizationRejectsAmbientHistoricalAuthority(t *testing.T) {
	for _, ambient := range []bool{false, true} {
		t.Run(map[bool]string{false: "plain-context", true: "historical-context"}[ambient], func(t *testing.T) {
			f, _ := apkTerminalCompleteFixtureWithSetup(t, func(_ *authenticatedAPKCandidate, s *apkTransitionServices) { apkInactiveTestSource(t, s) })
			observations := 0
			factory := func(ctx context.Context, p *verifiedPreparedAPKTransition) (apkTerminalBoundary, error) {
				return openAPKTerminalLifecycleWith(ctx, p, apkTerminalEffectReader(p), func(ctx context.Context) (nativeActivationPolicyObservation, error) {
					observations++
					if ctx.Value(nativeInactiveHistoricalKey{}) != nil {
						t.Fatal("ordinary terminal policy inherited historical authority")
					}
					verify := func(ctx context.Context) error { return ctx.Err() }
					return nativeActivationPolicyObservation{binding: inactivePolicyFixture(), hostSHA256: strings.Repeat("a", 64), revalidate: verify, verifyPolicy: verify}, ctx.Err()
				}, func(ctx context.Context) error {
					return p.capability.verifyInstalledAt(ctx, f.services.hostRoot, apkInactiveTestID(t, os.Geteuid()), apkInactiveTestID(t, os.Getegid()))
				})
			}
			ctx := t.Context()
			if ambient {
				_, original := nativeInactiveHistoricalFixture(t)
				var err error
				ctx, err = withNativeInactiveHistorical(ctx, f.services.hostRoot, original)
				if err != nil {
					t.Fatal(err)
				}
			}
			err := finalizeAPKTransitionWith(ctx, f.review.PlanSHA256, f.candidate.keys, f.candidate.attestInstalled, f.services, factory)
			if (err == nil) != !ambient {
				t.Fatal("terminal finalization did not enforce original historical scope", err)
			}
			assertAPKExecutionState(t, f, "terminal-closed", !ambient)
			if ambient && observations != 0 || !ambient && observations < 2 {
				t.Fatal("terminal policy did not repeat checks or received ambient authority", observations)
			}
			if f.calls != 1 {
				t.Fatal("terminal finalization replayed native execution")
			}
		})
	}
}
