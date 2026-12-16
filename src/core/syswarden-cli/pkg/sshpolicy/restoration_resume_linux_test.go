//go:build linux

package sshpolicy

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func restorationResumeFixtureSession(x *restoredAccessFixtureState) *sshAccessSession {
	return &sshAccessSession{journal: x.journal, parser: x.deps.parserDigest, run: x.run, observe: x.observe, authority: x.authority}
}

func TestSSHRestorationResumeAfterQualifiedObservation(t *testing.T) {
	x := observedRestoredAccessFixtureWithConsumption(t, true)
	// Simulate a different invocation reopening the exact post-reload records.
	x.reopen(t)
	syncs := 0
	ops := sshPublicationDefaults()
	ops.sync = func(file *os.File) error { syncs++; return file.Sync() }
	result, resumed, err := resumeSSHRestorationObservation(t.Context(), restorationResumeFixtureSession(x), x.plan.summary.PlanSHA256, x.recovery,
		digestBytes(sshQualifiedDebian13Manifest), digestBytes([]byte("synthetic qualified inputs")), x.deps.checkParser, ops)
	if err != nil || !resumed || !result.ConfigurationRestored || !result.IntentDurable || !result.ReloadObservationDurable ||
		!result.RecoveryRequired || result.RequestReturned || result.RuntimeActivated || result.AccessVerified || syncs < len(x.history)+2 {
		t.Fatal("qualified observation did not resume with explicit durability and no replay claim", result, resumed, syncs, err)
	}
	x.assertHistory(t)
	if x.target.connections.Load() != 0 || x.jump.connections.Load() != 0 {
		t.Fatal("resume authenticated instead of the controller")
	}
	// The unchanged exchange writer still requires independent fresh access.
	issued, err := x.issue(t.Context(), digestBytes(x.request))
	if err != nil || !issued.IssuanceDurable {
		t.Fatal(issued, err)
	}
	x.reopen(t)
	receipt := x.receipt(t, issued)
	proof, err := x.record(t.Context(), issued.IssuanceSHA256, receipt)
	if err != nil || !proof.RecordDurable || x.target.connections.Load() == 0 {
		t.Fatal("resumed exchange did not require real fresh controller authentication", proof, err)
	}
	x.assertHistory(t)
}

func TestSSHRestorationResumeRefusesUnprovedOrOccupiedState(t *testing.T) {
	parallelSSHFixture(t)
	for _, scenario := range []string{"legacy", "missing-observation", "missing-reload", "missing-phase", "wrong-build", "wrong-inputs", "wrong-plan", "wrong-recovery", "changed-process", "changed-sockets", "issuance", "receipt", "terminal", "unknown-record", "cancelled"} {
		t.Run(scenario, func(t *testing.T) {
			x := observedRestoredAccessFixtureWithConsumption(t, scenario != "legacy")
			build, inputs := digestBytes(sshQualifiedDebian13Manifest), digestBytes([]byte("synthetic qualified inputs"))
			plan, recovery := x.plan.summary.PlanSHA256, x.recovery
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			switch scenario {
			case "missing-observation", "missing-reload", "missing-phase":
				name := sshRuntimeRecoveryObservationName
				if scenario == "missing-reload" {
					name = sshRuntimeRecoveryReloadName
				}
				if scenario == "missing-phase" {
					name = sshRuntimeRecoveryPhase(2, true)
				}
				if err := os.Remove(x.f.path(sshJournalDirectory + "/" + name)); err != nil {
					t.Fatal(err)
				}
			case "wrong-build":
				build = strings.Repeat("f", 64)
			case "wrong-inputs":
				inputs = strings.Repeat("f", 64)
			case "wrong-plan":
				plan = strings.Repeat("f", 64)
			case "wrong-recovery":
				recovery = strings.Repeat("f", 64)
			case "issuance", "receipt":
				issued, err := x.issue(t.Context(), digestBytes(x.request))
				if err != nil {
					t.Fatal(err)
				}
				x.reopen(t)
				if scenario == "receipt" {
					if _, err := x.record(t.Context(), issued.IssuanceSHA256, x.receipt(t, issued)); err != nil {
						t.Fatal(err)
					}
					x.reopen(t)
				}
			case "terminal", "unknown-record":
				name := sshRestorationAcceptedName
				if scenario == "unknown-record" {
					name = "unrecognized.json"
				}
				x.f.write(sshJournalDirectory+"/"+name, "{}")
			case "cancelled":
				cancel()
			}
			s := restorationResumeFixtureSession(x)
			if scenario == "changed-process" || scenario == "changed-sockets" {
				original := s.observe
				s.observe = func(ctx context.Context, expected []netip.AddrPort, guard func() error) (ListenerSummary, error) {
					got, err := original(ctx, expected, guard)
					if scenario == "changed-process" {
						got.Process.IdentitySHA256 = strings.Repeat("c", 64)
					} else {
						got.SocketsSHA256 = strings.Repeat("d", 64)
					}
					return got, err
				}
			}
			ops := sshPublicationDefaults()
			ops.sync = func(*os.File) error { t.Fatal("refused continuation synchronized state"); return unix.EIO }
			result, _, err := resumeSSHRestorationObservation(ctx, s, plan, recovery, build, inputs, x.deps.checkParser, ops)
			if err == nil || result != (RuntimeRecoverySummary{}) {
				t.Fatal("unproved continuation accepted", result, err)
			}
		})
	}
}

func TestSSHRestorationResumeSyncFailureAndLateDriftPreserveHistory(t *testing.T) {
	parallelSSHFixture(t)
	for _, scenario := range []string{"file-sync", "directory-sync", "generation-drift", "record-drift"} {
		t.Run(scenario, func(t *testing.T) {
			x := observedRestoredAccessFixtureWithConsumption(t, true)
			s := restorationResumeFixtureSession(x)
			changed := false
			original := s.observe
			s.observe = func(ctx context.Context, expected []netip.AddrPort, guard func() error) (ListenerSummary, error) {
				got, err := original(ctx, expected, guard)
				if changed && scenario == "generation-drift" {
					got.SocketsSHA256 = strings.Repeat("d", 64)
				}
				return got, err
			}
			ops := sshPublicationDefaults()
			ops.sync = func(file *os.File) error {
				if scenario == "file-sync" {
					return unix.EIO
				}
				if !changed && scenario == "record-drift" {
					image, err := readSSHPrivateChild(x.journal.directory, sshRuntimeRecoveryObservationName, x.journal.uid, maxSSHJournalBytes)
					if err != nil {
						return err
					}
					var record sshRuntimeRecoveryObservation
					if err := json.Unmarshal(image.data, &record); err != nil {
						return err
					}
					record.Environment = strings.Repeat("c", 64)
					wire, err := json.Marshal(record)
					if err != nil {
						return err
					}
					x.f.write(sshJournalDirectory+"/"+sshRuntimeRecoveryObservationName, string(wire))
				}
				changed = true
				return file.Sync()
			}
			if scenario == "directory-sync" {
				x.journal.syncDirectory = func(*os.File) error { return unix.EIO }
			}
			result, resumed, err := resumeSSHRestorationObservation(t.Context(), s, x.plan.summary.PlanSHA256, x.recovery,
				digestBytes(sshQualifiedDebian13Manifest), digestBytes([]byte("synthetic qualified inputs")), x.deps.checkParser, ops)
			if err == nil || !resumed || result != (RuntimeRecoverySummary{}) {
				t.Fatal("uncertain continuation accepted", result, resumed, err)
			}
			if scenario != "record-drift" {
				x.assertHistory(t)
			}
			for _, name := range []string{sshRestoredAccessIssuanceName, sshRestoredAccessEvidenceName, sshRestorationAcceptedName} {
				if _, err := readSSHPrivateChild(x.journal.directory, name, x.journal.uid, maxSSHJournalBytes); !errors.Is(err, unix.ENOENT) {
					t.Fatal("failed resync published completion", name, err)
				}
			}
		})
	}
}
