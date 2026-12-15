//go:build linux

package sshpolicy

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"reflect"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestSSHRestorationResynchronizationBoundsRuntimeInspection(t *testing.T) {
	x, s, image, original := restorationIssuedResumeFixture(t)
	observations, syncs := 0, 0
	observe := s.observe
	s.observe = func(ctx context.Context, expected []netip.AddrPort, guard func() error) (ListenerSummary, error) {
		observations++
		// The complete retained history must fit a fixed runtime-inspection budget.
		// Increasing the number of immutable records cannot add process inspections.
		if observations > 4 {
			return ListenerSummary{}, context.DeadlineExceeded
		}
		return observe(ctx, expected, guard)
	}
	ops := sshPublicationDefaults()
	ops.sync = func(file *os.File) error { syncs++; return file.Sync() }
	result, issued, resumed, err := resumeSSHRestorationExchange(t.Context(), s, x.plan.summary.PlanSHA256, x.recovery,
		digestBytes(sshQualifiedDebian13Manifest), digestBytes([]byte("synthetic qualified inputs")), &image, x.deps.checkParser, ops)
	if err != nil || !resumed || !result.ReloadObservationDurable || !reflect.DeepEqual(issued, AccessChallengePublication(original)) || observations < 3 || syncs < len(x.history)+2 {
		t.Fatal("immutable resynchronization exceeded the bounded live inspection budget", result, issued, resumed, observations, syncs, err)
	}
	x.assertHistory(t)
	if x.target.connections.Load() != 0 || x.jump.connections.Load() != 0 {
		t.Fatal("durability continuation performed controller authentication")
	}
}

func TestSSHRestorationResynchronizationRefusesLateChanges(t *testing.T) {
	parallelSSHFixture(t)
	for _, scenario := range []string{"runtime", "configuration", "issuance", "authority", "build"} {
		t.Run(scenario, func(t *testing.T) {
			x, s, image, _ := restorationIssuedResumeFixture(t)
			syncs := 0
			observe := s.observe
			s.observe = func(ctx context.Context, expected []netip.AddrPort, guard func() error) (ListenerSummary, error) {
				value, err := observe(ctx, expected, guard)
				if scenario == "runtime" && syncs != 0 {
					value.SocketsSHA256 = strings.Repeat("f", 64)
				}
				return value, err
			}
			check := func() error {
				if scenario == "build" && syncs != 0 {
					return ErrInventoryChanged
				}
				return x.deps.checkParser()
			}
			ops := sshPublicationDefaults()
			ops.sync = func(file *os.File) error {
				syncs++
				if err := file.Sync(); err != nil {
					return err
				}
				if syncs == 1 {
					switch scenario {
					case "configuration":
						x.f.write(MainPath, "# changed administrator configuration\n")
					case "issuance":
						x.f.write(sshJournalDirectory+"/"+sshRestoredAccessIssuanceName, string(image.data))
					case "authority":
						x.f.write(sshRestoredAccessAuthorityPath, "revoked synthetic restoration authority")
					}
				}
				return nil
			}
			result, issued, _, err := resumeSSHRestorationExchange(t.Context(), s, x.plan.summary.PlanSHA256, x.recovery,
				digestBytes(sshQualifiedDebian13Manifest), digestBytes([]byte("synthetic qualified inputs")), &image, check, ops)
			if err == nil || result != (RuntimeRecoverySummary{}) || !reflect.DeepEqual(issued, AccessChallengePublication{}) || syncs == 0 {
				t.Fatal("late drift accepted during immutable resynchronization", scenario, result, issued, syncs, err)
			}
			if scenario != "runtime" && syncs != 1 {
				t.Fatal("per-descriptor custody fence allowed a later synchronization", scenario, syncs)
			}
			x.assertHistory(t)
			for _, name := range []string{sshRestoredAccessEvidenceName, sshRestorationAcceptedName} {
				if _, err := readSSHPrivateChild(s.journal.directory, name, s.journal.uid, maxSSHAccessEvidenceBytes); !errors.Is(err, unix.ENOENT) {
					t.Fatal("refused resynchronization published fresh evidence", name, err)
				}
			}
		})
	}
}
