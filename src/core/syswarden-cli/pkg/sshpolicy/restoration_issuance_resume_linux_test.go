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
	"time"

	"golang.org/x/sys/unix"
)

func restorationIssuedResumeFixture(t *testing.T) (*restoredAccessFixtureState, *sshAccessSession, sshFileImage, sshAccessIssuanceResult) {
	t.Helper()
	x := observedRestoredAccessFixtureWithConsumption(t, true)
	issued, err := x.issue(t.Context(), digestBytes(x.request))
	if err != nil {
		t.Fatal(err)
	}
	x.reopen(t)
	image, err := readSSHPrivateChild(x.journal.directory, sshRestoredAccessIssuanceName, x.journal.uid, maxSSHAccessIssuanceBytes)
	if err != nil {
		t.Fatal(err)
	}
	s := restorationResumeFixtureSession(x)
	s.clock = func() time.Time { return x.now }
	return x, s, image, issued
}

func TestSSHRestorationResumeUnansweredIssuance(t *testing.T) {
	x, s, image, original := restorationIssuedResumeFixture(t)
	result, issued, resumed, err := resumeSSHRestorationExchange(t.Context(), s, x.plan.summary.PlanSHA256, x.recovery,
		digestBytes(sshQualifiedDebian13Manifest), digestBytes([]byte("synthetic qualified inputs")), &image, x.deps.checkParser, sshPublicationDefaults())
	if err != nil || !resumed || !result.ConfigurationRestored || !result.ReloadObservationDurable || !result.RecoveryRequired || result.RequestReturned ||
		!reflect.DeepEqual(issued, AccessChallengePublication(original)) {
		t.Fatal("unanswered exact issuance did not resume without a new challenge or reload", result, issued, resumed, err)
	}
	if x.target.connections.Load() != 0 || x.jump.connections.Load() != 0 {
		t.Fatal("continuation performed controller authentication")
	}
	if _, err := x.issue(t.Context(), digestBytes(x.request)); err == nil {
		t.Fatal("ordinary issuer replaced the continued challenge")
	}
	x.reopen(t)
	receipt := x.receipt(t, sshAccessIssuanceResult(issued))
	recorded, err := x.record(t.Context(), issued.IssuanceSHA256, receipt)
	if err != nil || !recorded.RecordDurable || x.target.connections.Load() == 0 {
		t.Fatal("resumed issuance did not require independent fresh authentication", recorded, err)
	}
	x.reopen(t)
	after, err := readSSHPrivateChild(x.journal.directory, sshRestoredAccessIssuanceName, x.journal.uid, maxSSHAccessIssuanceBytes)
	if err != nil || !reflect.DeepEqual(image, after) {
		t.Fatal("resumption rewrote or replaced the original issuance", err)
	}
	x.assertHistory(t)
	s.journal = x.journal
	if _, _, _, err := resumeSSHRestorationExchange(t.Context(), s, x.plan.summary.PlanSHA256, x.recovery,
		digestBytes(sshQualifiedDebian13Manifest), digestBytes([]byte("synthetic qualified inputs")), &image, x.deps.checkParser, sshPublicationDefaults()); err == nil {
		t.Fatal("recorded receipt allowed another restoration exchange")
	}
}

func TestSSHRestorationResumeIssuanceRefusesInvalidOrLateState(t *testing.T) {
	parallelSSHFixture(t)
	for _, scenario := range []string{"expired", "revoked", "occupied-receipt", "occupied-terminal", "replaced-issuance", "changed-generation", "cancelled", "file-sync", "directory-sync", "late-expiry", "late-clock-regression", "late-revocation"} {
		t.Run(scenario, func(t *testing.T) {
			x, s, image, original := restorationIssuedResumeFixture(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			ops := sshPublicationDefaults()
			syncs := 0
			ops.sync = func(file *os.File) error {
				syncs++
				if scenario == "file-sync" {
					return unix.EIO
				}
				if syncs == 1 {
					switch scenario {
					case "late-expiry":
						x.now = x.now.Add(2 * time.Minute)
					case "late-clock-regression":
						x.now = x.now.Add(-time.Second)
					case "late-revocation":
						x.f.write(sshRestoredAccessAuthorityPath, "revoked synthetic restoration authority")
					}
				}
				return file.Sync()
			}
			switch scenario {
			case "expired":
				x.now = x.now.Add(2 * time.Minute)
			case "revoked":
				x.f.write(sshRestoredAccessAuthorityPath, "revoked synthetic restoration authority")
			case "occupied-receipt":
				if _, err := x.record(t.Context(), original.IssuanceSHA256, x.receipt(t, original)); err != nil {
					t.Fatal(err)
				}
				x.reopen(t)
				s.journal = x.journal
			case "occupied-terminal":
				x.f.write(sshJournalDirectory+"/"+sshRestorationAcceptedName, "{}")
			case "replaced-issuance":
				name := x.f.path(sshJournalDirectory + "/" + sshRestoredAccessIssuanceName)
				if err := os.Rename(name, name+".original"); err != nil {
					t.Fatal(err)
				}
				x.f.write(sshJournalDirectory+"/"+sshRestoredAccessIssuanceName, string(image.data))
			case "changed-generation":
				observe := s.observe
				s.observe = func(ctx context.Context, expected []netip.AddrPort, guard func() error) (ListenerSummary, error) {
					got, err := observe(ctx, expected, guard)
					got.SocketsSHA256 = strings.Repeat("f", 64)
					return got, err
				}
			case "cancelled":
				cancel()
			case "directory-sync":
				s.journal.syncDirectory = func(*os.File) error { return unix.EIO }
			}
			result, issued, _, err := resumeSSHRestorationExchange(ctx, s, x.plan.summary.PlanSHA256, x.recovery,
				digestBytes(sshQualifiedDebian13Manifest), digestBytes([]byte("synthetic qualified inputs")), &image, x.deps.checkParser, ops)
			if err == nil || result != (RuntimeRecoverySummary{}) || !reflect.DeepEqual(issued, AccessChallengePublication{}) {
				t.Fatal("unsafe or uncertain issuance continuation accepted", result, issued, err)
			}
			if scenario != "file-sync" && scenario != "directory-sync" && !strings.HasPrefix(scenario, "late-") && syncs != 0 {
				t.Fatal("early refused state synchronized history")
			}
			x.assertHistory(t)
			if scenario != "occupied-receipt" {
				if _, err := readSSHPrivateChild(s.journal.directory, sshRestoredAccessEvidenceName, s.journal.uid, maxSSHAccessEvidenceBytes); !errors.Is(err, unix.ENOENT) {
					t.Fatal("refused continuation published access evidence", err)
				}
			}
		})
	}
}
