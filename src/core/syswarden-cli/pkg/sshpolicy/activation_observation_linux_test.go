//go:build linux

package sshpolicy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"reflect"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestSSHActivationReloadObservationDurableNoReplay(t *testing.T) {
	f, plan, deps, journal := ownedPublicationFixture(t)
	observed := restoringReloadObservationFixture(t)
	calls := 0
	bindRecovery := observedRecoveryBinder(t, observed, &calls)
	bind := func(ctx context.Context, guard func() error) (sshActivationLease, error) {
		return bindRecovery(ctx, guard, nil)
	}
	result, err := attemptSSHActivation(t.Context(), journal, plan.summary.PlanSHA256, deps.parserDigest, deps.run, deps.checkParser, bind)
	if err != nil || !result.RequestReturned || !result.ObservationDurable || !lowerDigest.MatchString(result.ObservationSHA256) || !result.RecoveryRequired || calls != 1 {
		t.Fatal(result, calls, err)
	}
	if err := journal.Close(); err != nil {
		t.Fatal(err)
	}
	journal = fixtureJournal(t, f)
	a, err := inspectSSHActivationAccessHistory(journal, plan.summary.PlanSHA256, deps.parserDigest, nil, nil)
	if err != nil || a.observation == nil || digestBytes(a.observation.data) != result.ObservationSHA256 {
		t.Fatal("forward observation was not durably bound", err)
	}
	if _, err := observeSSHOwnedRecordSet(journal, true); err == nil {
		t.Fatal("legacy observer adopted forward runtime evidence")
	}
	if _, err := attemptSSHActivation(t.Context(), journal, plan.summary.PlanSHA256, deps.parserDigest, deps.run, deps.checkParser, bind); err == nil || calls != 1 {
		t.Fatal("observed activation allowed replay", calls, err)
	}
	if err := journal.requireNoSSHActivation(); err == nil {
		t.Fatal("forward observation removed file-only rollback fence")
	}
}

func TestSSHActivationReloadObservationUncertainSyncRetained(t *testing.T) {
	f, plan, deps, journal := ownedPublicationFixture(t)
	observed := restoringReloadObservationFixture(t)
	calls, syncs := 0, 0
	journal.syncDirectory = func(directory *os.File) error {
		syncs++
		if syncs == 2 {
			return unix.EIO
		}
		return directory.Sync()
	}
	bindRecovery := observedRecoveryBinder(t, observed, &calls)
	bind := func(ctx context.Context, guard func() error) (sshActivationLease, error) {
		return bindRecovery(ctx, guard, nil)
	}
	result, err := attemptSSHActivation(t.Context(), journal, plan.summary.PlanSHA256, deps.parserDigest, deps.run, deps.checkParser, bind)
	if !errors.Is(err, unix.EIO) || !result.RequestReturned || result.ObservationDurable || !result.RecoveryRequired || calls != 1 {
		t.Fatal(result, calls, err)
	}
	if err := journal.Close(); err != nil {
		t.Fatal(err)
	}
	journal = fixtureJournal(t, f)
	image, err := readSSHActivationObservationImage(journal)
	if err != nil || image == nil {
		t.Fatal("uncertain write lost its evidence", err)
	}
	if _, err := attemptSSHActivation(t.Context(), journal, plan.summary.PlanSHA256, deps.parserDigest, deps.run, deps.checkParser, bind); err == nil || calls != 1 {
		t.Fatal("uncertain observation permitted replay", err)
	}
}

// The protected filesystem fixture supplies a synthetic observed generation;
// the separate native oracle must qualify the real binder and installed build.
func addSSHForwardObservationFixture(t *testing.T, x *sshIssuanceFixture) sshFileImage {
	t.Helper()
	var record sshActivationObservation
	_, err := withSSHActivationAssessment(t.Context(), x.journal, x.plan.summary.PlanSHA256, x.deps.parserDigest,
		x.run, x.deps.checkParser, x.observe, func(_ context.Context, a *sshActivationAssessment, summary ActivationAssessment, guard func() error) error {
			process, err := sshActivationDigest(summary.Endpoints.Listeners.Process)
			if err != nil {
				return err
			}
			publication, err := sshActivationDigest(a.owned.inventory)
			if err != nil {
				return err
			}
			record = sshActivationObservation{1, sshActivationObservationPurpose, a.owned.prepared.Transaction, a.owned.prepared.PlanSHA256,
				x.deps.parserDigest, digestBytes(a.intent.data), sshImageDigest(a.intent), publication, a.target,
				sshRuntimeRecoveryObservationMethod, process, strings.Repeat("c", 64), summary.Endpoints.Listeners.SocketsSHA256, "", "", "", ""}
			return guard()
		})
	if err != nil {
		t.Fatal(err)
	}
	wire, err := json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	image, err := x.journal.writeRecordImage(sshActivationObservationName, wire)
	if err != nil {
		t.Fatal(err)
	}
	x.request, err = prepareSSHActivationAccessRequest(t.Context(), x.journal, x.plan.summary.PlanSHA256, x.deps.parserDigest,
		x.run, x.deps.checkParser, x.observe, x.authority.pins)
	if err != nil {
		t.Fatal(err)
	}
	return image
}

func TestSSHObservedForwardAccessBindsReloadAndPreservesLegacy(t *testing.T) {
	x := accessIssuanceFixture(t)
	legacy := bytes.Clone(x.request)
	image := addSSHForwardObservationFixture(t, x)
	parsed, err := parseSSHAccessRequest(x.request, digestBytes(x.request))
	if err != nil || parsed.Schema != 2 || parsed.Domain != sshObservedActivationAccessRequestDomain || bytes.Equal(legacy, x.request) {
		t.Fatal(parsed, err)
	}
	var request sshObservedActivationAccessRequest
	if err := json.Unmarshal(x.request, &request); err != nil || request.ReloadObservation != digestBytes(image.data) || request.ReloadObservationImage != sshImageDigest(image) || !lowerDigest.MatchString(request.RuntimeGeneration) {
		t.Fatal(request, err)
	}
	if legacyRequest, err := parseSSHAccessRequest(legacy, digestBytes(legacy)); err != nil || legacyRequest.Schema != 1 {
		t.Fatal("sealed legacy request changed", err)
	}
	if result, err := x.issue(t.Context(), digestBytes(legacy)); err == nil || result.RecoveryRequired {
		t.Fatal("legacy approval promoted to observed generation", result, err)
	}
	issued, err := x.issue(t.Context(), digestBytes(x.request))
	if err != nil || !issued.IssuanceDurable {
		t.Fatal(issued, err)
	}
	receipt := x.receipt(t, issued)
	x.reopen(t)
	recorded, err := x.record(t, issued.IssuanceSHA256, receipt)
	if err != nil || !recorded.RecordDurable || !recorded.RecoveryRequired {
		t.Fatal(recorded, err)
	}
	x.reopen(t)
	records, err := observeSSHActivationRecordMembership(x.journal, true, true, true, true)
	if err != nil || records[sshActivationObservationName] != sshImageDigest(image) {
		t.Fatal("exchange rewrote original reload observation", err)
	}
	before := reflect.ValueOf(records).Len()
	recovered, err := observeSSHRuntimeRecoveryRecords(x.journal)
	if err != nil || len(recovered) != before {
		t.Fatal("runtime recovery did not retain observed forward history", err)
	}
}

func TestSSHObservedForwardAccessRefusesGenerationDrift(t *testing.T) {
	for _, point := range []string{"prepare", "issue", "record", "issuance-sync"} {
		t.Run(point, func(t *testing.T) {
			x := accessIssuanceFixture(t)
			addSSHForwardObservationFixture(t, x)
			old := x.observe
			drift := func() {
				x.observe = func(ctx context.Context, expected []netip.AddrPort, guard func() error) (ListenerSummary, error) {
					value, err := old(ctx, expected, guard)
					value.SocketsSHA256 = strings.Repeat("f", 64)
					return value, err
				}
			}
			switch point {
			case "prepare":
				drift()
				if _, err := prepareSSHActivationAccessRequest(t.Context(), x.journal, x.plan.summary.PlanSHA256, x.deps.parserDigest, x.run, x.deps.checkParser, x.observe, x.authority.pins); err == nil {
					t.Fatal("changed generation prepared")
				}
			case "issue":
				drift()
				if result, err := x.issue(t.Context(), digestBytes(x.request)); err == nil || result.IssuanceDurable {
					t.Fatal("changed generation issued", result, err)
				}
			case "issuance-sync":
				// The observer closure must see drift after durable publication too.
				changed := false
				x.observe = func(ctx context.Context, expected []netip.AddrPort, guard func() error) (ListenerSummary, error) {
					value, err := old(ctx, expected, guard)
					if changed {
						value.SocketsSHA256 = strings.Repeat("f", 64)
					}
					return value, err
				}
				x.journal.syncDirectory = func(directory *os.File) error { changed = true; return directory.Sync() }
				result, err := x.issue(t.Context(), digestBytes(x.request))
				if err == nil || !result.IssuanceDurable || len(result.Challenge) != 0 || !result.RecoveryRequired {
					t.Fatal("late generation drift delivered a challenge", result, err)
				}
			case "record":
				issued, err := x.issue(t.Context(), digestBytes(x.request))
				if err != nil {
					t.Fatal(err)
				}
				receipt := x.receipt(t, issued)
				x.reopen(t)
				drift()
				if result, err := x.record(t, issued.IssuanceSHA256, receipt); err == nil || result.RecordDurable {
					t.Fatal("changed generation recorded", result, err)
				}
			}
		})
	}
}
