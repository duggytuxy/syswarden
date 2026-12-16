//go:build linux

package sshpolicy

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"maps"
	"net/netip"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func restorationGenerationFixture(t *testing.T, occupied string) (*restoredAccessFixtureState, *sshAccessSession, []byte) {
	t.Helper()
	x, s, _, issued := restorationIssuedResumeFixture(t)
	var receipt []byte
	if occupied == "receipt" || occupied == "terminal" {
		receipt = x.receipt(t, issued)
		if _, err := x.record(t.Context(), issued.IssuanceSHA256, receipt); err != nil {
			t.Fatal(err)
		}
		x.reopen(t)
		if occupied == "terminal" {
			terminal := restorationGenerationFixtureTerminal(t, x, issued)
			wire, err := json.Marshal(terminal)
			if err != nil {
				t.Fatal(err)
			}
			if err := x.journal.writeRecord(sshRestorationAcceptedName, wire); err != nil {
				t.Fatal(err)
			}
		}
	}
	x.now = x.now.Add(2 * time.Minute)
	s.journal = x.journal
	return x, s, receipt
}

func restorationGenerationInspect(t *testing.T, x *restoredAccessFixtureState, s *sshAccessSession, approved string, publish bool) (RestorationExchangeRecoveryPreview, error) {
	t.Helper()
	return inspectSSHRestorationGeneration(t.Context(), s, x.plan.summary.PlanSHA256, x.recovery,
		digestBytes(sshQualifiedDebian13Manifest), digestBytes([]byte("synthetic qualified inputs")), approved, x.deps.checkParser, publish)
}

func restorationGenerationSelect(t *testing.T, x *restoredAccessFixtureState, digest string) *sshAccessSession {
	t.Helper()
	x.reopen(t)
	if err := selectSSHRestorationGeneration(x.journal, digest); err != nil {
		t.Fatal(err)
	}
	s := restorationResumeFixtureSession(x)
	s.clock = func() time.Time { return x.now }
	return s
}

func restorationGenerationFixtureTerminal(t *testing.T, x *restoredAccessFixtureState, issued sshAccessIssuanceResult) sshRestorationAccepted {
	t.Helper()
	read := func(name string) sshFileImage {
		image, err := readSSHPrivateChild(x.journal.directory, sshRestorationRecordName(x.journal, name), x.journal.uid, maxSSHJournalBytes)
		if err != nil {
			t.Fatal(err)
		}
		return image
	}
	issuance, evidence, observationImage := read(sshRestoredAccessIssuanceName), read(sshRestoredAccessEvidenceName), read(sshRuntimeRecoveryObservationName)
	var observation sshRuntimeRecoveryObservation
	if err := json.Unmarshal(observationImage.data, &observation); err != nil {
		t.Fatal(err)
	}
	records, err := observeSSHRuntimeRecoveryRecordsWithAccess(x.journal, &issuance, &evidence)
	if err != nil {
		t.Fatal(err)
	}
	records = sshRestorationCompleteRecords(x.journal, records)
	records[sshRestorationRecordName(x.journal, sshRestoredAccessIssuanceName)] = sshImageDigest(issuance)
	records[sshRestorationRecordName(x.journal, sshRestoredAccessEvidenceName)] = sshImageDigest(evidence)
	history, err := sshActivationDigest(records)
	if err != nil {
		t.Fatal(err)
	}
	terminal := sshRestorationAccepted{Schema: 1, Purpose: sshRestorationAcceptedPurpose, Transaction: issued.Transaction, Plan: x.plan.summary.PlanSHA256,
		Recovery: x.recovery, Parser: x.deps.parserDigest, Restored: observation.Restored, Build: observation.Build, Inputs: observation.Inputs,
		Environment: observation.Environment, Configuration: observation.Configuration, Observation: digestBytes(observationImage.data), ObservationImage: sshImageDigest(observationImage),
		Request: digestBytes(issued.Request), Issuance: digestBytes(issuance.data), IssuanceImage: sshImageDigest(issuance), Evidence: digestBytes(evidence.data), EvidenceImage: sshImageDigest(evidence),
		Controller: digestBytes(x.authority.controller), ControllerPublic: x.key.Public().(ed25519.PublicKey), History: history, AcceptedAt: x.now.Unix()}
	if x.journal.generation != nil {
		terminal.Schema, terminal.Purpose = 2, sshRestorationGenerationAcceptedPurpose
	}
	return terminal
}

func TestSSHRestorationGenerationExpiredOrOccupiedExchangeAndRetirement(t *testing.T) {
	parallelSSHFixture(t)
	for _, occupied := range []string{"issuance", "receipt", "terminal"} {
		t.Run(occupied, func(t *testing.T) {
			x, s, oldReceipt := restorationGenerationFixture(t, occupied)
			before, _, err := readSSHRestorationGenerationHistory(x.journal)
			if err != nil {
				t.Fatal(err)
			}
			preview, err := restorationGenerationInspect(t, x, s, "", false)
			if err != nil || preview.Generation != 1 || !preview.RecoveryRequired || !reflect.DeepEqual(before, preview.PreviousRecords) {
				t.Fatal("generation preview lost exact original history", preview, err)
			}
			if err := sshChildAbsent(x.journal.directory, sshRestorationGenerationName(1, "intent")); err != nil {
				t.Fatal("read-only preview changed history", err)
			}
			published, err := restorationGenerationInspect(t, x, s, preview.GenerationSHA256, true)
			if err != nil || !reflect.DeepEqual(preview, published) {
				t.Fatal("reviewed generation failed publication", published, err)
			}
			s = restorationGenerationSelect(t, x, preview.GenerationSHA256)
			resumed, _, continued, err := resumeSSHRestorationExchange(t.Context(), s, x.plan.summary.PlanSHA256, x.recovery,
				digestBytes(sshQualifiedDebian13Manifest), digestBytes([]byte("synthetic qualified inputs")), nil, x.deps.checkParser, sshPublicationDefaults())
			if err != nil || !continued || resumed.RequestReturned || !resumed.ReloadObservationDurable {
				t.Fatal("generation continuation replayed or lost consumption", resumed, err)
			}
			x.request, err = prepareSSHRestoredAccessRequest(t.Context(), x.journal, x.plan.summary.PlanSHA256, x.recovery, x.deps.parserDigest, x.run, x.deps.checkParser, x.observe, x.authority.pins)
			if err != nil {
				t.Fatal(err)
			}
			var request sshGenerationRestoredAccessRequest
			if err := json.Unmarshal(x.request, &request); err != nil || request.Schema != 3 || request.Generation != 1 || request.GenerationSHA256 != preview.GenerationSHA256 {
				t.Fatal("new request did not bind the reviewed exact history generation", err)
			}
			issued, err := x.issue(t.Context(), digestBytes(x.request))
			if err != nil || !issued.IssuanceDurable {
				t.Fatal(issued, err)
			}
			s = restorationGenerationSelect(t, x, preview.GenerationSHA256)
			if oldReceipt != nil {
				if _, err := x.record(t.Context(), issued.IssuanceSHA256, oldReceipt); err == nil {
					t.Fatal("prior generation receipt became fresh authority")
				}
				s = restorationGenerationSelect(t, x, preview.GenerationSHA256)
			}
			receipt := x.receipt(t, issued)
			if _, err := x.record(t.Context(), issued.IssuanceSHA256, receipt); err != nil {
				t.Fatal("new independently authenticated receipt failed", err)
			}
			_ = s
			restorationGenerationSelect(t, x, preview.GenerationSHA256)
			terminal := restorationGenerationFixtureTerminal(t, x, issued)
			wire, err := json.Marshal(terminal)
			if err != nil {
				t.Fatal(err)
			}
			if err := x.journal.writeRecord(sshRestorationAcceptedName, wire); err != nil {
				t.Fatal(err)
			}
			for name, expected := range before {
				image, err := readSSHPrivateChild(x.journal.directory, name, x.journal.uid, maxSSHJournalBytes)
				if err != nil || sshImageDigest(image) != expected {
					t.Fatal("new exchange rewrote old evidence", name, err)
				}
			}
			if err := x.journal.Close(); err != nil {
				t.Fatal(err)
			}
			owner := fixtureOwner(t, x.f)
			if err := retireSSHRestoredTransaction(t.Context(), x.f.root, os.Geteuid(), owner.Instance, x.plan.summary.PlanSHA256, x.deps.parserDigest, x.run, x.deps.checkParser, sshProvisionDefaults()); err != nil {
				t.Fatal("complete generation history did not retire", err)
			}
			parent, err := openSSHStateParent(x.f.root, os.Geteuid())
			if err != nil {
				t.Fatal(err)
			}
			defer parent.Close()
			if err := checkSSHRestoredRetirements(x.f.root, parent, os.Geteuid()); err != nil {
				t.Fatal("retired generated history lost verifiable custody", err)
			}
			archive, err := openSSHRetainedDirectory(parent, sshRestoredPrefix+owner.Instance)
			if err != nil {
				t.Fatal(err)
			}
			defer archive.Close()
			for name, expected := range before {
				image, err := readSSHPrivateChild(archive, name, os.Geteuid(), maxSSHJournalBytes)
				if err != nil || sshImageDigest(image) != expected {
					t.Fatal("retirement replaced prior evidence inode or bytes", name, err)
				}
			}
		})
	}
}

func TestSSHRestorationGenerationRequiresReviewAndPreservesFailureHistory(t *testing.T) {
	parallelSSHFixture(t)
	for _, scenario := range []string{"wrong-review", "unknown-record", "changed-generation", "changed-observation", "directory-sync", "late-revocation", "late-enrollment-expiry", "prior-image-replacement"} {
		t.Run(scenario, func(t *testing.T) {
			x, s, _ := restorationGenerationFixture(t, "issuance")
			preview, err := restorationGenerationInspect(t, x, s, "", false)
			if err != nil {
				t.Fatal(err)
			}
			approved := preview.GenerationSHA256
			switch scenario {
			case "wrong-review":
				approved = strings.Repeat("f", 64)
			case "unknown-record":
				x.f.write(sshJournalDirectory+"/restoration-exchange-99-intent.json", "{}")
			case "changed-generation":
				observe := s.observe
				s.observe = func(ctx context.Context, endpoints []netip.AddrPort, guard func() error) (ListenerSummary, error) {
					got, err := observe(ctx, endpoints, guard)
					got.SocketsSHA256 = strings.Repeat("f", 64)
					return got, err
				}
			case "changed-observation":
				x.f.write(sshJournalDirectory+"/"+sshRuntimeRecoveryObservationName, "{}")
			case "directory-sync":
				x.journal.syncDirectory = func(*os.File) error { return unix.EIO }
			case "late-revocation":
				x.journal.syncDirectory = func(d *os.File) error {
					x.f.write(sshRestoredAccessAuthorityPath, "revoked synthetic enrollment")
					return d.Sync()
				}
			case "late-enrollment-expiry":
				x.journal.syncDirectory = func(d *os.File) error { x.now = x.now.Add(2 * time.Hour); return d.Sync() }
			case "prior-image-replacement":
				image, err := readSSHPrivateChild(x.journal.directory, sshRestoredAccessIssuanceName, x.journal.uid, maxSSHJournalBytes)
				if err != nil {
					t.Fatal(err)
				}
				name := x.f.path(sshJournalDirectory + "/" + sshRestoredAccessIssuanceName)
				if err := os.Rename(name, x.f.path("/preserved-prior-issuance")); err != nil {
					t.Fatal(err)
				}
				x.f.write(sshJournalDirectory+"/"+sshRestoredAccessIssuanceName, string(image.data))
			}
			if _, err := restorationGenerationInspect(t, x, s, approved, true); err == nil {
				t.Fatal("unreviewed, changed or uncertain generation accepted")
			}
			for _, kind := range []string{"issuance", "evidence", "accepted"} {
				if err := sshChildAbsent(x.journal.directory, sshRestorationGenerationName(1, kind)); err != nil {
					t.Fatal("failed generation issued access or acceptance", kind, err)
				}
			}
		})
	}
}

func TestSSHRestorationGenerationInterruptedPublicationIsBoundedAndImmutable(t *testing.T) {
	parallelSSHFixture(t)
	x, s, _ := restorationGenerationFixture(t, "issuance")
	var previous map[string]string
	for generation := 1; generation <= maxSSHRestorationGenerations; generation++ {
		preview, err := restorationGenerationInspect(t, x, s, "", false)
		if err != nil || preview.Generation != generation {
			t.Fatal(preview, err)
		}
		if _, err := restorationGenerationInspect(t, x, s, preview.GenerationSHA256, true); err != nil {
			t.Fatal(err)
		}
		s = restorationGenerationSelect(t, x, preview.GenerationSHA256)
		images, latest, err := readSSHRestorationGenerationHistory(x.journal)
		if err != nil || latest.intent.Generation != generation {
			t.Fatal(err)
		}
		for name, digest := range previous {
			if images[name] != digest {
				t.Fatal("append changed prior generation", name)
			}
		}
		previous = maps.Clone(images)
	}
	if _, err := restorationGenerationInspect(t, x, s, "", false); !errors.Is(err, ErrInventoryBounds) {
		t.Fatal("unbounded generation history accepted", err)
	}
	if err := x.journal.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := prepareSSHRestoredAccessRequest(t.Context(), fixtureJournal(t, x.f), x.plan.summary.PlanSHA256, x.recovery, x.deps.parserDigest,
		x.run, x.deps.checkParser, x.observe, x.authority.pins); err == nil {
		t.Fatal("ordinary legacy reader adopted a generated exchange")
	}
}

func TestSSHRestorationGenerationCanonicalRequestCannotDropHistoryBinding(t *testing.T) {
	x, s, _ := restorationGenerationFixture(t, "issuance")
	preview, err := restorationGenerationInspect(t, x, s, "", false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := restorationGenerationInspect(t, x, s, preview.GenerationSHA256, true); err != nil {
		t.Fatal(err)
	}
	wire, err := prepareSSHRestoredAccessRequest(t.Context(), x.journal, x.plan.summary.PlanSHA256, x.recovery, x.deps.parserDigest, x.run, x.deps.checkParser, x.observe, x.authority.pins)
	if err != nil {
		t.Fatal(err)
	}
	for _, scenario := range []string{"missing-image", "duplicate-key", "wrong-domain", "zero-generation", "legacy-parser"} {
		t.Run(scenario, func(t *testing.T) {
			changed := bytes.Clone(wire)
			var parsed sshGenerationRestoredAccessRequest
			if err := json.Unmarshal(wire, &parsed); err != nil {
				t.Fatal(err)
			}
			switch scenario {
			case "missing-image":
				parsed.GenerationImageSHA256 = ""
			case "wrong-domain":
				parsed.Domain = sshObservedRestoredAccessRequestDomain
			case "zero-generation":
				parsed.Generation = 0
			}
			if scenario == "duplicate-key" {
				changed = append([]byte(`{"schema":3,`), wire[1:]...)
			} else if scenario != "legacy-parser" {
				changed, err = json.Marshal(parsed)
				if err != nil {
					t.Fatal(err)
				}
			}
			if scenario == "legacy-parser" {
				if _, err := parseSSHAccessRequest(changed, digestBytes(changed)); err == nil {
					t.Fatal("activation parser accepted restoration generation")
				}
			} else if _, err := parseSSHRestoredAccessRequest(changed, digestBytes(changed)); err == nil {
				t.Fatal("noncanonical or unbound generation request accepted")
			}
		})
	}
}
