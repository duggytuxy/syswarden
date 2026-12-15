//go:build linux

package sshpolicy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func retirementRecoveryFixture(t *testing.T, phase int) (*restoredAccessFixtureState, sshRestorationAccepted, string) {
	t.Helper()
	x, accepted := acceptedRuntimeRetirementFixture(t)
	wire, err := json.Marshal(accepted)
	if err != nil {
		t.Fatal(err)
	}
	if err := x.journal.writeRecord(sshRestorationAcceptedName, wire); err != nil {
		t.Fatal(err)
	}
	if err := x.journal.Close(); err != nil {
		t.Fatal(err)
	}
	owner := fixtureOwner(t, x.f)
	ops := sshProvisionDefaults()
	count := 0
	ops.rename = func(a int, b string, c int, d string, flags uint) error {
		if count == phase {
			return unix.EIO
		}
		count++
		return unix.Renameat2(a, b, c, d, flags)
	}
	if phase == 2 {
		ops.sync = func(f *os.File) error {
			if count == 2 {
				return unix.EIO
			}
			return f.Sync()
		}
	}
	err = retireSSHRestoredTransaction(t.Context(), x.f.root, os.Geteuid(), owner.Instance, x.plan.summary.PlanSHA256, x.deps.parserDigest, x.run, x.deps.checkParser, ops)
	if !errors.Is(err, unix.EIO) {
		t.Fatal("fixture did not stop at custody boundary", err)
	}
	image, err := os.ReadFile(x.f.path(sshStateParent + "/" + sshRestoredPrefix + owner.Instance + ".intent.json"))
	if err != nil {
		t.Fatal(err)
	}
	return x, accepted, digestBytes(image)
}

func retirementRecoveryInspectFixture(t *testing.T, x *restoredAccessFixtureState, accepted sshRestorationAccepted, s *sshRetirementRecovery) RetirementRecovery {
	t.Helper()
	preview, err := inspectSSHRetirementRecovery(t.Context(), s, accepted.Build, accepted.Inputs, x.deps.parserDigest, x.run, x.deps.checkParser)
	if err != nil || !preview.Pending || !preview.RecoveryRequired || preview.ArchivalComplete || preview.CurrentAccessVerified {
		t.Fatal("custody preview lost its bounded meaning", preview, err)
	}
	return preview
}

func TestSSHRetirementRecoveryPreservesHistoryAtEveryMove(t *testing.T) {
	parallelSSHFixture(t)
	for phase := 0; phase <= 2; phase++ {
		t.Run(fmt.Sprint(phase), func(t *testing.T) {
			x, accepted, selected := retirementRecoveryFixture(t, phase)
			s, err := openSSHRetirementRecovery(x.f.root, os.Geteuid(), "")
			if err != nil || s == nil || s.phase != phase {
				t.Fatal("wrong pending custody phase", err)
			}
			preview := retirementRecoveryInspectFixture(t, x, accepted, s)
			before := map[string]sshFileImage{}
			for name := range s.record.Files {
				before[name], err = readSSHPrivateChild(s.directory, name, s.uid, maxSSHJournalBytes)
				if err != nil {
					t.Fatal(err)
				}
			}
			result, err := recoverSSHRetirement(t.Context(), s, preview.ApprovalSHA256, accepted.Build, accepted.Inputs, x.deps.parserDigest, x.run, x.deps.checkParser, sshProvisionDefaults())
			if err != nil || !result.ArchivalComplete || result.CurrentAccessVerified || result.Pending || result.RecoveryRequired {
				t.Fatal("custody completion claimed fresh access or failed", result, err)
			}
			for name, image := range before {
				after, err := readSSHPrivateChild(s.directory, name, s.uid, maxSSHJournalBytes)
				if err != nil || sshImageDigest(after) != sshImageDigest(image) {
					t.Fatal("archive modified historical bytes or inode", name, err)
				}
			}
			if err := s.close(); err != nil {
				t.Fatal(err)
			}
			absent, err := openSSHRetirementRecovery(x.f.root, os.Geteuid(), "")
			if err != nil || absent != nil {
				t.Fatal("completed custody is not absent pending work", err)
			}
			// The exact fixed-store selector permits reviewed final synchronization when
			// a crash made completion visible before its durability was established.
			completed, err := openSSHRetirementRecovery(x.f.root, os.Geteuid(), selected)
			if err != nil || completed == nil {
				t.Fatal(err)
			}
			defer completed.close()
			next := retirementRecoveryInspectFixture(t, x, accepted, completed)
			if next.ApprovalSHA256 == preview.ApprovalSHA256 {
				t.Fatal("changed phase reused prior approval")
			}
			if _, err := recoverSSHRetirement(t.Context(), completed, preview.ApprovalSHA256, accepted.Build, accepted.Inputs, x.deps.parserDigest, x.run, x.deps.checkParser, sshProvisionDefaults()); err == nil {
				t.Fatal("obsolete approval authorized archive synchronization")
			}
			if _, err := recoverSSHRetirement(t.Context(), completed, next.ApprovalSHA256, accepted.Build, accepted.Inputs, x.deps.parserDigest, x.run, x.deps.checkParser, sshProvisionDefaults()); err != nil {
				t.Fatal("explicit fixed-store resynchronization failed", err)
			}
		})
	}
}

func TestSSHRetirementRecoveryRefusesChangedOrAmbiguousCustody(t *testing.T) {
	parallelSSHFixture(t)
	for _, scenario := range []string{"wrong-selector", "wrong-approval", "changed-build", "configuration", "intent-replaced", "unknown-entry", "record-replaced", "symlink", "cancelled"} {
		t.Run(scenario, func(t *testing.T) {
			x, accepted, selected := retirementRecoveryFixture(t, 1)
			if scenario == "wrong-selector" {
				if _, err := openSSHRetirementRecovery(x.f.root, os.Geteuid(), strings.Repeat("f", 64)); err == nil {
					t.Fatal("unknown custody selected")
				}
				return
			}
			s, err := openSSHRetirementRecovery(x.f.root, os.Geteuid(), selected)
			if err != nil {
				t.Fatal(err)
			}
			defer s.close()
			preview := retirementRecoveryInspectFixture(t, x, accepted, s)
			approved, build := preview.ApprovalSHA256, accepted.Build
			ctx := t.Context()
			switch scenario {
			case "wrong-approval":
				approved = strings.Repeat("f", 64)
			case "changed-build":
				build = strings.Repeat("f", 64)
			case "configuration":
				x.f.write(MainPath, includeDropIns+"Port 2223\n")
			case "intent-replaced":
				replaceRestoredFixtureRecord(t, x.f, sshStateParent+"/"+s.record.name(".intent.json"))
			case "unknown-entry":
				x.f.write(sshStateParent+"/operator-note", "preserve")
			case "record-replaced":
				replaceRestoredFixtureRecord(t, x.f, sshStateParent+"/"+s.record.name("")+"/"+sshPreparedRecord)
			case "symlink":
				if err := os.Symlink("/unrelated", x.f.path(sshStateParent+"/"+s.record.name(".owner.json"))); err != nil {
					t.Fatal(err)
				}
			case "cancelled":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			}
			ops := sshProvisionDefaults()
			ops.rename = func(int, string, int, string, uint) error {
				t.Fatal("uncertain custody moved an inode")
				return unix.EIO
			}
			if _, err := recoverSSHRetirement(ctx, s, approved, build, accepted.Inputs, x.deps.parserDigest, x.run, x.deps.checkParser, ops); err == nil {
				t.Fatal("changed custody accepted")
			}
			got, err := os.ReadFile(x.f.path(sshStateParent + "/" + s.record.name(".intent.json")))
			if err != nil || !bytes.Equal(got, s.intent.data) {
				t.Fatal("refusal changed intent bytes", err)
			}
		})
	}
}

func TestSSHRetirementRecoveryAbsenceAndOldSchema(t *testing.T) {
	f, p, owner := restoredRetirementFixture(t)
	s, err := openSSHRetirementRecovery(f.root, os.Geteuid(), "")
	if err != nil || s != nil {
		t.Fatal("absent retirement mutated or failed", err)
	}
	ops := sshProvisionDefaults()
	ops.rename = func(int, string, int, string, uint) error { return unix.EIO }
	if err := retireRestoredFixture(f, p, owner, ops); !errors.Is(err, unix.EIO) {
		t.Fatal(err)
	}
	if _, err := openSSHRetirementRecovery(f.root, os.Geteuid(), ""); err == nil {
		t.Fatal("file-only old schema entered qualified custody continuation")
	}
}

func TestSSHRetirementRecoveryInterruptedBoundaryRequiresCurrentReview(t *testing.T) {
	parallelSSHFixture(t)
	for failure := 1; failure <= 6; failure++ {
		t.Run(fmt.Sprintf("sync-%d", failure), func(t *testing.T) {
			x, accepted, selected := retirementRecoveryFixture(t, 0)
			s, err := openSSHRetirementRecovery(x.f.root, os.Geteuid(), selected)
			if err != nil {
				t.Fatal(err)
			}
			preview := retirementRecoveryInspectFixture(t, x, accepted, s)
			ops := sshProvisionDefaults()
			count := 0
			ops.sync = func(file *os.File) error {
				count++
				if count == failure {
					return unix.EIO
				}
				return file.Sync()
			}
			if result, err := recoverSSHRetirement(t.Context(), s, preview.ApprovalSHA256, accepted.Build, accepted.Inputs, x.deps.parserDigest, x.run, x.deps.checkParser, ops); !errors.Is(err, unix.EIO) || result.ArchivalComplete || count != failure {
				t.Fatal("uncertain synchronization reported completed custody", result, count, err)
			}
			if err := s.close(); err != nil {
				t.Fatal(err)
			}
			s, err = openSSHRetirementRecovery(x.f.root, os.Geteuid(), selected)
			if err != nil {
				t.Fatal(err)
			}
			defer s.close()
			next := retirementRecoveryInspectFixture(t, x, accepted, s)
			if next.Phase != preview.Phase || next.MembershipSHA256 != preview.MembershipSHA256 {
				if _, err := recoverSSHRetirement(t.Context(), s, preview.ApprovalSHA256, accepted.Build, accepted.Inputs, x.deps.parserDigest, x.run, x.deps.checkParser, sshProvisionDefaults()); err == nil {
					t.Fatal("obsolete interrupted approval replayed")
				}
			}
			if _, err := recoverSSHRetirement(t.Context(), s, next.ApprovalSHA256, accepted.Build, accepted.Inputs, x.deps.parserDigest, x.run, x.deps.checkParser, sshProvisionDefaults()); err != nil {
				t.Fatal("reviewed custody continuation failed", err)
			}
		})
	}
}

func TestSSHRetirementRecoveryPinsObservedCompletionInode(t *testing.T) {
	parallelSSHFixture(t)
	x, accepted, selected := retirementRecoveryFixture(t, 2)
	s, err := openSSHRetirementRecovery(x.f.root, os.Geteuid(), selected)
	if err != nil {
		t.Fatal(err)
	}
	preview := retirementRecoveryInspectFixture(t, x, accepted, s)
	if _, err := recoverSSHRetirement(t.Context(), s, preview.ApprovalSHA256, accepted.Build, accepted.Inputs, x.deps.parserDigest, x.run, x.deps.checkParser, sshProvisionDefaults()); err != nil {
		t.Fatal(err)
	}
	if err := s.close(); err != nil {
		t.Fatal(err)
	}
	s, err = openSSHRetirementRecovery(x.f.root, os.Geteuid(), selected)
	if err != nil {
		t.Fatal(err)
	}
	defer s.close()
	preview = retirementRecoveryInspectFixture(t, x, accepted, s)
	if !lowerDigest.MatchString(preview.CompletionImageSHA256) {
		t.Fatal("review did not bind existing completion image")
	}
	replaceRestoredFixtureRecord(t, x.f, sshStateParent+"/"+s.record.name(".complete.json"))
	if _, err := recoverSSHRetirement(t.Context(), s, preview.ApprovalSHA256, accepted.Build, accepted.Inputs, x.deps.parserDigest, x.run, x.deps.checkParser, sshProvisionDefaults()); err == nil {
		t.Fatal("same-byte replaced completion inherited approval")
	}
}

func TestSSHRetirementRecoveryRechecksCompleteConfigurationBeforeMoves(t *testing.T) {
	x, accepted, selected := retirementRecoveryFixture(t, 0)
	s, err := openSSHRetirementRecovery(x.f.root, os.Geteuid(), selected)
	if err != nil {
		t.Fatal(err)
	}
	defer s.close()
	preview := retirementRecoveryInspectFixture(t, x, accepted, s)
	ops := sshProvisionDefaults()
	changed := false
	ops.sync = func(file *os.File) error {
		if !changed {
			x.f.write("/etc/ssh/sshd_config.d/99-administrator-late.conf", "# preserve this independently added administrator file\n")
			changed = true
		}
		return file.Sync()
	}
	ops.rename = func(int, string, int, string, uint) error {
		t.Fatal("late administrator configuration drift reached an archive move")
		return unix.EIO
	}
	if _, err := recoverSSHRetirement(t.Context(), s, preview.ApprovalSHA256, accepted.Build, accepted.Inputs, x.deps.parserDigest, x.run, x.deps.checkParser, ops); err == nil || !changed {
		t.Fatal("late complete-configuration drift was accepted", changed, err)
	}
	if wire, err := os.ReadFile(x.f.path("/etc/ssh/sshd_config.d/99-administrator-late.conf")); err != nil || len(wire) == 0 {
		t.Fatal("refusal did not preserve administrator configuration", err)
	}
}
