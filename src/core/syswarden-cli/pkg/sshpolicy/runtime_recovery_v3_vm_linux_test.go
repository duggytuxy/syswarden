//go:build linux

package sshpolicy

import (
	"bytes"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syswarden-cli/pkg/sshselection"
	"testing"

	"golang.org/x/sys/unix"
)

type sshV3VMHandoff struct {
	Plan        string            `json:"plan"`
	OldRecovery string            `json:"old_recovery"`
	Original    sshRecoveryImage  `json:"original"`
	History     map[string]string `json:"history"`
	Selection   []byte            `json:"selection"`
}

// An independently compiled V3 writer must publish and activate the original
// configuration in the same disposable guest before this process can run.
func TestSSHHistoricalV3VMRestore(t *testing.T) {
	mode := os.Getenv("SYSWARDEN_SSH_V3_RESTORE_VM")
	if mode == "" {
		t.Skip("requires a historical activation in the isolated ext4 SSH guest")
	}
	fresh := mode == "start" || mode == "accept-start"
	accept := mode == "accept-start" || mode == "accept-resume"
	if !fresh && !accept && mode != "resume" && mode != "replace" {
		t.Fatal("unknown VM scenario")
	}
	requireSSHIsolatedSystemdFixture(t)
	ctx := t.Context()
	var fs unix.Statfs_t
	if err := unix.Statfs(sshselection.Path, &fs); err != nil || fs.Type != unix.EXT4_SUPER_MAGIC {
		t.Fatal("expected ext4 selection", err)
	}
	var handoff sshV3VMHandoff
	raw, err := os.ReadFile("/run/syswarden-ssh-native-oracle/v3-handoff.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &handoff); err != nil {
		t.Fatal(err)
	}
	checkHistory := func() map[string]string {
		history := isolatedSSHRecoveryHistory(t, ctx)
		for name, digest := range handoff.History {
			if history[name] != digest {
				t.Fatalf("historical record changed: %s", name)
			}
		}
		return history
	}
	initial := checkHistory()
	if !reflect.DeepEqual(initial, handoff.History) || (initial[sshRuntimeRecoveryName] != "") != !fresh {
		t.Fatal("unexpected inverse history from the V3 writer")
	}
	session, err := openSSHRecoverySession(ctx)
	if err != nil {
		t.Fatal(err)
	}
	prepared, err := session.journal.read()
	closeErr := session.close()
	if err != nil || closeErr != nil || prepared.Schema != 1 || prepared.SelectionGeneration != "" || prepared.PlanSHA256 != handoff.Plan {
		t.Fatal("historical binary did not produce the expected unbound preparation", err, closeErr)
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	isolatedSSHForwardProbe(t, listener.Addr().String(), false)
	review, err := InspectSystemdRecovery(ctx, handoff.Plan)
	if err != nil || !lowerDigest.MatchString(review.RecoverySHA256) || review.RecoverySHA256 == handoff.OldRecovery {
		t.Fatal("fresh review failed to bind the current generation", err)
	}
	for _, stale := range []string{handoff.Plan, handoff.OldRecovery} {
		if _, err := RestoreOriginalSystemd(ctx, handoff.Plan, stale); err == nil {
			t.Fatal("historical approval authorized the inverse")
		}
	}
	if !reflect.DeepEqual(initial, checkHistory()) {
		t.Fatal("read-only review or stale approval altered history")
	}
	session, err = openSSHRecoverySession(ctx)
	if err != nil {
		t.Fatal(err)
	}
	ops := sshPublicationDefaults()
	ops.rename = func(a int, b string, c int, d string, flags uint) error {
		if err := unix.Renameat2(a, b, c, d, flags); err != nil {
			return err
		}
		return unix.EIO
	}
	partial, err := recoverSSHActivatedConfiguration(ctx, session.journal, handoff.Plan, session.parser, review.RecoverySHA256, session.run, session.check, session.bind, ops)
	closeErr = session.close()
	if !errors.Is(err, unix.EIO) || closeErr != nil || !partial.IntentDurable || partial.RequestReturned {
		t.Fatal("candidate interruption missed the inverse rename", err, closeErr, partial)
	}
	checkpoint := checkHistory()
	if checkpoint[sshRuntimeRecoveryReloadName] != "" || (checkpoint[sshLegacyResumeName] != "") != !fresh {
		t.Fatal("unexpected records at inverse interruption")
	}
	isolatedSSHForwardProbe(t, listener.Addr().String(), false)
	if mode == "replace" {
		held, err := os.Open(sshselection.Path)
		if err != nil {
			t.Fatal(err)
		}
		defer held.Close()
		if err := os.Remove(sshselection.Path); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(sshselection.Path, handoff.Selection, 0600); err != nil {
			t.Fatal(err)
		}
		replaced, err := os.Stat(sshselection.Path)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := InspectSystemdRecovery(ctx, handoff.Plan); err == nil {
			t.Fatal("replaced TOML allowed a new review")
		}
		if _, err := RestoreOriginalSystemd(ctx, handoff.Plan, review.RecoverySHA256); err == nil {
			t.Fatal("replaced TOML allowed a stale approval")
		}
		still, err := os.Stat(sshselection.Path)
		data, readErr := os.ReadFile(sshselection.Path)
		if err != nil || readErr != nil || !os.SameFile(still, replaced) || !bytes.Equal(data, handoff.Selection) || !reflect.DeepEqual(checkpoint, checkHistory()) {
			t.Fatal("refusal changed the administrator selection or private history", err, readErr)
		}
		isolatedSSHForwardProbe(t, listener.Addr().String(), false)
		return
	}
	reopened, err := InspectSystemdRecovery(ctx, handoff.Plan)
	if err != nil || reopened != review {
		t.Fatal("inverse cannot resume with its own generation-bound approval", err)
	}
	if accept {
		controller := isolatedSSHEnrollRestoredAccess(t, handoff.Plan, review.RecoverySHA256)
		completed := isolatedSSHVMComplete(t, ctx, handoff.Plan, review.RecoverySHA256, controller)
		if !completed.Accepted || completed.RecoveryRequired || !completed.ReloadObservationDurable ||
			!completed.IssuanceDurable || !completed.ReceiptDurable || !completed.AcceptanceDurable ||
			!completed.EvidenceRetired || len(completed.RetainedBackups) != 6 {
			t.Fatal("terminal restoration did not establish acceptance and private custody", completed)
		}
		custody := sshV3VMCustody{handoff.Original, handoff.Selection, checkpoint, completed.RetainedBackups[0]}
		checkSSHV3VMCustody(t, custody)
		wire, err := json.Marshal(custody)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile("/root/syswarden-v3-test-custody.json", wire, 0600); err != nil {
			t.Fatal(err)
		}
		isolatedSSHForwardProbe(t, listener.Addr().String(), true)
		return
	}
	result, err := RestoreOriginalSystemd(ctx, handoff.Plan, review.RecoverySHA256)
	if err != nil || !result.ConfigurationRestored || !result.IntentDurable || !result.RequestReturned || !result.ReloadObservationDurable || !result.RecoveryRequired {
		t.Fatal("restoration did not observe the restoring reload", result, err)
	}
	restored := recoveryImage(isolatedSSHMainImage(t))
	restored.Changed = handoff.Original.Changed // exchanging names updates inode ctime
	if !reflect.DeepEqual(restored, handoff.Original) {
		t.Fatal("original main file inode, metadata or content differ")
	}
	if _, err := os.Lstat(DropInPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("published drop-in remains active", err)
	}
	isolatedSSHForwardProbe(t, listener.Addr().String(), true)
	assessment, err := AssessSystemdRecovery(ctx, handoff.Plan, review.RecoverySHA256)
	if err != nil || !assessment.ConfigurationRestored || !assessment.ReloadObservationObserved || !assessment.RecoveryRequired || assessment.AccessVerified {
		t.Fatal("post-reload assessment lost the sealed evidence", err)
	}
	final := checkHistory()
	if _, err := RestoreOriginalSystemd(ctx, handoff.Plan, review.RecoverySHA256); err == nil || !reflect.DeepEqual(final, checkHistory()) {
		t.Fatal("restoring request replayed or changed evidence", err)
	}
}

// Only the private witness is retained across the extra boot.
type sshV3VMCustody struct {
	Original  sshRecoveryImage
	Selection []byte
	Reviewed  map[string]string
	Archive   string
}

func checkSSHV3VMCustody(t *testing.T, witness sshV3VMCustody) {
	t.Helper()
	root, err := os.Open("/")
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	parent, err := openSSHStateParent(root, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer parent.Close()
	if err := checkSSHRestoredRetirements(root, parent, 0); err != nil {
		t.Fatal("archived history and staged inode custody", err)
	}
	name := filepath.Base(witness.Archive)
	if !strings.HasPrefix(name, sshRestoredPrefix) || !lowerDigest.MatchString(strings.TrimPrefix(name, sshRestoredPrefix)) || witness.Archive != filepath.Join(sshStateParent, name) {
		t.Fatal("unexpected archive path")
	}
	directory, err := openSSHRetainedDirectory(parent, name)
	if err != nil {
		t.Fatal(err)
	}
	defer directory.Close()
	archived, _, err := observeSSHRestoredFiles(directory, 0)
	if err != nil {
		t.Fatal(err)
	}
	for name, digest := range witness.Reviewed {
		if archived[name] != digest {
			t.Fatal("archiving changed an original record", name)
		}
	}
	for _, name := range []string{DropInPath, sshJournalDirectory, sshStateParent + "/" + sshOwnerName} {
		if _, err := os.Lstat(name); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("active state remained or reappeared", name, err)
		}
	}
	current := recoveryImage(isolatedSSHMainImage(t))
	current.Changed = witness.Original.Changed
	selection, err := os.ReadFile(sshselection.Path)
	if err != nil || !bytes.Equal(selection, witness.Selection) || !reflect.DeepEqual(current, witness.Original) {
		t.Fatal("administrator selection or original configuration changed", err)
	}
}

func TestSSHHistoricalV3VMCustody(t *testing.T) {
	if os.Getenv("SYSWARDEN_SSH_V3_VERIFY_CUSTODY") != "1" {
		t.Skip("requires a restored historical V3 transaction in the ext4 guest")
	}
	requireSSHIsolatedSystemdFixture(t)
	raw, err := os.ReadFile("/root/syswarden-v3-test-custody.json")
	if err != nil {
		t.Fatal(err)
	}
	var witness sshV3VMCustody
	if err := json.Unmarshal(raw, &witness); err != nil {
		t.Fatal(err)
	}
	checkSSHV3VMCustody(t, witness)
	backend, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	isolatedSSHForwardProbe(t, backend.Addr().String(), true)
}
