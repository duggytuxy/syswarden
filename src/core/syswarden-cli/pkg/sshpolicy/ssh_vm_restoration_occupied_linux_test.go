//go:build linux

package sshpolicy

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func isolatedSSHVMOccupiedRestorationMode(mode string) bool {
	return mode == "receipt" || mode == "terminal" || mode == "archive-0" || mode == "archive-1" || mode == "archive-2" || mode == "archive-complete"
}

func isolatedSSHVMArchiveRestorationMode(mode string) bool {
	return strings.HasPrefix(mode, "archive-") && isolatedSSHVMOccupiedRestorationMode(mode)
}

func isolatedSSHVMStopRestorationBoundary(ctx context.Context, boundary string) error {
	if _, err := fmt.Fprintln(os.Stdout, boundary); err != nil {
		return err
	}
	<-ctx.Done()
	return ctx.Err()
}

// The controller keeps all credentials outside this killed worker. It delivers
// only a signed receipt over an inherited pipe. Receipt publication uses the
// public target API; terminal and relocation fault placement use their exact
// production helpers so faults can stop at deterministic durable boundaries.
func isolatedSSHVMOccupiedRestorationWorker(t *testing.T, ctx context.Context, plan, recovery, enrollment string, issued AccessChallengePublication) ([]byte, error) {
	t.Helper()
	wire, err := json.Marshal(issued)
	if err != nil {
		return nil, err
	}
	if _, err := fmt.Fprintln(os.Stdout, "SYSWARDEN_SSH_RESTORING_AUTHENTICATE "+base64.StdEncoding.EncodeToString(wire)); err != nil {
		return nil, err
	}
	response := os.NewFile(3, "independent-controller-signed-receipt")
	if response == nil {
		return nil, ErrInventoryUnsafe
	}
	defer response.Close()
	var receipt []byte
	if err := json.NewDecoder(io.LimitReader(response, 2*maxSSHAccessReceiptBytes)).Decode(&receipt); err != nil {
		return nil, err
	}
	recorded, err := RecordSystemdRestoredAccessReceipt(ctx, plan, recovery, enrollment, issued.IssuanceSHA256, issued.IssuanceImageSHA256, receipt)
	if err != nil || !recorded.RecordDurable {
		return nil, errors.Join(ErrInventoryChanged, err)
	}
	mode := os.Getenv("SYSWARDEN_SSH_VM_RESTORATION_RESUME_TEST")
	if mode == "receipt" {
		return nil, isolatedSSHVMStopRestorationBoundary(ctx, "SYSWARDEN_SSH_RESTORING_RECEIPT_DURABLE")
	}
	root, err := os.Open("/")
	if err != nil {
		return nil, err
	}
	defer root.Close()
	q, err := pinSSHQualifiedBuild(ctx, root, 0)
	if err != nil {
		return nil, err
	}
	defer q.Close()
	journal, err := openSSHJournal(root, 0)
	if err != nil {
		return nil, err
	}
	observation, readErr := readSSHPrivateChild(journal.directory, sshRuntimeRecoveryObservationName, 0, maxSSHJournalBytes)
	err = errors.Join(readErr, journal.Close())
	if err != nil {
		return nil, err
	}
	restored := RuntimeRecoverySummary{ReloadObservationDurable: true, ReloadObservationSHA256: digestBytes(observation.data), ReloadObservationImageSHA256: sshImageDigest(observation)}
	accepted, durable, err := acceptSSHRestoredSession(ctx, plan, recovery, enrollment, q, restored, issued, recorded, "")
	if err != nil || !durable || !lowerDigest.MatchString(accepted) {
		return nil, errors.Join(ErrInventoryChanged, err)
	}
	if mode == "terminal" {
		return nil, isolatedSSHVMStopRestorationBoundary(ctx, "SYSWARDEN_SSH_RESTORING_TERMINAL_DURABLE")
	}
	ownerImage, err := verifySSHStateOwner(root, 0)
	if err != nil {
		return nil, err
	}
	owner, err := decodeSSHOwner(ownerImage.data, 0)
	if err != nil {
		return nil, err
	}
	daemon, err := openSSHD(root, 0)
	if err != nil {
		return nil, err
	}
	defer daemon.file.Close()
	check := func() error {
		return errors.Join(ctx.Err(), q.check(), recheckSSHPinnedHelper(root, 0, daemon.parent+"/sshd", daemon.file, daemon.state, q.custody))
	}
	ops := sshProvisionDefaults()
	count := 0
	ops.rename = func(a int, b string, c int, d string, flags uint) error {
		if mode == "archive-0" {
			return isolatedSSHVMStopRestorationBoundary(ctx, "SYSWARDEN_SSH_RESTORING_ARCHIVE_INTERRUPTED")
		}
		if err := unix.Renameat2(a, b, c, d, flags); err != nil {
			return err
		}
		count++
		if (mode == "archive-1" && count == 1) || (mode == "archive-2" && count == 2) {
			return isolatedSSHVMStopRestorationBoundary(ctx, "SYSWARDEN_SSH_RESTORING_ARCHIVE_INTERRUPTED")
		}
		return nil
	}
	if mode == "archive-complete" {
		ops.sync = func(file *os.File) error {
			if count == 2 {
				parent, err := openSSHStateParent(root, 0)
				if err != nil {
					return err
				}
				_, readErr := readSSHPrivateChild(parent, sshRestoredPrefix+owner.Instance+".complete.json", 0, maxSSHOwnerBytes)
				closeErr := parent.Close()
				if readErr == nil {
					return errors.Join(closeErr, isolatedSSHVMStopRestorationBoundary(ctx, "SYSWARDEN_SSH_RESTORING_ARCHIVE_INTERRUPTED"))
				}
				if !errors.Is(readErr, unix.ENOENT) {
					return errors.Join(readErr, closeErr)
				}
			}
			return file.Sync()
		}
	}
	err = retireSSHRestoredTransaction(ctx, root, 0, owner.Instance, plan, daemon.digest, daemon.run, check, ops)
	return nil, errors.Join(ErrInventoryChanged, err)
}

func isolatedSSHVMReviewInterruptedRetirement(t *testing.T, root *os.File, plan string) (string, sshRestoredRetirement) {
	t.Helper()
	parent, err := openSSHStateParent(root, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer parent.Close()
	names, err := sshDirectoryNames(parent, MaxDirectoryEntries)
	if err != nil {
		t.Fatal(err)
	}
	digest := ""
	var record sshRestoredRetirement
	for _, name := range names {
		if !strings.HasSuffix(name, ".intent.json") || !validSSHRestoredReceiptName(name) {
			continue
		}
		image, err := readSSHPrivateChild(parent, name, 0, maxSSHOwnerBytes)
		if err != nil {
			t.Fatal(err)
		}
		candidate, err := decodeSSHRestoredRetirement(image.data, 0)
		if err != nil {
			t.Fatal(err)
		}
		if candidate.Plan != plan {
			continue
		}
		if digest != "" {
			t.Fatal("ambiguous fixture retirement")
		}
		digest, record = digestBytes(image.data), candidate
	}
	if !lowerDigest.MatchString(digest) {
		t.Fatal("interrupted worker did not preserve its exact retirement intent")
	}
	return digest, record
}

func isolatedSSHVMRecoverRetirementCLI(t *testing.T, ctx context.Context, interrupted sshVMInterruptedRestoration) ActivationCompletion {
	t.Helper()
	if interrupted.Retirement == nil || !lowerDigest.MatchString(interrupted.RetirementSHA256) {
		t.Fatal("missing reviewed private retirement")
	}
	args := []string{"ssh-policy", "recover-retirement", "--retirement-sha256", interrupted.RetirementSHA256}
	wire, err := isolatedSSHVMNativeCommand(t, ctx, "retirement-custody-preview", "/oracle/syswarden-cli", args...)
	if err != nil {
		t.Fatal("actual CLI custody inspection", err, string(wire))
	}
	var preview RetirementRecovery
	if err := json.Unmarshal(wire, &preview); err != nil || !preview.Pending || !preview.RecoveryRequired || preview.ArchivalComplete || preview.CurrentAccessVerified || preview.RetirementSHA256 != interrupted.RetirementSHA256 || !lowerDigest.MatchString(preview.ApprovalSHA256) {
		t.Fatal("custody preview claimed runtime acceptance or lost intent", preview, err)
	}
	wire, err = isolatedSSHVMNativeCommand(t, ctx, "retirement-custody-apply", "/oracle/syswarden-cli", append(args, "--approve-plan", preview.ApprovalSHA256)...)
	if err != nil {
		t.Fatal("actual CLI custody completion", err, string(wire))
	}
	var result RetirementRecovery
	if err := json.Unmarshal(wire, &result); err != nil || result.Pending || result.RecoveryRequired || !result.ArchivalComplete || result.CurrentAccessVerified {
		t.Fatal("archive completion confused historical and current access", result, err)
	}
	r := interrupted.Retirement
	prefix := sshStateParent + "/" + r.name("")
	main, err := sshMainStagePath(r.Transaction)
	if err != nil {
		t.Fatal(err)
	}
	drop, err := sshDropStagePath(r.Transaction)
	if err != nil {
		t.Fatal(err)
	}
	t.Log("actual CLI completed interrupted private archival custody without a reload or new authenticated acceptance")
	return ActivationCompletion{Schema: 1, Operation: "restore-original", Transaction: r.Transaction, PlanSHA256: r.Plan, EvidenceRetired: true, RetainedBackups: []string{prefix, prefix + ".owner.json", prefix + ".intent.json", prefix + ".complete.json", main, drop}}
}
