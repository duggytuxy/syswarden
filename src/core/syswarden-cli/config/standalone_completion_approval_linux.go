//go:build linux

package config

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

const standaloneCompletionAttribute = "user.syswarden.uninstall-completion-v1"

// Keep the receipt below one KiB even for the largest accepted install plan.
// Its issuance requires both original records and current independent ownership.
const standaloneCompletionLimit = 1024

type standaloneCompletionArchive struct {
	Domain            string
	Barrier           APKHookFileGeneration
	RootSHA256        string
	SourceSHA256      string
	ApprovalSHA256    string
	ApplicationSHA256 string
	PlanSHA256        string
	Decision          LegacyCompletionDecision
}

// File witnesses include their exact bytes' digest and original inode metadata.
func standaloneCompletionSource(directory activationDirectoryIdentity, approved, applied activationFileIdentity) (string, error) {
	raw, err := activationCanonical(struct {
		Directory         activationDirectoryIdentity
		Approved, Applied activationFileIdentity
	}{directory, approved, applied})
	if err != nil {
		return "", err
	}
	return activationDigest(raw), nil
}

func readStandaloneCompletionWire(raw []byte, generation APKHookFileGeneration, root string) (standaloneCompletionArchive, error) {
	var receipt standaloneCompletionArchive
	if len(raw) == 0 || len(raw) > standaloneCompletionLimit {
		return receipt, errors.New("invalid standalone completion receipt size")
	}
	if err := decodeActivationCanonical(raw, &receipt); err != nil {
		return receipt, err
	}
	applied, err := activationCanonical(activationAppliedRecord{Schema: activationAppliedSchema, ApprovalSHA256: receipt.ApprovalSHA256})
	if err != nil {
		return receipt, err
	}
	decision := receipt.Decision
	if receipt.Domain != standaloneCompletionAttribute || receipt.Barrier != generation ||
		receipt.RootSHA256 != activationDigest([]byte(root)) || !activationHex(receipt.SourceSHA256) ||
		!activationHex(receipt.PlanSHA256) || !activationHex(receipt.ApprovalSHA256) ||
		receipt.ApplicationSHA256 != activationDigest(applied) || decision.Disposition != "retain-operator" ||
		!activationHex(decision.GenerationSHA256) || !activationHex(decision.DirectorySHA256) || !activationHex(decision.OwnershipSHA256) ||
		decision.MovedSHA256 != "" || decision.StateSHA256 != "" {
		return receipt, errors.New("invalid standalone completion receipt or original barrier")
	}
	return receipt, nil
}

// A surviving live approval or a partially retired store must still describe
// the exact original in the barrier. A fully retired store needs no live TOML.
func checkStandaloneArchiveSource(ctx context.Context, store activationApprovalStore, archive standaloneCompletionArchive) (result error) {
	state, err := readActivationState(store)
	if err == nil {
		if state == nil {
			return nil
		}
		source, err := standaloneCompletionSource(state.directory, state.identity, state.appliedIdentity)
		if err != nil {
			return err
		}
		if state.record == nil || source != archive.SourceSHA256 || state.record.PlanSHA256 != archive.PlanSHA256 ||
			state.identity.SHA256 != archive.ApprovalSHA256 || state.appliedIdentity.SHA256 != archive.ApplicationSHA256 {
			return errors.New("live activation evidence differs from the original standalone approval")
		}
		decision, err := retainedCompletionDecision(state.record)
		if err != nil || decision != archive.Decision {
			return errors.Join(errors.New("live approval differs from the standalone completion receipt"), err)
		}
		return approvalFromState(store, state).Revalidate(ctx)
	}
	// readActivationState also refuses ordinary I/O errors. Only an original
	// validated retirement journal listing both exact records permits a retry.
	parent, _, openErr := openActivationDirectory(filepath.Dir(store.path), store.uid)
	if openErr != nil {
		return errors.Join(err, openErr)
	}
	_, _, intentErr := readActivationFile(parent, activationRetirementName, store.uid, maximumActivationRecordBytes)
	if checkErr := errors.Join(intentErr, parent.Close()); checkErr != nil {
		return errors.Join(err, checkErr)
	}
	removal, checkErr := inspectActivationStateRemovalAt(store)
	if checkErr != nil || removal == nil {
		return errors.Join(err, checkErr)
	}
	defer func() { result = errors.Join(result, removal.Close()) }()
	if removal.journal == nil || removal.record.Path != filepath.Clean(store.path) {
		return err
	}
	witness := map[string]activationFileIdentity{}
	for _, entry := range removal.record.Entries {
		witness[entry.Name] = entry.File
	}
	approved, applied := witness[activationApprovedName], witness[activationAppliedName]
	source, checkErr := standaloneCompletionSource(removal.record.Directory, approved, applied)
	if checkErr != nil || source != archive.SourceSHA256 || approved.SHA256 != archive.ApprovalSHA256 || applied.SHA256 != archive.ApplicationSHA256 {
		return err
	}
	return removal.Revalidate()
}

// StandaloneCompletionReceiptDigest binds terminal custody to the exact attribute
// read on the same held barrier as StandaloneCompletionOnBarrier.
func StandaloneCompletionReceiptDigest(file *os.File) (string, error) {
	var raw [standaloneCompletionLimit]byte
	n, err := unix.Fgetxattr(int(file.Fd()), standaloneCompletionAttribute, raw[:])
	if err != nil {
		return "", err
	}
	if n == 0 {
		return "", errors.New("original standalone receipt is empty")
	}
	return activationDigest(raw[:n]), nil
}

// StandaloneCompletionAttributePresent is a negative fast path for unrelated
// package removals. A positive pathname lookup never admits any ownership.
func StandaloneCompletionAttributePresent(path string) (bool, error) {
	_, err := unix.Lgetxattr(path, standaloneCompletionAttribute, nil)
	if errors.Is(err, unix.ENODATA) || errors.Is(err, unix.ENOENT) || errors.Is(err, unix.EOPNOTSUPP) {
		return false, nil
	}
	return err == nil, err
}

// StandaloneCompletionOnBarrier reads or exclusively records the applied
// approval on a held, authenticated standalone removal barrier. New issuance
// additionally requires the live policy, successful application and current
// independent ownership. The guard verifies standalone authority and the
// original named barrier before and after consuming this capability.
func StandaloneCompletionOnBarrier(ctx context.Context, barrier *os.File, issue bool, observe func() (LegacyCompletionDecision, error), guard func() error) (*LegacyCompletionDecision, error) {
	store, err := productionActivationStore()
	if err != nil {
		return nil, err
	}
	return standaloneCompletionOnBarrierAt(ctx, store, "/etc/syswarden/config", barrier, issue, observe, guard, ObserveAPKHookFileGeneration)
}

func standaloneCompletionOnBarrierAt(ctx context.Context, store activationApprovalStore, root string, barrier *os.File, issue bool,
	observe func() (LegacyCompletionDecision, error), guard func() error, generationOf func(*os.File) (APKHookFileGeneration, error)) (*LegacyCompletionDecision, error) {
	if barrier == nil || observe == nil || guard == nil {
		return nil, errors.New("standalone completion custody is unavailable")
	}
	fd := int(barrier.Fd())
	size, err := unix.Fgetxattr(fd, standaloneCompletionAttribute, nil)
	missing := errors.Is(err, unix.ENODATA)
	if !issue && (missing || errors.Is(err, unix.EOPNOTSUPP)) {
		return nil, nil
	}
	if err != nil && !errors.Is(err, unix.ENODATA) {
		return nil, err
	}
	if err := guard(); err != nil {
		return nil, err
	}
	generation, err := generationOf(barrier)
	if err != nil {
		return nil, err
	}
	if !missing {
		if size <= 0 || size > standaloneCompletionLimit {
			return nil, errors.New("invalid standalone completion attribute size")
		}
		raw := make([]byte, size)
		n, err := unix.Fgetxattr(fd, standaloneCompletionAttribute, raw)
		if err != nil || n != size {
			return nil, errors.Join(errors.New("standalone completion attribute changed"), err)
		}
		archive, err := readStandaloneCompletionWire(raw, generation, root)
		if err != nil {
			return nil, err
		}
		if err := checkStandaloneArchiveSource(ctx, store, archive); err != nil {
			return nil, err
		}
		current, err := observe()
		if err != nil || current != archive.Decision {
			return nil, errors.Join(errors.New("administrator completion differs from the retained applied decision"), err)
		}
		if err := guard(); err != nil {
			return nil, err
		}
		confirm := make([]byte, len(raw))
		n, err = unix.Fgetxattr(fd, standaloneCompletionAttribute, confirm)
		if err != nil || n != len(raw) || !bytes.Equal(raw, confirm) {
			return nil, errors.Join(errors.New("standalone removal evidence changed during verification"), err)
		}
		if issue {
			// Recover publication interrupted before its original fsync. Do not
			// retire either live receipt until the existing barrier is durable.
			if err := barrier.Sync(); err != nil {
				return nil, err
			}
		}
		return &archive.Decision, nil
	}
	state, err := readActivationState(store)
	if err != nil {
		return nil, err
	}
	if state == nil || state.record == nil || len(state.record.LegacyCompletionPlan) == 0 {
		return nil, nil
	}
	approval := approvalFromState(store, state)
	if !approval.applied || state.record.Root != root {
		return nil, errors.New("original applied standalone completion authority is absent")
	}
	decision, err := retainedCompletionDecision(state.record)
	if err != nil {
		return nil, err
	}
	verify := func() error {
		current, err := observe()
		if err != nil || current != decision {
			return errors.Join(errors.New("standalone completion differs from the current ownership declaration"), err)
		}
		return errors.Join(approval.Revalidate(ctx), guard())
	}
	if err := verify(); err != nil {
		return nil, err
	}
	source, err := standaloneCompletionSource(state.directory, state.identity, state.appliedIdentity)
	if err != nil {
		return nil, err
	}
	encoded, err := activationCanonical(standaloneCompletionArchive{
		Domain: standaloneCompletionAttribute, Barrier: generation, RootSHA256: activationDigest([]byte(root)),
		SourceSHA256: source, ApprovalSHA256: state.identity.SHA256, ApplicationSHA256: state.appliedIdentity.SHA256,
		PlanSHA256: state.record.PlanSHA256, Decision: decision,
	})
	if err != nil {
		return nil, err
	}
	if _, err := readStandaloneCompletionWire(encoded, generation, root); err != nil {
		return nil, err
	}
	if err := unix.Fsetxattr(fd, standaloneCompletionAttribute, encoded, unix.XATTR_CREATE); err != nil {
		return nil, err
	}
	if err := barrier.Sync(); err != nil {
		return nil, err
	}
	if err := verify(); err != nil {
		return nil, err
	}
	return standaloneCompletionOnBarrierAt(ctx, store, root, barrier, false, observe, guard, generationOf)
}
