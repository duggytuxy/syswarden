//go:build linux

package config

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"

	"golang.org/x/sys/unix"
)

const LegacyCompletionIntentName = ".activation-bash-completion-intent-v1.json"
const LegacyCompletionStateDirectory = "/var/lib/syswarden"
const LegacyCompletionPlanLimit = 512 * 1024

// VerifyAppliedLegacyCompletionPreservation binds the independently observed
// replacement to the current install approval, its application and live inputs.
// Callers under removal custody must recheck the external observation at use.
func VerifyAppliedLegacyCompletionPreservation(expected LegacyCompletionDecision) error {
	store, err := productionActivationStore()
	if err != nil {
		return err
	}
	return verifyAppliedCompletionPreservationAt(context.Background(), store, "/etc/syswarden/config", expected)
}

func verifyAppliedCompletionPreservationAt(ctx context.Context, store activationApprovalStore, root string, expected LegacyCompletionDecision) error {
	decision, err := appliedCompletionPreservationAt(ctx, store, root)
	if err != nil {
		return err
	}
	if decision == nil || *decision != expected {
		return errors.New("applied completion retention differs from the current independent observation")
	}
	return nil
}

// AppliedLegacyCompletionPreservation returns the currently applied retention
// decision for comparison with external ownership before removal. A missing
// decision grants no authority. An unreadable or pending grant is an error.
func AppliedLegacyCompletionPreservation() (*LegacyCompletionDecision, error) {
	store, err := productionActivationStore()
	if err != nil {
		return nil, err
	}
	return appliedCompletionPreservationAt(context.Background(), store, "/etc/syswarden/config")
}

func appliedCompletionPreservationAt(ctx context.Context, store activationApprovalStore, root string) (*LegacyCompletionDecision, error) {
	state, err := readActivationState(store)
	if err != nil {
		return nil, err
	}
	if state == nil || state.record == nil || len(state.record.LegacyCompletionPlan) == 0 {
		return nil, nil
	}
	if state.record.Root != root {
		return nil, errors.New("completion retention approval belongs to another configuration root")
	}
	approval := approvalFromState(store, state)
	if !approval.applied {
		return nil, errors.New("completion retention requires successful application of this install approval")
	}
	decision, err := retainedCompletionDecision(state.record)
	if err != nil {
		return nil, err
	}
	if err := approval.Revalidate(ctx); err != nil {
		return nil, err
	}
	return &decision, nil
}

func VerifyLegacyCompletionInstallPlan(raw []byte, digest string) (LegacyCompletionDecision, error) {
	var plan struct {
		Schema, Operation string
		LegacyCompletion  LegacyCompletionDecision
	}
	if len(raw) == 0 || len(raw) > LegacyCompletionPlanLimit || !activationHex(digest) || fmt.Sprintf("%x", sha256.Sum256(raw)) != digest ||
		json.Unmarshal(raw, &plan) != nil || plan.Schema != "syswarden-command-activation-plan-v2" || plan.Operation != "install" ||
		plan.LegacyCompletion.Disposition != "remove" || plan.LegacyCompletion.OwnershipSHA256 != "" || !activationHex(plan.LegacyCompletion.GenerationSHA256) ||
		!activationHex(plan.LegacyCompletion.StateSHA256) || !activationHex(plan.LegacyCompletion.MovedSHA256) || !activationHex(plan.LegacyCompletion.DirectorySHA256) {
		return LegacyCompletionDecision{}, errors.New("completion intent differs from the approved install plan")
	}
	return plan.LegacyCompletion, nil
}

func LegacyCompletionDirectoryGeneration(directory *os.File) (string, error) {
	lifetime, err := ObserveAPKHookFileGeneration(directory)
	if err != nil {
		return "", err
	}
	var st unix.Stat_t
	if err := unix.Fstat(int(directory.Fd()), &st); err != nil {
		return "", err
	}
	raw, err := json.Marshal(struct {
		Lifetime       APKHookFileGeneration
		Device, Inode  uint64
		Mode, UID, GID uint32
	}{lifetime, st.Dev, st.Ino, st.Mode, st.Uid, st.Gid})
	if err != nil {
		return "", err
	}
	return activationDigest(raw), nil
}

const completionIntentOrigin = "user.syswarden.activation-completion-intent-v1"

// Seal the anonymous intent before its exclusive publication. A regular file
// containing the same plan, even a copy with the same xattr, cannot replay
// the original file handle and birth.
func SealLegacyCompletionIntent(file *os.File, plan string) error {
	seal, err := completionIntentSeal(file, plan)
	if err != nil {
		return err
	}
	return unix.Fsetxattr(int(file.Fd()), completionIntentOrigin, seal[:], unix.XATTR_CREATE)
}

// ErrForeignLegacyCompletionIntent indicates positively observed bytes or
// metadata owned by a different object. I/O errors never carry this sentinel.
var ErrForeignLegacyCompletionIntent = errors.New("foreign completion intent")

func VerifyLegacyCompletionIntentSeal(file *os.File, plan string) error {
	if file == nil {
		return errors.New("completion intent descriptor is unavailable")
	}
	fd := int(file.Fd())
	n, err := unix.Fgetxattr(fd, completionIntentOrigin, nil)
	if errors.Is(err, unix.ENODATA) {
		return ErrForeignLegacyCompletionIntent
	}
	if err != nil {
		return err
	}
	if n != sha256.Size {
		return ErrForeignLegacyCompletionIntent
	}
	var actual [sha256.Size]byte
	n, err = unix.Fgetxattr(fd, completionIntentOrigin, actual[:])
	if err != nil {
		return err
	}
	if n != len(actual) {
		return errors.New("completion origin marker changed while reading")
	}
	seal, err := completionIntentSeal(file, plan)
	if err != nil {
		return err
	}
	if !bytes.Equal(seal[:], actual[:]) {
		return ErrForeignLegacyCompletionIntent
	}
	return nil
}

func completionIntentSeal(file *os.File, plan string) ([sha256.Size]byte, error) {
	if !activationHex(plan) {
		return [sha256.Size]byte{}, errors.New("invalid completion intent plan")
	}
	gen, err := ObserveAPKHookFileGeneration(file)
	if err != nil {
		return [sha256.Size]byte{}, err
	}
	raw, err := json.Marshal(struct {
		Domain, Plan string
		File         APKHookFileGeneration
	}{completionIntentOrigin, plan, gen})
	if err != nil {
		return [sha256.Size]byte{}, err
	}
	return sha256.Sum256(raw), nil
}

// RefusePendingLegacyCompletionForRemoval is called under the existing removal lease
// before a removal barrier can make a pending installation approval unusable.
func RefusePendingLegacyCompletionForRemoval() error {
	return refusePendingLegacyCompletionForRemovalAt(LegacyCompletionStateDirectory, 0, func() (string, error) {
		store, err := productionActivationStore()
		if err != nil {
			return "", err
		}
		state, err := readActivationState(store)
		if err != nil || state == nil || state.record == nil || state.record.Operation != "install" {
			return "", err
		}
		return state.record.PlanSHA256, nil
	})
}

func refusePendingLegacyCompletionForRemovalAt(directory string, uid uint32, originalPlan func() (string, error)) (result error) {
	// An ordinary host without this optional artifact does not open the approval
	// store, take another lock or create state during removal.
	info, err := os.Lstat(filepath.Join(directory, LegacyCompletionIntentName))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	candidate, err := possibleCompletionIntent(info, uid)
	if err != nil || !candidate {
		return err
	}
	root, _, err := openActivationDirectory(directory, uid)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, root.Close()) }()
	named, err := root.Lstat(LegacyCompletionIntentName)
	if err != nil || !os.SameFile(info, named) {
		return errors.Join(errors.New("completion intent changed while pinning its parent"), err)
	}
	return inspectKnownCompletionRemoval(root, uid, originalPlan, completionObservations(), named)
}

func possibleCompletionIntent(info os.FileInfo, uid uint32) (bool, error) {
	if info == nil {
		return false, errors.New("completion intent metadata unavailable")
	}
	if info.Mode() != 0600 || info.Size() <= 0 || info.Size() > LegacyCompletionPlanLimit {
		return false, nil
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st.Ino == 0 {
		return false, errors.New("completion intent identity unavailable")
	}
	return st.Uid == uid && st.Gid == uid && st.Nlink == 1, nil
}

type completionRemovalObservations struct {
	read       func(*os.Root, string, uint32, int64) ([]byte, activationFileIdentity, error)
	generation func(*os.File) (string, error)
	stat       func(*os.File) (os.FileInfo, error)
	seal       func(*os.File, string) error
}

func completionObservations() completionRemovalObservations {
	return completionRemovalObservations{readActivationFile, LegacyCompletionDirectoryGeneration, (*os.File).Stat, VerifyLegacyCompletionIntentSeal}
}

func inspectCompletionRemoval(root *os.Root, uid uint32, originalPlan func() (string, error), ops completionRemovalObservations) (result error) {
	info, err := root.Lstat(LegacyCompletionIntentName)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	return inspectKnownCompletionRemoval(root, uid, originalPlan, ops, info)
}

func inspectKnownCompletionRemoval(root *os.Root, uid uint32, originalPlan func() (string, error), ops completionRemovalObservations, info os.FileInfo) (result error) {
	candidate, err := possibleCompletionIntent(info, uid)
	if err != nil || !candidate {
		return err
	}
	raw, identity, err := ops.read(root, LegacyCompletionIntentName, uid, LegacyCompletionPlanLimit)
	if err != nil {
		return err
	}
	before, err := activationFileFrom(info, raw, uid, LegacyCompletionPlanLimit)
	if err != nil || identity != before {
		return errors.Join(errors.New("completion intent changed during bounded read"), err)
	}
	actual := activationDigest(raw)
	bound, err := VerifyLegacyCompletionInstallPlan(raw, actual)
	if err != nil {
		return nil
	}
	intent, err := root.OpenFile(LegacyCompletionIntentName, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, intent.Close()) }()
	heldInfo, err := ops.stat(intent)
	if err != nil {
		return err
	}
	heldIdentity, err := activationFileFrom(heldInfo, raw, uid, LegacyCompletionPlanLimit)
	if err != nil || heldIdentity != identity {
		return errors.Join(errors.New("completion intent changed before observing its marker"), err)
	}
	if err := ops.seal(intent, actual); err != nil {
		if errors.Is(err, ErrForeignLegacyCompletionIntent) {
			return nil
		}
		return err
	}
	approved, err := originalPlan()
	if err != nil || approved != actual {
		return err
	}
	parent, err := root.Open(".")
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, parent.Close()) }()
	generation, err := ops.generation(parent)
	if err != nil {
		return err
	}
	if generation != bound.StateSHA256 {
		return errors.New("authenticated pending completion changed its original state directory; retain the approval for review")
	}
	return errors.New("settle the pending legacy Bash completion with its original config activate approval before product removal")
}
