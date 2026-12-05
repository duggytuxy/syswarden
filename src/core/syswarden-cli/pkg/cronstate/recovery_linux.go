//go:build linux

package cronstate

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"reflect"
	"syscall"
)

// RecoveryReview describes only the retained scheduling transaction. It grants
// no authority to activate a policy, select a list, or edit the root crontab.
type RecoveryReview struct {
	Pending bool
	Action  string
	SHA256  string
}

type recoveryArtifact struct {
	Identity journalIdentity
	Modified syscall.Timespec
	Changed  syscall.Timespec
}

type recoverySnapshot struct {
	Schema          string
	Root            string
	Directory       string
	DirectoryDevice uint64
	DirectoryInode  uint64
	CLI             string
	LegacyPresent   bool
	LegacySize      int
	LegacySHA256    string
	Artifacts       map[string]recoveryArtifact
}

// RecoveryPlan retains the original directory and scheduling writer lock from
// review through exact-state application. Close releases those resources.
type RecoveryPlan struct {
	options   Options
	directory openedDirectory
	lock      *cronWriterHandle
	legacy    legacyState
	snapshot  recoverySnapshot
	review    RecoveryReview
	used      bool
	closed    bool
}

func captureRecoverySnapshot(options Options, directory openedDirectory) (recoverySnapshot, legacyState, RecoveryReview, error) {
	var empty recoverySnapshot
	var review RecoveryReview
	if err := options.AttestCronDProvider(); err != nil {
		return empty, legacyState{}, review, err
	}
	if err := reattestDirectoryPath(options, directory.identity); err != nil {
		return empty, legacyState{}, review, err
	}
	legacy, err := readLegacy(options.ReadRootCrontab)
	if err != nil {
		return empty, legacyState{}, review, err
	}
	transaction, err := inspectTransactionFiles(directory.root, options)
	if err != nil {
		return empty, legacyState{}, review, err
	}
	if _, _, _, err := inspectOwned(directory.root, options); err != nil {
		return empty, legacyState{}, review, err
	}
	if _, _, err := inspectPending(directory.root, options); err != nil {
		return empty, legacyState{}, review, err
	}
	retired, content, present, err := inspectFile(directory.root, retiredFileName, options.FileOwnerUID, options.FileOwnerGID, 0600, 0644)
	if err != nil {
		return empty, legacyState{}, review, err
	}
	if present {
		if err := validatePendingContent(retired, content, options.CLIPath); err != nil {
			return empty, legacyState{}, review, err
		}
	}
	if (transaction.journalPresent || transaction.commitPresent) && !legacySnapshotMatchesRecord(legacy, transaction.record) {
		return empty, legacyState{}, review, errors.New("root crontab changed since the pending scheduling transaction")
	}
	snapshot := recoverySnapshot{Schema: "syswarden-cron-recovery-v1", Root: options.RootPath, Directory: options.DirectoryPath, DirectoryDevice: directory.identity.device, DirectoryInode: directory.identity.inode, CLI: options.CLIPath, LegacyPresent: legacy.present, LegacySize: len(legacy.content), LegacySHA256: fmt.Sprintf("%x", sha256.Sum256([]byte(legacy.content))), Artifacts: make(map[string]recoveryArtifact)}
	for _, name := range []string{options.FileName, pendingFileName, retiredFileName, transactionFileName, transactionRetired, commitFileName, commitRetired} {
		modes := []fs.FileMode{0600}
		if name == options.FileName || name == pendingFileName || name == retiredFileName {
			modes = append(modes, 0644)
		}
		before, statErr := directory.root.Lstat(name)
		if statErr != nil && !errors.Is(statErr, os.ErrNotExist) {
			return empty, legacyState{}, review, statErr
		}
		identity, _, exists, err := inspectFile(directory.root, name, options.FileOwnerUID, options.FileOwnerGID, modes...)
		if err != nil {
			return empty, legacyState{}, review, err
		}
		artifact := recoveryArtifact{Identity: journalIdentityFromFile(identity, exists)}
		if exists {
			if statErr != nil {
				return empty, legacyState{}, review, errors.New("cron recovery artifact appeared during observation")
			}
			after, err := directory.root.Lstat(name)
			if err != nil {
				return empty, legacyState{}, review, err
			}
			first, err := unixStat(before)
			if err != nil {
				return empty, legacyState{}, review, err
			}
			last, err := unixStat(after)
			if err != nil {
				return empty, legacyState{}, review, err
			}
			if !os.SameFile(before, after) || first.Mtim != last.Mtim || first.Ctim != last.Ctim || uint64(last.Dev) != identity.device || last.Ino != identity.inode {
				return empty, legacyState{}, review, errors.New("cron recovery artifact changed during observation")
			}
			artifact.Modified, artifact.Changed = last.Mtim, last.Ctim
			if name != options.FileName {
				review.Pending = true
			}
		} else if statErr == nil {
			return empty, legacyState{}, review, errors.New("cron recovery artifact disappeared during observation")
		}
		snapshot.Artifacts[name] = artifact
	}
	if err := verifyRecoveryEnvironment(directory, options, legacy, true); err != nil {
		return empty, legacyState{}, review, err
	}
	switch {
	case transaction.commitPresent:
		review.Action = "finish_committed_cleanup"
	case transaction.journalPresent:
		review.Action = "restore_original_schedule"
	case review.Pending:
		review.Action = "discard_unpublished_candidate"
	default:
		review.Action = "none"
	}
	wire, err := json.Marshal(snapshot)
	if err != nil {
		return empty, legacyState{}, review, err
	}
	review.SHA256 = fmt.Sprintf("%x", sha256.Sum256(wire))
	return snapshot, legacy, review, nil
}

// PrepareRecovery only reads existing evidence. It does not recover a journal,
// create a lock file, normalize configuration, or dispatch a service operation.
func PrepareRecovery(ctx context.Context, options Options) (_ *RecoveryPlan, result error) {
	if ctx == nil {
		return nil, errors.New("cron recovery requires a context")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	options = normalizeOptions(options)
	if err := validateOptions(options); err != nil {
		return nil, err
	}
	if options.AttestCronDProvider == nil {
		return nil, errors.New("cron recovery requires an attested live provider")
	}
	plan := &RecoveryPlan{options: options}
	defer func() {
		if result != nil {
			result = errors.Join(result, plan.Close())
		}
	}()
	var err error
	plan.directory, err = openProtectedDirectory(options)
	if err != nil {
		return nil, err
	}
	plan.lock, err = lockDirectory(plan.directory.root, options)
	if err != nil {
		return nil, err
	}
	plan.options.writerLease = plan.lock.lease
	plan.snapshot, plan.legacy, plan.review, err = captureRecoverySnapshot(options, plan.directory)
	if err != nil {
		return nil, err
	}
	confirmed, legacy, review, err := captureRecoverySnapshot(options, plan.directory)
	if err != nil {
		return nil, err
	}
	if !reflect.DeepEqual(plan.snapshot, confirmed) || !sameLegacySnapshot(plan.legacy, legacy) || plan.review != review {
		return nil, errors.New("cron recovery evidence changed during review")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return plan, nil
}

func (plan *RecoveryPlan) Review() RecoveryReview {
	if plan == nil {
		return RecoveryReview{}
	}
	return plan.review
}

// Apply restores the recorded original schedule or finalizes its durable commit.
// It never chooses a new schedule or treats recovery as policy activation.
func (plan *RecoveryPlan) Apply(ctx context.Context, approved string, preflight func() error) error {
	if plan == nil || plan.closed || plan.used || ctx == nil || preflight == nil {
		return errors.New("cron recovery authority is unavailable or consumed")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if !plan.review.Pending || approved == "" || approved != plan.review.SHA256 {
		return errors.New("cron recovery requires approval of the exact pending transaction")
	}
	if err := preflight(); err != nil {
		return err
	}
	snapshot, _, review, err := captureRecoverySnapshot(plan.options, plan.directory)
	if err != nil {
		return err
	}
	if review != plan.review || !reflect.DeepEqual(snapshot, plan.snapshot) {
		return errors.New("cron recovery evidence changed after review")
	}
	plan.used = true
	options := bindMutationGuard(plan.options, plan.directory, plan.legacy, true)
	guard := options.mutationGuard
	options.mutationGuard = func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := preflight(); err != nil {
			return err
		}
		return guard()
	}
	legacy, err := recoverTransaction(plan.directory, plan.lock.File, options, plan.legacy, true)
	if err != nil {
		return err
	}
	after, _, review, err := captureRecoverySnapshot(options, plan.directory)
	if err != nil {
		return err
	}
	if review.Pending || !sameLegacySnapshot(legacy, plan.legacy) || after.LegacySHA256 != plan.snapshot.LegacySHA256 || after.LegacyPresent != plan.snapshot.LegacyPresent {
		return errors.New("cron recovery did not reach a verified terminal state")
	}
	return errors.Join(ctx.Err(), preflight())
}

func (plan *RecoveryPlan) Close() error {
	if plan == nil || plan.closed {
		return nil
	}
	plan.closed = true
	var result error
	if plan.lock != nil {
		result = errors.Join(plan.lock.File.Close(), plan.lock.lease.Close())
	}
	if plan.directory.root != nil {
		result = errors.Join(result, plan.directory.root.Close())
	}
	return result
}
