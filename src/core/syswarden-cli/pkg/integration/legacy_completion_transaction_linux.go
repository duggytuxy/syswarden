//go:build linux

package integration

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
	"syswarden-cli/config"
	"syswarden-cli/pkg/sshpolicy"
	"syswarden-cli/pkg/system"
)

const completionPlanLimit = config.LegacyCompletionPlanLimit

func completionPlanHash(value string) bool {
	data, err := hex.DecodeString(value)
	return err == nil && len(data) == sha256.Size && hex.EncodeToString(data) == value
}

func completionPrivateNames(digest string) (string, string) {
	return config.LegacyCompletionIntentName, ".syswarden.syswarden-completion-file-" + digest + ".tmp"
}

func approvedCompletionFromPlan(raw []byte, digest string) (LegacyBashCompletionReview, error) {
	decision, err := config.VerifyLegacyCompletionInstallPlan(raw, digest)
	return LegacyBashCompletionReview(decision), err
}

func readCompletionIntent(d *os.File, name, digest string, uid, gid uint32) (_ exactOwnedArtifactInspection, result error) {
	var st unix.Stat_t
	err := unix.Fstatat(int(d.Fd()), name, &st, unix.AT_SYMLINK_NOFOLLOW)
	if errors.Is(err, unix.ENOENT) {
		return exactOwnedArtifactInspection{}, nil
	}
	if err != nil {
		return exactOwnedArtifactInspection{}, err
	}
	if st.Size <= 0 || st.Size > completionPlanLimit || st.Mode != unix.S_IFREG|0600 || st.Uid != uid || st.Gid != gid || st.Nlink != 1 {
		return exactOwnedArtifactInspection{}, config.ErrForeignLegacyCompletionIntent
	}
	sum, err := hex.DecodeString(digest)
	if err != nil || len(sum) != sha256.Size {
		return exactOwnedArtifactInspection{}, errors.New("invalid completion plan digest")
	}
	want := exactOwnedArtifactExpectation{label: "approved completion intent", name: name, size: st.Size, permittedModes: map[uint32]struct{}{0600: {}}}
	copy(want.digest[:], sum)
	item, err := inspectExactOwnedArtifact(d, name, want, uid, gid)
	if err != nil {
		return exactOwnedArtifactInspection{}, err
	}
	if !item.identity.exists || ownedArtifactIdentity(&st, item.identity.digest) != item.identity {
		return exactOwnedArtifactInspection{}, errors.New("private completion intent changed while reading")
	}
	if !item.exact {
		return exactOwnedArtifactInspection{}, config.ErrForeignLegacyCompletionIntent
	}
	if _, err := approvedCompletionFromPlan(item.content, digest); err != nil {
		return exactOwnedArtifactInspection{}, config.ErrForeignLegacyCompletionIntent
	}
	fd, err := unix.Openat(int(d.Fd()), name, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return exactOwnedArtifactInspection{}, err
	}
	held := os.NewFile(uintptr(fd), name)
	defer func() {
		if closeErr := held.Close(); closeErr != nil {
			result = closeErr
		}
	}()
	var current unix.Stat_t
	if err := unix.Fstat(fd, &current); err != nil || ownedArtifactIdentity(&current, item.identity.digest) != item.identity {
		return exactOwnedArtifactInspection{}, errors.Join(errors.New("completion intent changed before seal validation"), err)
	}
	if err := config.VerifyLegacyCompletionIntentSeal(held, digest); err != nil {
		return exactOwnedArtifactInspection{}, err
	}
	return item, nil
}

// InspectPendingLegacyCompletion reads only the names derived from this durable approval.
func InspectPendingLegacyCompletion(digest string) (pending bool, result error) {
	if !completionPlanHash(digest) {
		return false, errors.New("missing durable completion plan digest")
	}
	state, exists, err := productionCompletionPaths.openState(0, 0)
	if err != nil || !exists {
		return false, err
	}
	defer func() { result = errors.Join(result, state.Close()) }()
	intent, err := readCompletionIntent(state, config.LegacyCompletionIntentName, digest, 0, 0)
	if err != nil {
		if !errors.Is(err, config.ErrForeignLegacyCompletionIntent) {
			return false, err
		}
		// A foreign fixed name cannot acquire authority from an unrelated approval.
		// Preserve it. If the prior plan has a private payload, require explicit review.
		d, exists, openErr := openExistingOwnedArtifactDirectoryAt(productionCompletionPaths.hooks, legacyCompletionDirectoryName, 0, 0)
		if openErr != nil || !exists {
			return false, openErr
		}
		defer func() { result = errors.Join(result, d.Close()) }()
		_, stage := completionPrivateNames(digest)
		if requireOwnedArtifactAbsent(d, stage, "prior completion slot") == nil {
			return false, nil
		}
		return false, err
	}
	if intent.exact {
		bound, err := approvedCompletionFromPlan(intent.content, digest)
		current, genErr := config.LegacyCompletionDirectoryGeneration(state)
		if err != nil || genErr != nil || current != bound.StateSHA256 {
			return false, errors.Join(errors.New("completion intent changed its original state directory"), err, genErr)
		}
	}
	return intent.exact, nil
}

func RecoverLegacyCompletion(digest string, guard func() error) error {
	return guardedCompletionTransaction(LegacyBashCompletionReview{}, nil, digest, true, guard)
}

func publishCompletionIntent(dir *os.File, name string, plan []byte, digest string) (result error) {
	fd, err := unix.Openat(int(dir.Fd()), ".", unix.O_TMPFILE|unix.O_RDWR|unix.O_CLOEXEC, 0600)
	if err != nil {
		return err
	}
	file := os.NewFile(uintptr(fd), "unpublished completion intent")
	defer func() { result = errors.Join(result, file.Close()) }()
	if _, err := file.Write(plan); err != nil {
		return err
	}
	if err := config.SealLegacyCompletionIntent(file, digest); err != nil {
		return err
	}
	if err := errors.Join(file.Chmod(0600), file.Sync()); err != nil {
		return err
	}
	if err := unix.Linkat(fd, "", int(dir.Fd()), name, unix.AT_EMPTY_PATH); err != nil {
		return err
	}
	return dir.Sync()
}

func observeCompletionName(dir *os.File, name string, expected exactOwnedArtifactExpectation, uid, gid uint32) (exists bool, review LegacyBashCompletionReview, result error) {
	item, err := inspectExactOwnedArtifact(dir, name, expected, uid, gid)
	if err != nil || !item.exact {
		return item.identity.exists, review, err
	}
	fd, err := unix.Openat(int(dir.Fd()), name, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return true, review, err
	}
	file := os.NewFile(uintptr(fd), name)
	defer func() { result = errors.Join(result, file.Close()) }()
	var stat unix.Stat_t
	if err := unix.Fstat(fd, &stat); err != nil || ownedArtifactIdentity(&stat, item.identity.digest) != item.identity {
		return true, review, errors.Join(errors.New("completion name changed during inspection"), err)
	}
	review, err = identifyLegacyCompletion(dir, file, item.identity)
	return true, review, err
}

func runLegacyCompletionTransaction(paths completionPaths, uid, gid uint32, expected exactOwnedArtifactExpectation, reviewed LegacyBashCompletionReview,
	plan []byte, digest string, resume bool, guard func() error, ops exactOwnedArtifactRemovalOptions,
) (result error) {
	if !completionPlanHash(digest) || guard == nil {
		return errors.New("completion retirement requires an active install approval")
	}
	dir, exists, err := openExistingOwnedArtifactDirectoryAt(paths.hooks, legacyCompletionDirectoryName, uid, gid)
	if err != nil || !exists {
		return errors.Join(errors.New("completion retirement directory is unavailable"), err)
	}
	defer func() { result = errors.Join(result, dir.Close()) }()
	state, exists, err := paths.openState(uid, gid)
	if err != nil || !exists {
		return errors.Join(errors.New("original completion state directory is unavailable"), err)
	}
	defer func() { result = errors.Join(result, state.Close()) }()
	stateGeneration, err := config.LegacyCompletionDirectoryGeneration(state)
	if err != nil {
		return err
	}
	if err := unix.Flock(int(dir.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return err
	}
	originalDir, err := dir.Stat()
	if err != nil {
		return err
	}
	check := func() (result error) {
		if err := guard(); err != nil {
			return err
		}
		currentState, present, err := paths.openState(uid, gid)
		if err != nil || !present {
			return errors.Join(errors.New("named completion state directory changed"), err)
		}
		defer func() { result = errors.Join(result, currentState.Close()) }()
		generation, err := config.LegacyCompletionDirectoryGeneration(currentState)
		if err != nil || generation != stateGeneration {
			return errors.Join(errors.New("named completion state generation changed"), err)
		}
		now, exists, err := openExistingOwnedArtifactDirectoryAt(paths.hooks, legacyCompletionDirectoryName, uid, gid)
		if err != nil || !exists {
			return errors.Join(errors.New("completion retirement parent changed"), err)
		}
		defer func() { result = errors.Join(result, now.Close()) }()
		stat, err := now.Stat()
		if err != nil || !os.SameFile(originalDir, stat) {
			return errors.Join(errors.New("completion retirement parent changed"), err)
		}
		return nil
	}
	if err := check(); err != nil {
		return err
	}
	ticket, stage := completionPrivateNames(digest)
	if !resume {
		bound, err := approvedCompletionFromPlan(plan, digest)
		if err != nil || bound != reviewed {
			return errors.Join(errors.New("completion retirement is outside the approved plan"), err)
		}
		present, live, err := observeCompletionName(dir, expected.name, expected, uid, gid)
		live.StateSHA256 = stateGeneration
		if err != nil || !present || live != reviewed {
			return errors.Join(errors.New("reviewed completion generation changed before intent"), err)
		}
		for _, name := range []string{exactArtifactQuarantineName(expected.name), stage} {
			if err := requireOwnedArtifactAbsent(dir, name, "completion private name"); err != nil {
				return err
			}
		}
		if err := publishCompletionIntent(state, ticket, plan, digest); err != nil {
			return err
		}
	}
	intent, err := readCompletionIntent(state, ticket, digest, uid, gid)
	if err != nil || !intent.exact || !resume && !bytes.Equal(intent.content, plan) {
		return errors.Join(errors.New("original completion intent is unavailable"), err)
	}
	approved, err := approvedCompletionFromPlan(intent.content, digest)
	if err != nil {
		return err
	}
	attest := func() error {
		parentGeneration, err := config.LegacyCompletionDirectoryGeneration(dir)
		if err != nil || parentGeneration != approved.DirectorySHA256 || stateGeneration != approved.StateSHA256 {
			return errors.Join(errors.New("original approved completion directory generation changed"), err)
		}
		if err := check(); err != nil {
			return err
		}
		now, err := readCompletionIntent(state, ticket, digest, uid, gid)
		if err != nil || now.identity != intent.identity {
			return errors.Join(errors.New("original completion intent changed"), err)
		}
		return requireOwnedArtifactAbsent(dir, exactArtifactQuarantineName(expected.name), "unrelated historical quarantine")
	}
	// Re-sync an intent whose publication may have been interrupted.
	if err := errors.Join(attest(), state.Sync()); err != nil {
		return err
	}
	ops.faultPoint("intent-durable")
	public, live, err := observeCompletionName(dir, expected.name, expected, uid, gid)
	if err != nil {
		return err
	}
	private, moved, err := observeCompletionName(dir, stage, expected, uid, gid)
	if err != nil {
		return err
	}
	if public && private {
		return errors.New("public and private completion names coexist; preserve both and obtain an explicit operator disposition")
	}
	if public {
		live.StateSHA256 = stateGeneration
		if live != approved {
			return errors.New("public completion generation changed; retain it and the intent for an explicit operator disposition")
		}
		if err := attest(); err != nil {
			return err
		}
		if err := ops.renameat2(int(dir.Fd()), expected.name, int(dir.Fd()), stage, unix.RENAME_NOREPLACE); err != nil {
			return err
		}
		private, moved, err = observeCompletionName(dir, stage, expected, uid, gid)
		if err != nil || !private || moved.MovedSHA256 != approved.MovedSHA256 {
			// This invocation witnessed the move. Restore the displaced item only into a free public slot.
			restore := ops.renameat2(int(dir.Fd()), stage, int(dir.Fd()), expected.name, unix.RENAME_NOREPLACE)
			return errors.Join(errors.New("displaced completion did not match the approval; inspect both names if restoration failed"), err, restore, dir.Sync())
		}
		if err := dir.Sync(); err != nil {
			return err
		}
		ops.faultPoint("move-durable")
	}
	if private {
		if moved.MovedSHA256 != approved.MovedSHA256 {
			return errors.New("private completion generation has no removal authority; preserve it for explicit operator review")
		}
		if err := attest(); err != nil {
			return err
		}
		private, final, err := observeCompletionName(dir, stage, expected, uid, gid)
		if err != nil || !private || final != moved {
			return errors.Join(errors.New("private completion changed before removal"), err)
		}
		if err := requireOwnedArtifactAbsent(dir, expected.name, "public completion"); err != nil {
			return err
		}
		if err := ops.unlinkat(int(dir.Fd()), stage, 0); err != nil {
			return err
		}
	}
	if err := dir.Sync(); err != nil {
		return err
	}
	ops.faultPoint("withdrawn-durable")
	if err := attest(); err != nil {
		return err
	}
	for _, name := range []string{stage, expected.name} {
		if err := requireOwnedArtifactAbsent(dir, name, "completion retirement name"); err != nil {
			return err
		}
	}
	if err := ops.unlinkat(int(state.Fd()), ticket, 0); err != nil {
		return err
	}
	return state.Sync()
}

// CheckLegacyCompletionReservation requires both private names to be available for retirement.
func CheckLegacyCompletionReservation(digest string) error {
	return LegacyBashCompletionReview{Disposition: "remove"}.CheckReservation(digest)
}

// CheckReservation checks the private names before approval publication and consumption.
func (r LegacyBashCompletionReview) CheckReservation(digest string) error {
	if !completionPlanHash(digest) || (r.Disposition != "remove" && r.Disposition != "retain-operator") {
		return errors.New("invalid completion private reservation")
	}
	if err := system.RequireUnoccupiedDEBRemovalEnrollment(); err != nil {
		return err
	}
	return r.checkReservationAt(productionCompletionPaths, digest, 0, 0)
}

func (r LegacyBashCompletionReview) checkReservationAt(paths completionPaths, digest string, uid, gid uint32) (result error) {
	d, exists, err := openExistingOwnedArtifactDirectoryAt(paths.hooks, legacyCompletionDirectoryName, uid, gid)
	if err != nil || !exists {
		return errors.Join(errors.New("completion directory unavailable before approval"), err)
	}
	defer func() { result = errors.Join(result, d.Close()) }()
	ticket, stage := completionPrivateNames(digest)
	if err := requireOwnedArtifactAbsent(d, stage, "completion private file"); err != nil {
		return err
	}
	state, exists, err := paths.openState(uid, gid)
	if err != nil {
		return err
	}
	if !exists {
		if r.Disposition != "retain-operator" {
			return errors.New("missing completion state directory")
		}
		// First activation creates this directory after its read-only host check.
		// A retention plan needs no intent. Verify absence under the original
		// trusted parent and check the ticket normally once the store exists.
		parentPath := filepath.Dir(paths.state)
		parent, present, err := openExistingOwnedArtifactDirectoryAt(filepath.Dir(parentPath), filepath.Base(parentPath), uid, gid)
		if err != nil || !present {
			return errors.Join(errors.New("completion state parent unavailable before approval"), err)
		}
		defer func() { result = errors.Join(result, parent.Close()) }()
		return requireOwnedArtifactAbsent(parent, filepath.Base(paths.state), "completion state directory")
	}
	defer func() { result = errors.Join(result, state.Close()) }()
	return requireOwnedArtifactAbsent(state, ticket, "completion intent")
}

func guardedCompletionTransaction(review LegacyBashCompletionReview, plan []byte, digest string, resume bool, guard func() error) (result error) {
	if guard == nil {
		return errors.New("missing completion approval custody")
	}
	lease, err := sshpolicy.AcquireActivationEffectLifecycle(context.Background())
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, lease.Close()) }()
	// The pre-invoke process releases its exclusive flock before prerm starts.
	// Its published enrollment keeps a new effect out of that interval. An
	// original intent from an older installation still has its own recovery.
	underLease := func() error {
		return checkCompletionLifecycle(resume, guard, lease.RequireNoRemoval, system.RequireUnoccupiedDEBRemovalEnrollment)
	}
	return runLegacyCompletionTransaction(productionCompletionPaths, 0, 0, legacyCompletionExpectation(), review, plan, digest, resume, underLease, defaultExactOwnedArtifactRemovalOptions())
}

func checkCompletionLifecycle(resume bool, approval, noRemovalBarrier, noEnrollment func() error) error {
	if err := errors.Join(approval(), noRemovalBarrier()); err != nil {
		return err
	}
	if resume {
		return nil
	}
	return noEnrollment()
}
