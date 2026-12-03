//go:build linux

package system

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

const debHistoryAttemptAttribute = "user.syswarden.deb.history-publication.v1"
const debHistoryCandidateLimit = 64

type debHistoryAttempt struct {
	Plan      string `json:"plan"`
	Seed      string `json:"seed"`
	Parent    string `json:"parent"`
	Slot      int    `json:"slot,omitempty"`
	Directory string `json:"directory,omitempty"`
}

func (a debHistoryAttempt) nonce(slot int) string {
	return apkTransitionDigest([]byte(fmt.Sprintf("syswarden-deb-history-directory/v1 %s %d\n", a.Seed, slot)))
}

func (a debHistoryAttempt) valid(plan, parent string) bool {
	return validSHA256(plan) && a.Plan == plan && validSHA256(a.Seed) && a.Parent == parent && validSHA256(parent) && a.Slot >= 0 && a.Slot < debHistoryCandidateLimit && (a.Directory == "" && a.Slot == 0 || validSHA256(a.Directory))
}

func debHistoryDirectoryDigest(dir *pinnedServiceDirectory) (string, error) {
	gen, err := debFinishFileGeneration(dir.file)
	if err != nil {
		return "", err
	}
	return debFinishDigest(gen)
}

func debHistoryBackups() (*pinnedServiceDirectory, error) {
	dir, err := openExistingPinnedServiceDirectory(filepath.Dir(debHistoryArchivePrefix))
	if err != nil {
		return nil, err
	}
	if err := attestRetainedDirectoryParent(dir.root.Name(), dir, false); err != nil {
		return nil, errors.Join(err, closeAPKExecutionDirectory(dir))
	}
	return dir, nil
}

// The signed repair content is unchanged. Its origin directory first records
// the approved digest, the existing backup parent and an unpredictable seed.
// Every path this attempt can expose is now identifiable across power loss.
func debHistoryStartAttempt(custody, parent *pinnedServiceDirectory, plan string) (debHistoryAttempt, error) {
	var empty debHistoryAttempt
	original, err := debHistoryDirectoryDigest(parent)
	if err != nil {
		return empty, err
	}
	a, err := readDebPreparedXattr[debHistoryAttempt](custody.file, debHistoryAttemptAttribute)
	if err != nil {
		return empty, err
	}
	if a != nil {
		if !a.valid(plan, original) {
			return empty, errors.New("historical archival reservation differs from the original parent or plan")
		}
		return *a, nil
	}
	var seed [32]byte
	if _, err := rand.Read(seed[:]); err != nil {
		return empty, err
	}
	next := debHistoryAttempt{Plan: plan, Parent: original, Seed: hex.EncodeToString(seed[:])}
	if err := writeDebPreparedXattr(custody.file, debHistoryAttemptAttribute, next); err != nil {
		return empty, err
	}
	return next, nil
}

func (a debHistoryAttempt) name(slot int) string {
	return filepath.Base(debHistoryArchivePrefix) + a.nonce(slot)
}

// An interrupted mkdir without a committed generation confers no ownership.
// Never inspect or change that entry. A subsequent approved operation can
// exclusively create the next name derived from the same original intent.
func (a debHistoryAttempt) unselected(parent *pinnedServiceDirectory) ([]string, error) {
	var paths []string
	for slot := 0; slot < debHistoryCandidateLimit; slot++ {
		if a.Directory != "" && slot == a.Slot {
			continue
		}
		name := a.name(slot)
		_, err := parent.root.Lstat(name)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		paths = append(paths, filepath.Join(parent.root.Name(), name))
	}
	return paths, nil
}

func debHistoryUnselected(custody *pinnedServiceDirectory, plan string) (_ []string, result error) {
	a, err := readDebPreparedXattr[debHistoryAttempt](custody.file, debHistoryAttemptAttribute)
	if err != nil || a == nil {
		return nil, err
	}
	parent, err := debHistoryBackups()
	if err != nil {
		return nil, err
	}
	defer func() { result = errors.Join(result, closeAPKExecutionDirectory(parent)) }()
	original, err := debHistoryDirectoryDigest(parent)
	if err != nil || !a.valid(plan, original) {
		return nil, errors.Join(errors.New("historical attempt no longer identifies its original plan and backup parent"), err)
	}
	return a.unselected(parent)
}

func (a debHistoryAttempt) reserve(ctx context.Context, parent, custody *pinnedServiceDirectory, device uint64) (_ *pinnedServiceDirectory, _ debHistorySelection, result error) {
	var empty debHistorySelection
	parentGen, err := debFinishFileGeneration(parent.file)
	if err != nil || parentGen.Device != device {
		return nil, empty, errors.Join(errors.New("historical archival requires the original modules filesystem"), err)
	}
	original, err := debFinishDigest(parentGen)
	if err != nil || !a.valid(a.Plan, original) {
		return nil, empty, errors.Join(errors.New("historical backup parent changed during reservation"), err)
	}
	current, err := readDebPreparedXattr[debHistoryAttempt](custody.file, debHistoryAttemptAttribute)
	if err != nil || current == nil || *current != a {
		return nil, empty, errors.Join(errors.New("historical reservation lost its original custody"), err)
	}
	slot := a.Slot
	var dir *pinnedServiceDirectory
	if a.Directory != "" {
		dir, err = openAPKRemovalProducerChild(ctx, parent, a.name(slot), false)
	} else {
		for ; slot < debHistoryCandidateLimit; slot++ {
			dir, err = openAPKRemovalProducerChild(ctx, parent, a.name(slot), true)
			if !errors.Is(err, os.ErrExist) {
				break
			}
		}
	}
	if err != nil || dir == nil {
		return nil, empty, errors.Join(errors.New("historical archive candidate unavailable; preserve every unselected path"), err)
	}
	defer func() {
		if result != nil {
			result = errors.Join(result, closeAPKExecutionDirectory(dir))
		}
	}()
	gen, err := debFinishFileGeneration(dir.file)
	if err != nil || gen.Device != device {
		return nil, empty, errors.Join(errors.New("historical archive requires the original filesystem"), err)
	}
	tag, err := debFinishDigest(gen)
	if err != nil {
		return nil, empty, err
	}
	if a.Directory != "" {
		if tag != a.Directory {
			return nil, empty, errors.New("preserve the replacement of the original reserved archive")
		}
	} else {
		a.Slot = slot
		a.Directory = tag
		raw, err := apkExecutionJSON(a)
		if err != nil {
			return nil, empty, err
		}
		if err := unix.Fsetxattr(custody.fd, debHistoryAttemptAttribute, raw, unix.XATTR_REPLACE); err != nil {
			return nil, empty, err
		}
		if err := custody.file.Sync(); err != nil {
			return nil, empty, err
		}
	}
	if err := attestRetainedDirectoryParent(parent.root.Name(), parent, false); err != nil {
		return nil, empty, err
	}
	witness, err := debFinishDigest(a)
	if err != nil {
		return nil, empty, err
	}
	return dir, debHistorySelection{Plan: a.Plan, Nonce: a.nonce(slot), Directory: gen, PublicationSHA256: witness}, nil
}

func debHistoryPublishPlan(ctx context.Context, custody *pinnedServiceDirectory, p debHistoryPlan, digest string) (result error) {
	parent, err := debHistoryBackups()
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, closeAPKExecutionDirectory(parent)) }()
	attempt, err := debHistoryStartAttempt(custody, parent, digest)
	if err != nil {
		return err
	}
	return debHistoryPublishReserved(ctx, parent, custody, p, digest, attempt)
}

func debHistoryPublishReserved(ctx context.Context, parent, custody *pinnedServiceDirectory, p debHistoryPlan, digest string, attempt debHistoryAttempt) (result error) {
	raw, err := apkExecutionJSON(p)
	if err != nil || apkTransitionDigest(raw) != digest || digest != attempt.Plan {
		return errors.Join(errors.New("historical plan differs before publication"), err)
	}
	dir, selection, err := attempt.reserve(ctx, parent, custody, p.ModulesDirectory.Device)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, closeAPKExecutionDirectory(dir)) }()
	if err := debFinishValidateEntries(dir, map[string]bool{"plan.json": true}); err != nil {
		return err
	}
	if err := writeAPKHookDirectoryRecord(dir, "plan.json", raw); err != nil {
		return err
	}
	if err := attestRetainedDirectoryParent(dir.root.Name(), dir, false); err != nil {
		return err
	}
	return writeDebPreparedXattr(custody.file, debHistoryAttribute, selection)
}
