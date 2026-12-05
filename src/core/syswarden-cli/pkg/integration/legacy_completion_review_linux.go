//go:build linux

package integration

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"syswarden-cli/config"

	"golang.org/x/sys/unix"
)

// LegacyBashCompletionReview identifies the item an installation approval can retire.
type LegacyBashCompletionReview config.LegacyCompletionDecision

type completionPaths struct{ hooks, state string }

var productionCompletionPaths = completionPaths{legacyCompletionParentDirectory, config.LegacyCompletionStateDirectory}

func (p completionPaths) openState(uid, gid uint32) (*os.File, bool, error) {
	return openExistingOwnedArtifactDirectoryAt(filepath.Dir(p.state), filepath.Base(p.state), uid, gid)
}

func (r LegacyBashCompletionReview) Detail() string {
	const path = "/etc/bash_completion.d/syswarden"
	switch r.Disposition {
	case "remove":
		return "Retire the exact Bash completion at " + path + " through a plan-bound private intent and quarantine (generation SHA256 " + r.GenerationSHA256 + ")."
	case "retain-operator":
		return "Retain the locally diverted Debian administrator Bash completion at " + path + " during activation and native removal (file generation SHA256 " + r.GenerationSHA256 + ", diversion generation SHA256 " + r.OwnershipSHA256 + ")."
	case "absent":
		return "Confirm absence of the legacy Bash completion at " + path + "."
	default:
		return "Preserve the administrator or ambiguous Bash completion state at " + path + "."
	}
}

func InspectLegacyBashCompletion() (LegacyBashCompletionReview, error) {
	review, err := legacyBashCompletionAt(productionCompletionPaths, 0, 0, legacyCompletionExpectation())
	if err != nil || review.Disposition != "preserve" {
		return review, err
	}
	declared, observeErr := declaredCompletionAt("/", 0, 0)
	if observeErr != nil || declared.Disposition != "retain-operator" {
		return review, nil
	}
	return declared, nil
}

func (r LegacyBashCompletionReview) Apply(plan []byte, digest string, guard func() error) error {
	if r.Disposition == "retain-operator" {
		now, err := InspectLegacyBashCompletion()
		if err != nil || now != r {
			return errors.Join(errors.New("declared administrator completion changed after approval"), err)
		}
		return nil
	}
	if r.Disposition == "remove" {
		return guardedCompletionTransaction(r, plan, digest, false, guard)
	}
	return applyPreservedLegacyCompletionAt(productionCompletionPaths, 0, 0, legacyCompletionExpectation(), r)
}

func applyPreservedLegacyCompletionAt(paths completionPaths, uid, gid uint32, expected exactOwnedArtifactExpectation, reviewed LegacyBashCompletionReview) error {
	now, err := legacyBashCompletionAt(paths, uid, gid, expected)
	if err != nil || now != reviewed || reviewed.Disposition == "remove" {
		return errors.Join(errors.New("completion no longer matches the reviewed preservation decision"), err)
	}
	return nil
}

func legacyBashCompletionAt(paths completionPaths, uid, gid uint32, expected exactOwnedArtifactExpectation) (review LegacyBashCompletionReview, result error) {
	directory, exists, err := openExistingOwnedArtifactDirectoryAt(paths.hooks, legacyCompletionDirectoryName, uid, gid)
	var ambiguous *ownedArtifactDirectoryAmbiguityError
	switch {
	case errors.As(err, &ambiguous):
		return LegacyBashCompletionReview{Disposition: "preserve"}, nil
	case err != nil:
		return review, err
	case !exists:
		return LegacyBashCompletionReview{Disposition: "absent"}, nil
	}
	defer func() { result = errors.Join(result, directory.Close()) }()
	var stat unix.Stat_t
	err = unix.Fstatat(int(directory.Fd()), exactArtifactQuarantineName(expected.name), &stat, unix.AT_SYMLINK_NOFOLLOW)
	if err == nil {
		return LegacyBashCompletionReview{Disposition: "preserve"}, nil
	}
	if !errors.Is(err, unix.ENOENT) {
		return review, err
	}
	exists, review, err = observeCompletionName(directory, expected.name, expected, uid, gid)
	switch {
	case err != nil:
		return review, err
	case !exists:
		return LegacyBashCompletionReview{Disposition: "absent"}, nil
	case review.Disposition == "":
		return LegacyBashCompletionReview{Disposition: "preserve"}, nil
	default:
		if review.Disposition != "remove" {
			return review, nil
		}
		state, exists, err := paths.openState(uid, gid)
		if err != nil || !exists {
			return LegacyBashCompletionReview{Disposition: "preserve"}, nil
		}
		defer func() { result = errors.Join(result, state.Close()) }()
		if err := requireOwnedArtifactAbsent(state, config.LegacyCompletionIntentName, "completion intent"); err != nil {
			return LegacyBashCompletionReview{Disposition: "preserve"}, nil
		}
		review.StateSHA256, err = config.LegacyCompletionDirectoryGeneration(state)
		if err != nil {
			return LegacyBashCompletionReview{Disposition: "preserve"}, nil
		}
		return review, nil
	}
}

// Retain an exact file only as a preservation case when the filesystem cannot
// distinguish a reused inode across the review and application processes.
func identifyLegacyCompletion(directory, held *os.File, id exactOwnedArtifactIdentity) (LegacyBashCompletionReview, error) {
	parent, err := config.LegacyCompletionDirectoryGeneration(directory)
	if err != nil {
		return LegacyBashCompletionReview{Disposition: "preserve"}, nil
	}
	file, err := config.ObserveAPKHookFileGeneration(held)
	if err != nil {
		return LegacyBashCompletionReview{Disposition: "preserve"}, nil
	}
	metadata := struct {
		Directory            string
		File                 config.APKHookFileGeneration
		Device, Inode, Links uint64
		Mode, UID, GID       uint32
		Bytes                int64
		Modified, Changed    unix.Timespec
		ContentSHA256        [sha256.Size]byte
	}{parent, file, id.dev, id.ino, id.nlink, id.mode, id.uid, id.gid, id.size, id.mtime, id.ctime, id.digest}
	generation, err := json.Marshal(metadata)
	if err != nil {
		return LegacyBashCompletionReview{}, err
	}
	// Renaming updates ctime; the inode handle, birth, contents and other
	// metadata must survive the move into the recorded private slot.
	metadata.Changed = unix.Timespec{}
	moved, err := json.Marshal(metadata)
	if err != nil {
		return LegacyBashCompletionReview{}, err
	}
	return LegacyBashCompletionReview{Disposition: "remove", DirectorySHA256: parent, GenerationSHA256: fmt.Sprintf("%x", sha256.Sum256(generation)), MovedSHA256: fmt.Sprintf("%x", sha256.Sum256(moved))}, nil
}
