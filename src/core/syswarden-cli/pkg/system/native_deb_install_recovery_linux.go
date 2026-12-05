//go:build linux

package system

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
)

const debInstallExitName = "native-exit.json"

type debInstallExit struct {
	Schema  string           `json:"schema"`
	Intent  string           `json:"intent_sha256"`
	Post    string           `json:"postinstall_sha256"`
	Manager apkNativeProcess `json:"manager"`
}

// Only the coordinator that waited successfully for its own child writes this
// record. A subsequent reader compares the record and cannot recreate it.
func debInstallSuccessfulExit(i debInstallIntent, pre debInstallPhase, postHash string) ([]byte, error) {
	if i.Schema != debInstallOriginSchema || !validSHA256(pre.Intent) || !validSHA256(postHash) ||
		pre.Manager.PID <= 1 || pre.Manager.Start == 0 || pre.Manager.ParentPID != i.Coordinator.PID {
		return nil, errors.New("Debian installation lacks its original native exit authority")
	}
	return apkExecutionJSON(debInstallExit{"syswarden-deb-install-native-exit/v1", pre.Intent, postHash, pre.Manager})
}

func readDEBInstallExit(dir *pinnedServiceDirectory, i debInstallIntent, pre debInstallPhase, postHash string) (string, error) {
	expected, err := debInstallSuccessfulExit(i, pre, postHash)
	if err != nil {
		return "", err
	}
	raw, err := readAPKTransitionBytes(dir, debInstallExitName, 16384)
	if err != nil || !bytes.Equal(raw, expected) {
		return "", errors.Join(errors.New("original successful dpkg exit is unavailable; preserve the incomplete installation"), err)
	}
	return apkTransitionDigest(raw), nil
}

// DEBInstallRecoveryReview binds the archive and original manager's successful
// exit to a new approval on a distinct recovery boot.
type DEBInstallRecoveryReview struct {
	Package      string `json:"package"`
	Version      string `json:"release_version"`
	Archive      string `json:"archive_sha256"`
	Manifest     string `json:"manifest_sha256"`
	Exit         string `json:"native_exit_sha256"`
	OriginalBoot string `json:"original_boot"`
	RecoveryBoot string `json:"recovery_boot"`
}

func debInstallRecoveryReview(i debInstallIntent, exit, boot string) (DEBInstallRecoveryReview, string, error) {
	if !validSHA256(exit) || !debFinishBootPattern.MatchString(i.Boot+"\n") ||
		!debFinishBootPattern.MatchString(boot+"\n") || i.Boot == boot {
		return DEBInstallRecoveryReview{}, "", errors.New("Debian installation recovery requires the original successful exit and a distinct boot")
	}
	plan := DEBInstallRecoveryReview{i.Package, i.Archive.Version, i.Archive.Artifact.SHA256, i.Archive.Manifest, exit, i.Boot, boot}
	raw, err := apkExecutionJSON(plan)
	return plan, apkTransitionDigest(raw), err
}

func validateDEBInstallClosure(dir *pinnedServiceDirectory, i debInstallIntent, pre debInstallPhase, postHash string, closed debInstallClosed) error {
	if i.Schema == debInstallLegacySchema {
		if closed.ExitSHA256 != "" || closed.RecoveryBoot != "" || closed.RecoveryApproval != "" {
			return errors.New("legacy Debian install closure contains unsupported recovery evidence")
		}
		return nil
	}
	exit, err := readDEBInstallExit(dir, i, pre, postHash)
	if err != nil || closed.ExitSHA256 != exit {
		return errors.Join(errors.New("Debian installation closure differs from the durable native exit"), err)
	}
	if closed.RecoveryBoot != "" || closed.RecoveryApproval != "" {
		_, digest, err := debInstallRecoveryReview(i, exit, closed.RecoveryBoot)
		if err != nil || digest != closed.RecoveryApproval {
			return errors.Join(errors.New("Debian install recovery approval does not match its closure"), err)
		}
	}
	return nil
}

func publishDEBInstallClosure(dir *pinnedServiceDirectory, closed debInstallClosed) error {
	raw, err := apkExecutionJSON(closed)
	if err != nil {
		return err
	}
	return writeAPKHookDirectoryRecord(dir, "closed.json", raw)
}

// RecoverNativeDEBInstall inspects an already installed generation. It never
// dispatches dpkg or recreates a missing native exit. A blank approval performs
// read-only review. The supplied sealed archive remains caller-owned.
func RecoverNativeDEBInstall(ctx context.Context, bundle, version, name string, fd int32, approve string) (plan DEBInstallRecoveryReview, digest string, result error) {
	ctx, cancel, err := nativeUpdateContext(ctx)
	if err != nil {
		return plan, "", err
	}
	defer cancel()
	if !validNativeProductPackageName(name) || (approve != "" && !validSHA256(approve)) {
		return plan, "", errors.New("invalid Debian install recovery identity or approval")
	}
	held, err := duplicateSubmittedDEB(fd)
	if err != nil {
		return plan, "", err
	}
	defer func() { result = errors.Join(result, held.Close()) }()
	source, _, err := openDEBInstallBundle(ctx, bundle, name, version, nil)
	if err != nil {
		return plan, "", err
	}
	if _, err := identifySubmittedDEB(ctx, held, source); err != nil {
		return plan, "", err
	}
	path := filepath.Join(debInstallOrigins, name)
	dir, err := debFinishRootAt(path, false)
	if err != nil {
		return plan, "", err
	}
	defer func() { result = errors.Join(result, closeAPKExecutionDirectory(dir)) }()
	retained, archive, err := openDEBInstallBundle(ctx, filepath.Join(path, "bundle"), name, version, nil)
	if err != nil || retained != source {
		return plan, "", errors.Join(errors.New("original Debian installation bundle differs"), err)
	}
	var i debInstallIntent
	if _, err := nativeUpdateRead(dir, "intent.json", &i); err != nil || i.Schema != debInstallOriginSchema || i.Package != name || i.Archive != retained {
		return plan, "", errors.Join(errors.New("installation intent does not support exact Debian recovery"), err)
	}
	member, ok := nativeUpdateArchiveMember(archive, qualificationPackageCLIPath)
	self, err := observeAPKNativeProcess(ctx, os.Getpid())
	if err != nil || !ok || self.Executable.SHA256 != member.SHA256 || i.Coordinator.Executable.SHA256 != member.SHA256 || i.Coordinator.PID <= 1 || i.Coordinator.Start == 0 || i.Descriptor < 3 {
		return plan, "", errors.Join(errors.New("Debian recovery and original coordinators must match the signed CLI"), err)
	}
	db, err := openDEBFinishBackend("/var/lib/dpkg", 0, 0)
	if err != nil {
		return plan, "", err
	}
	defer func() { result = errors.Join(result, db.close()) }()
	boot, err := debFinishBootID()
	if err != nil {
		return plan, "", err
	}
	err = db.withLease(ctx, i.Backend, func() error {
		check := func(pre, post debInstallPhase) error {
			if err := debInstallWitnessScripts(archive, name, pre, post); err != nil {
				return err
			}
			if err := verifyDEBInstalledObjects(ctx, i, archive, post, "installed"); err != nil {
				return err
			}
			return errors.Join(ctx.Err(), attestRetainedDirectoryParent(path, dir, false), db.named())
		}
		plan, digest, err = finishDEBInstallRecovery(dir, i, boot, approve, check)
		return err
	})
	return plan, digest, err
}

func finishDEBInstallRecovery(dir *pinnedServiceDirectory, i debInstallIntent, boot, approve string, check func(debInstallPhase, debInstallPhase) error) (plan DEBInstallRecoveryReview, digest string, err error) {
	if _, err := dir.root.Lstat("closed.json"); !errors.Is(err, os.ErrNotExist) {
		return plan, "", errors.Join(errors.New("Debian installation closure already exists or is ambiguous"), err)
	}
	pre, post, postHash, err := readDEBInstallPhases(dir, i)
	if err != nil {
		return plan, "", err
	}
	exit, err := readDEBInstallExit(dir, i, pre, postHash)
	if err != nil {
		return plan, "", err
	}
	if err := check(pre, post); err != nil {
		return plan, "", err
	}
	var observed debInstallIntent
	raw, err := nativeUpdateRead(dir, "intent.json", &observed)
	if err != nil || apkTransitionDigest(raw) != pre.Intent {
		return plan, "", errors.Join(errors.New("original Debian installation intent changed"), err)
	}
	plan, digest, err = debInstallRecoveryReview(i, exit, boot)
	if err != nil || approve == "" {
		return plan, digest, err
	}
	if digest != approve {
		return plan, digest, errors.New("approval differs from the current Debian install recovery review")
	}
	confirmed, _, confirmedPost, err := readDEBInstallPhases(dir, i)
	if err != nil || confirmedPost != postHash {
		return plan, digest, errors.Join(errors.New("original Debian installation phases changed after review"), err)
	}
	if current, err := readDEBInstallExit(dir, i, confirmed, confirmedPost); err != nil || current != exit {
		return plan, digest, errors.Join(errors.New("original dpkg exit changed after review"), err)
	}
	closed := debInstallClosed{Intent: pre.Intent, Postinstall: postHash, ManagerPID: pre.Manager.PID,
		ExitSHA256: exit, RecoveryBoot: boot, RecoveryApproval: digest}
	return plan, digest, publishDEBInstallClosure(dir, closed)
}
