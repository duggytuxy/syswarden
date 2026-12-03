//go:build linux

package config

import (
	"bytes"
	"context"
	"errors"
	"log"
	"sync"

	"golang.org/x/sys/unix"
)

var runtimeActivationMu sync.Mutex

// This strong process-lifetime reference intentionally has no shutdown Close.
// Cancellation and main's return path do not establish that every handler,
// downloader and worker has stopped. The kernel releases the OFD at process
// exit, including fatal startup exit. CLOEXEC excludes child executables from
// this bounded core-only claim; independently running descendants still need
// their own custody and are not covered by this lease.
var processRuntimeActivation *activationRuntimeCustody

// LoadRuntimeConfig acquires existing executable-bound approval custody before
// configuration consumption. Failed loading closes the new owner before any
// workers start. Successful loading transfers the owner to this process until
// exit. Inspection/preservation loading remains a separate non-runtime API.
func LoadRuntimeConfig() error {
	runtimeActivationMu.Lock()
	defer runtimeActivationMu.Unlock()
	if processRuntimeActivation != nil {
		return errors.New("runtime configuration already has a process-lifetime owner")
	}
	owner, diagnostics, err := loadRuntimeConfigDirectory(context.Background(), "/etc/syswarden/config", activationStateDirectory, 0, loadApprovedConfigDirectory)
	if err != nil {
		return err
	}
	processRuntimeActivation = owner
	for _, key := range diagnostics.DeprecatedKeys {
		log.Printf("[WARNING] Deprecated configuration key: %s", key)
	}
	for _, key := range diagnostics.UnknownKeys {
		log.Printf("[WARNING] Unknown configuration key: %s", key)
	}
	return nil
}

func loadRuntimeConfigDirectory(ctx context.Context, configPath, statePath string, uid uint32, load func(context.Context, string, string, uint32) (Diagnostics, error)) (_ *activationRuntimeCustody, diagnostics Diagnostics, result error) {
	if ctx == nil || load == nil {
		return nil, diagnostics, errors.New("runtime loading requires a context and approved loader")
	}
	if err := ctx.Err(); err != nil {
		return nil, diagnostics, err
	}
	approval, err := readCoreActivationApproval(statePath, uid)
	if err != nil {
		return nil, diagnostics, err
	}
	if approval.record.Schema != activationExecutableApprovalSchema || !activationHex(approval.record.CoreExecutableSHA256) || approval.record.Root != configPath {
		return nil, diagnostics, errors.New("runtime custody requires current executable-bound approval")
	}
	var owner *activationRuntimeCustody
	defer func() {
		if result != nil && owner != nil {
			result = errors.Join(result, owner.Close())
		}
	}()
	configRoot, rootIdentity, err := openActivationDirectory(configPath, uid)
	if err != nil {
		return nil, diagnostics, err
	}
	defer func() { result = errors.Join(result, configRoot.Close()) }()
	if rootIdentity != approval.record.RootIdentity {
		return nil, diagnostics, errors.New("runtime configuration root changed")
	}
	publication, err := configRoot.Open(".")
	if err != nil {
		return nil, diagnostics, err
	}
	defer func() { result = errors.Join(result, publication.Close()) }()
	if err := unix.Flock(int(publication.Fd()), unix.LOCK_SH|unix.LOCK_NB); err != nil {
		return nil, diagnostics, errors.New("configuration publication already holds custody")
	}
	stateRoot, directory, err := openActivationDirectory(statePath, uid)
	if err != nil {
		return nil, diagnostics, err
	}
	_, lock, readErr := readActivationFile(stateRoot, activationLockName, uid, 0)
	closeErr := stateRoot.Close()
	if err := errors.Join(readErr, closeErr); err != nil {
		return nil, diagnostics, err
	}
	if directory != approval.directory {
		return nil, diagnostics, errors.New("runtime activation namespace changed")
	}
	owner, err = openActivationRuntimeCustody(statePath, uid, directory, lock)
	if err != nil {
		return nil, diagnostics, err
	}
	if err := owner.acquire(false); err != nil {
		return nil, diagnostics, err
	}
	check := func() error {
		if err := owner.Revalidate(); err != nil {
			return err
		}
		current, err := readCoreActivationApproval(statePath, uid)
		if err != nil || current.directory != approval.directory || current.file != approval.file || !bytes.Equal(current.raw, approval.raw) {
			return errors.Join(errors.New("runtime approval changed during startup custody"), err)
		}
		root, actual, err := openActivationDirectory(configPath, uid)
		if err != nil {
			return err
		}
		if err := root.Close(); err != nil {
			return err
		}
		if actual != approval.record.RootIdentity {
			return errors.New("runtime configuration root was replaced")
		}
		return ctx.Err()
	}
	if err := check(); err != nil {
		return nil, diagnostics, err
	}
	diagnostics, err = load(ctx, configPath, statePath, uid)
	if err != nil {
		return nil, diagnostics, err
	}
	loaded, err := LoadedActivationPolicy()
	if err != nil || loaded.ApprovalSHA256 != activationDigest(approval.raw) || loaded.CoreExecutableSHA256 != approval.record.CoreExecutableSHA256 {
		return nil, diagnostics, errors.Join(errors.New("runtime consumption does not match its held approval"), err)
	}
	if err := check(); err != nil {
		return nil, diagnostics, err
	}
	// Configuration directory custody protects only consumption. Approval
	// publication requires its exclusive counterpart. Do not take a flock on
	// .approval.lock: the parent may publish MarkApplied during nested startup.
	if err := unix.Flock(int(publication.Fd()), unix.LOCK_UN); err != nil {
		return nil, diagnostics, err
	}
	if err := owner.Revalidate(); err != nil {
		return nil, diagnostics, err
	}
	return owner, diagnostics, nil
}
