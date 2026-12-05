//go:build linux

package system

import (
	"context"
	"errors"
	"os"
	"path/filepath"
)

type debNativePrerm struct {
	intent       debFinishIntent
	intentSHA256 string
	shell        apkNativeProcess
	script       debFinishFile
}

func authenticateDebNativePrerm(ctx context.Context, backend *debFinishBackend, intent debFinishIntent, raw []byte) (debNativePrerm, error) {
	p := debNativePrerm{intent: intent, intentSHA256: apkTransitionDigest(raw)}
	boot, err := debFinishBootID()
	if err != nil || boot != intent.Boot || backend.origin != intent.Backend {
		return p, errors.Join(errors.New("original Debian preparation backend or boot changed"), err)
	}
	manager, args, err := nativeRemovalAdmissionProcess(ctx)
	if err != nil || manager != intent.Manager || apkTransitionDigest(args) != intent.ArgumentsSHA256 {
		return p, errors.Join(errors.New("Debian preparation requires the admitted native process"), err)
	}
	if err := backend.attestManagerLock(manager.PID); err != nil {
		return p, err
	}
	p.shell, err = observeAPKNativeProcess(ctx, os.Getppid())
	if err != nil {
		return p, err
	}
	p.script, err = debFinishAuthenticatePrerm(ctx, intent, p.shell)
	if err != nil {
		return p, err
	}
	installed, err := debFinishNamedFile("/"+qualificationPackageCLIPath, 0750, maximumAPKExecutionHelperBytes)
	if err != nil || installed != intent.InstalledCLI {
		return p, errors.Join(errors.New("original Debian source CLI generation differs"), err)
	}
	return p, debPreparedRunningCLI(intent.InstalledCLI)
}

func withDebNativePrerm(ctx context.Context, backend *debFinishBackend, act func(*pinnedServiceDirectory, debNativePrerm) error) (result error) {
	dir, err := debFinishRootAt(debFinishRoot, false)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, closeAPKExecutionDirectory(dir)) }()
	intent, raw, err := readDEBFinishIntent(dir)
	if err != nil {
		return err
	}
	p, err := authenticateDebNativePrerm(ctx, backend, intent, raw)
	if err != nil {
		return err
	}
	if err := act(dir, p); err != nil {
		return err
	}
	return backend.attestManagerLock(intent.Manager.PID)
}

func (p debNativePrerm) barrier(dir *pinnedServiceDirectory, publish bool) (_ *debPreparedBarrier, result error) {
	installation, source, err := openDebPreparedOrigin(p.intent.Origin)
	if err != nil {
		return nil, err
	}
	defer func() { result = errors.Join(result, closeAPKExecutionDirectory(installation)) }()
	return p.barrierAt(dir, installation, filepath.Dir(RemovalTombstonePath), source, publish)
}

// The native transaction and the operator preparation have distinct private
// custody. Only a fresh ordinary publication may create a marker. A prepared
// enrollment must present the exact attempt and marker from the installation.
func (p debNativePrerm) barrierAt(dir, installation *pinnedServiceDirectory, statePath string, source debPreparedSource, publish bool) (*debPreparedBarrier, error) {
	custody, other := dir, installation
	prepared := p.intent.Prepared
	if prepared != nil {
		custody, other = installation, dir
	}
	receipt, err := readDebPreparedBarrier(other)
	if err != nil {
		return nil, err
	}
	attempt, err := readDebPreparedXattr[debPreparedAttempt](other.file, debPreparedAttemptAttribute)
	if err != nil || receipt != nil || attempt != nil {
		return nil, errors.Join(errors.New("conflicting Debian removal barrier custody"), err)
	}
	marker, err := debPreparedMarker(custody, statePath, source, publish && prepared == nil)
	if err != nil || marker == nil || prepared != nil && *marker != prepared.Original {
		return nil, errors.Join(errors.New("original Debian transaction barrier is absent or changed"), err)
	}
	for _, held := range []*pinnedServiceDirectory{dir, installation} {
		if err := attestRetainedDirectoryParent(held.root.Name(), held, false); err != nil {
			return nil, err
		}
	}
	original, err := debFinishFileGeneration(installation.file)
	if err != nil {
		return nil, err
	}
	// The separate seal command runs in the same prerm shell. Bind the shell,
	// committed admission and installation directory alongside the marker.
	wire, err := apkExecutionJSON(struct {
		Intent       string              `json:"intent_sha256"`
		Shell        apkNativeProcess    `json:"prerm_shell"`
		Installation debFinishGeneration `json:"installation_directory"`
		Marker       debPreparedBarrier  `json:"marker"`
	}{p.intentSHA256, p.shell, original, *marker})
	if err != nil {
		return nil, err
	}
	if err := debFinishCommitment(dir, "barrier", wire, publish); err != nil {
		return nil, err
	}
	return marker, nil
}
