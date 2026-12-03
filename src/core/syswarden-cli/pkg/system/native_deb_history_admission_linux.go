//go:build linux

package system

import (
	"context"
	"errors"
	"os"
)

const debHistoricalTerminalSHA256 = "8b53d2c3127158327a958c1948741f91fd91e607257df72ae783789feeb7138b"

func debHistoryTerminalSupports(origin nativeDEBFinishOrigin) (result error) {
	f, err := openDEBFinishOriginal("/var/lib/dpkg/info/syswarden.prerm")
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, f.Close()) }()
	script, err := extractDebianSignedTerminal(f, origin.PrermSHA256)
	if err != nil || apkTransitionDigest(script) != debHistoricalTerminalSHA256 {
		return errors.Join(errors.New("historical archival requires the signed prerm with exact flat-file retention"), err)
	}
	return nil
}

// Both enrollment and the native prerm use this boundary, before either can
// begin teardown. A preparation without this new disposition cannot confer
// retention of a historical flat file.
func debHistoryAdmission(custody *pinnedServiceDirectory, origin nativeDEBFinishOrigin, marker *debPreparedBarrier) (digest string, result error) {
	if origin.RepairExecutionSHA256 == "" || origin.Package != "syswarden" {
		return "", nil
	}
	archive, p, digest, err := debHistoryReadPlan(custody, origin, marker)
	if err != nil {
		return "", err
	}
	if archive == nil {
		attempt, err := readDebPreparedXattr[debHistoryAttempt](custody.file, debHistoryAttemptAttribute)
		if err != nil || attempt != nil {
			return "", errors.Join(errors.New("historical archival publication remains incomplete; resume the exact backup review"), err)
		}
		return "", debHistoryUnapproved(debHistoricalBackup)
	}
	defer func() { result = errors.Join(result, closeAPKExecutionDirectory(archive)) }()
	return digest, p.files(archive, false, true)
}

func debHistoryUnapproved(path string) error {
	f, err := openDEBFinishOriginal(path)
	if f != nil {
		_ = f.Close()
	}
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return errors.Join(errors.New("preserve the historical flat backup before Debian teardown; review recover-removal deb historical-config with independently verified backups or use the existing reviewed inactive-backup archival"), err)
}

func debHistoryFromIntent(i debFinishIntent) (_ *debHistoryPlan, result error) {
	h := i.Prepared
	if h == nil || h.HistorySHA256 == "" {
		return nil, nil
	}
	custody, _, err := openDebPreparedOrigin(i.Origin)
	if err != nil {
		return nil, err
	}
	defer func() { result = errors.Join(result, closeAPKExecutionDirectory(custody)) }()
	archive, p, digest, err := debHistoryReadPlan(custody, i.Origin, &h.Original)
	if err != nil {
		return nil, err
	}
	if archive == nil {
		return nil, errors.New("historical archival custody disappeared")
	}
	defer func() { result = errors.Join(result, closeAPKExecutionDirectory(archive)) }()
	if digest != h.HistorySHA256 {
		return nil, errors.New("historical retention differs from enrolled Debian disposition")
	}
	if err := p.files(archive, false, true); err != nil {
		return nil, err
	}
	return &p, nil
}

func currentDebPrermHistory() (plan *debHistoryPlan, result error) {
	if os.Getenv("DPKG_MAINTSCRIPT_NAME") != "prerm" || os.Getenv("DPKG_MAINTSCRIPT_PACKAGE") != "syswarden" {
		return nil, nil
	}
	if _, err := os.Lstat(debFinishRoot); errors.Is(err, os.ErrNotExist) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	backend, err := openDEBFinishBackend("/var/lib/dpkg", 0, 0)
	if err != nil {
		return nil, err
	}
	defer func() { result = errors.Join(result, backend.close()) }()
	result = withDebNativePrerm(context.Background(), backend, func(_ *pinnedServiceDirectory, prerm debNativePrerm) error {
		plan, err = debHistoryFromIntent(prerm.intent)
		return err
	})
	return plan, result
}
