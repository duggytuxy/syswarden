//go:build linux

package system

import (
	"errors"
	"os"
)

// Callers create a new 0600 file exclusively and sync its parent after close.
// Keep incomplete writes non-executable for recovery. Apply the exact final
// mode on the same descriptor so neither a name change nor umask selects it.
func finishPrivateNativeExecutable(file *os.File, writeErr error) error {
	if writeErr == nil {
		writeErr = file.Chmod(0700) // #nosec G302 -- [0700] Only the owner may run the retained helper or private dispatcher.
	}
	return errors.Join(writeErr, file.Sync(), file.Close())
}

func finishAPKTransitionGate(file *os.File, writeErr error) error {
	if writeErr == nil {
		writeErr = file.Chmod(0755) // #nosec G302 -- [0755] APK requires the public commit hook to be executable with owner-only writes.
	}
	return errors.Join(writeErr, file.Sync(), file.Close())
}
