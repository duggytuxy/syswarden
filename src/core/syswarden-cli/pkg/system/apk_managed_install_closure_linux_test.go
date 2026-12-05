//go:build linux

package system

import "crypto/ed25519"

// Mechanical hook fixtures exercise the signed closure separately from the
// complete archive reader covered by the managed installation tests.
func validateAPKManagedInstallClosureWithKeys(journal *pinnedServiceDirectory, plan string, witness *apkManagedInstallWitness, native apkLauncherNativeRecord, submitted string, keys map[string]ed25519.PublicKey) error {
	_, err := readAPKManagedInstallClosureWithKeys(journal, plan, witness, native, submitted, keys)
	return err
}
