//go:build linux

package config

import (
	"golang.org/x/sys/unix"
	"os"
)

func holdConfigurationPublication(path string, original os.FileInfo) (*activationPolicyLease, error) {
	uid, err := activationOwnerUID(int64(os.Geteuid()))
	if err != nil {
		return nil, err
	}
	return lockConfigurationDirectory(path, uid, original, unix.LOCK_EX)
}
