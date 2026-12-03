//go:build linux

package cronstate

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"strings"

	"golang.org/x/sys/unix"
)

type activationDirectoryIdentity struct {
	Path   string
	Device uint64
	Inode  uint64
	Mode   uint32
	UID    uint32
	GID    uint32
}

// activationDirectoryEvidence walks every component from the caller's trusted
// filesystem root through no-follow directory descriptors. Production uses /.
func activationDirectoryEvidence(options Options) ([]activationDirectoryIdentity, error) {
	fd, err := unix.Open(options.RootPath, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	defer func() { _ = unix.Close(fd) }()
	var identities []activationDirectoryIdentity
	path := "."
	components := append([]string{""}, strings.Split(filepath.ToSlash(options.DirectoryPath), "/")...)
	for _, component := range components {
		if component != "" {
			next, err := unix.Openat(fd, component, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
			if err != nil {
				return nil, fmt.Errorf("open activation cron directory %s: %w", component, err)
			}
			_ = unix.Close(fd)
			fd = next
			path = filepath.Join(path, component)
		}
		var stat unix.Stat_t
		if err := unix.Fstat(fd, &stat); err != nil {
			return nil, err
		}
		if int64(stat.Uid) != int64(options.DirectoryOwnerUID) || int64(stat.Gid) != int64(options.DirectoryOwnerGID) || stat.Mode&0022 != 0 {
			return nil, fmt.Errorf("activation cron directory %s has unsafe ownership or permissions", path)
		}
		identities = append(identities, activationDirectoryIdentity{path, uint64(stat.Dev), stat.Ino, stat.Mode, stat.Uid, stat.Gid})
	}
	return identities, nil
}

// PreflightForActivation is read-only and never waits for another cron writer.
// The root-crontab reader must be command-free and read-only; provider attestation
// must be read-only. Its digest binds the protected directory ancestry, exact
// legacy bytes/absence and owned cron inode.
// A digest records evidence; it is not approval or proof of applied scheduling.
func PreflightForActivation(options Options, haEnabled bool) (Inspection, string, error) {
	return preflightForActivation(options, haEnabled, nil)
}

// PreflightForActivation reads the same scheduling evidence under this exact
// retained lease. It never acquires, releases or transfers writer custody.
func (lease *WriterLease) PreflightForActivation(options Options, haEnabled bool) (inspection Inspection, digest string, result error) {
	options = normalizeOptions(options)
	if err := lease.validateObservationOptions(options); err != nil {
		return Inspection{}, "", err
	}
	defer func() {
		result = errors.Join(result, lease.validateObservationOptions(options))
		if result != nil {
			inspection, digest = Inspection{}, ""
		}
	}()
	return preflightForActivation(options, haEnabled, lease)
}

func (lease *WriterLease) validateObservationOptions(options Options) error {
	if lease == nil || options.RootPath != lease.options.RootPath ||
		options.FileOwnerUID != lease.options.FileOwnerUID || options.FileOwnerGID != lease.options.FileOwnerGID ||
		options.DirectoryOwnerUID != lease.options.DirectoryOwnerUID || options.DirectoryOwnerGID != lease.options.DirectoryOwnerGID {
		return errors.New("scheduling observation requires the exact retained writer lease and filesystem owner")
	}
	return lease.Validate()
}

func preflightForActivation(options Options, haEnabled bool, lease *WriterLease) (Inspection, string, error) {
	options = normalizeOptions(options)
	if err := validateOptions(options); err != nil {
		return Inspection{}, "", err
	}
	before, err := activationDirectoryEvidence(options)
	if err != nil {
		return Inspection{}, "", err
	}
	var digest string
	inspection, err := inspectSchedulingWithLease(options, lease, func(directory openedDirectory, legacy legacyState, owned journalIdentity) error {
		after, err := activationDirectoryEvidence(options)
		if err != nil {
			return err
		}
		if !reflect.DeepEqual(before, after) {
			return fmt.Errorf("activation cron directory ancestry changed during inspection")
		}
		last := after[len(after)-1]
		if directory.identity != (unixIdentity{device: last.Device, inode: last.Inode}) {
			return fmt.Errorf("activation cron directory changed during inspection")
		}
		wire, err := json.Marshal(struct {
			Schema        string
			Root          string
			Directories   []activationDirectoryIdentity
			FileName      string
			CLIPath       string
			LegacyPresent bool
			LegacySHA256  string
			Owned         journalIdentity
		}{"syswarden-activation-cronstate-v1", options.RootPath, after, options.FileName, options.CLIPath, legacy.present, fmt.Sprintf("%x", sha256.Sum256([]byte(legacy.content))), owned})
		if err != nil {
			return err
		}
		digest = fmt.Sprintf("%x", sha256.Sum256(wire))
		return nil
	})
	if err != nil {
		return Inspection{}, "", err
	}
	// Exact owned HA scheduling is retired by the approved reconciliation.
	// A root-crontab entry needs its separate administrator review.
	if !haEnabled && inspection.LegacyHACount == 1 {
		return Inspection{}, "", fmt.Errorf("HA synchronization remains scheduled while HA is disabled")
	}
	return inspection, digest, nil
}
