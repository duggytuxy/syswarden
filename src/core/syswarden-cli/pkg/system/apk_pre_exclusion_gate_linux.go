//go:build linux

package system

import (
	"context"
	"errors"
	"os"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

type apkPreExclusionAbsentGate struct {
	Schema            string `json:"schema"`
	PublicationSHA256 string `json:"publication_sha256"`
	Name              string `json:"name"`
}

func readAPKPublishedGate(directory *pinnedServiceDirectory, publication apkGatePublication, mode os.FileMode) (_ apkTransitionHostEntry, result error) {
	if err := verifyAPKPublicationParent(directory, publication.Parent); err != nil {
		return apkTransitionHostEntry{}, err
	}
	actual, err := readAPKNativeHookMode(directory.root, publication.Name, mode)
	if err != nil {
		return apkTransitionHostEntry{}, err
	}
	file, err := directory.root.OpenFile(publication.Name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return apkTransitionHostEntry{}, err
	}
	defer func() { result = errors.Join(result, file.Close()) }()
	info, err := file.Stat()
	if err != nil {
		return apkTransitionHostEntry{}, err
	}
	identity, err := apkLauncherIdentity(info)
	if err != nil || identity != actual.Identity {
		return apkTransitionHostEntry{}, errors.Join(errors.New("APK published gate changed while opening"), err)
	}
	birth, err := apkGateBirthOf(file)
	if err != nil || !matchAPKGatePublication(actual, birth, publication) {
		return apkTransitionHostEntry{}, errors.Join(errors.New("APK named gate is not the durably declared inode"), err)
	}
	named, err := directory.root.Lstat(publication.Name)
	if err != nil {
		return apkTransitionHostEntry{}, err
	}
	confirmed, err := apkLauncherIdentity(named)
	if err != nil || confirmed != identity {
		return apkTransitionHostEntry{}, errors.Join(errors.New("APK published gate name changed"), err)
	}
	if err := verifyAPKPublicationParent(directory, publication.Parent); err != nil {
		return apkTransitionHostEntry{}, err
	}
	return actual, nil
}

func apkPreExclusionGateRecordNames(name string) (string, string, error) {
	switch name {
	case "active-hook":
		return "pre-exclusion-retire-dispatcher.json", "pre-exclusion-absent-dispatcher.json", nil
	case apkTransitionGateName:
		return "pre-exclusion-retire-gate.json", "pre-exclusion-absent-gate.json", nil
	default:
		return "", "", errors.New("APK pre-exclusion gate name is unsupported")
	}
}

// The original anonymous publication authority also survives an interruption
// during retirement. Absence is a positive observation, never an inferred erase.
func inspectAPKPreExclusionGate(directory, journal *pinnedServiceDirectory, publication apkGatePublication, publicationSHA string, mode os.FileMode) error {
	if !validSHA256(publicationSHA) {
		return errors.New("APK pre-exclusion gate has no publication digest")
	}
	if err := verifyAPKPublicationParent(directory, publication.Parent); err != nil {
		return err
	}
	retireName, absentName, err := apkPreExclusionGateRecordNames(publication.Name)
	if err != nil {
		return err
	}
	retired, retiredErr := readAPKTransitionBytes(journal, retireName, 16384)
	absent, absentErr := readAPKTransitionBytes(journal, absentName, 4096)
	if retiredErr == nil && absentErr == nil {
		return errors.New("APK gate retirement has conflicting authority")
	}
	if retiredErr != nil && !errors.Is(retiredErr, os.ErrNotExist) {
		return retiredErr
	}
	if absentErr != nil && !errors.Is(absentErr, os.ErrNotExist) {
		return absentErr
	}
	if absentErr == nil {
		var record apkPreExclusionAbsentGate
		if decodeAPKTransitionJSON(absent, &record) != nil || record != (apkPreExclusionAbsentGate{apkGatePublicationSchema, publicationSHA, publication.Name}) {
			return errors.New("APK observed gate absence differs from publication authority")
		}
		if _, err := directory.root.Lstat(publication.Name); !errors.Is(err, os.ErrNotExist) {
			return errors.Join(errors.New("APK gate reappeared after reviewed absence"), err)
		}
		return nil
	}
	if retiredErr == nil {
		var intent apkTerminalGateRetirement
		if decodeAPKTransitionJSON(retired, &intent) != nil || intent.Schema != apkExecutionSchema || intent.Name != publication.Name || !apkLauncherSameParent(intent.Parent, publication.Parent) || !safeAssetName(intent.Quarantine) || !strings.HasPrefix(intent.Quarantine, ".syswarden-apk-retired-") || len(intent.Quarantine) > 128 || !matchAPKGatePublication(intent.Original, publication.Birth, publication) {
			return errors.New("APK gate retirement does not name the declared anonymous inode")
		}
		if err := inspectAPKHistoricalGate(directory, journal, publication.Name, intent.Original, mode, retireName); err != nil {
			return err
		}
		// A surviving live name or quarantine must still have the original birth.
		for _, name := range []string{publication.Name, intent.Quarantine} {
			file, err := directory.root.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			if err != nil {
				return err
			}
			birth, birthErr := apkGateBirthOf(file)
			closeErr := file.Close()
			if birthErr != nil || closeErr != nil || birth != publication.Birth {
				return errors.Join(errors.New("APK retired gate inode birth changed"), birthErr, closeErr)
			}
		}
		return nil
	}
	_, err = readAPKPublishedGate(directory, publication, mode)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

func retireAPKPreExclusionGate(ctx context.Context, directory, journal *pinnedServiceDirectory, publication apkGatePublication, publicationSHA string, mode os.FileMode, check func() error) error {
	return retireAPKPreExclusionGateGuarded(ctx, directory, journal, publication, publicationSHA, mode, check, nil)
}

func retireAPKPreExclusionGateGuarded(ctx context.Context, directory, journal *pinnedServiceDirectory, publication apkGatePublication, publicationSHA string, mode os.FileMode, check func() error, guard func(string, []byte) error) error {
	if ctx == nil || check == nil {
		return errors.New("APK pre-exclusion retirement requires live independent custody")
	}
	if err := errors.Join(ctx.Err(), check(), inspectAPKPreExclusionGate(directory, journal, publication, publicationSHA, mode)); err != nil {
		return err
	}
	retireName, absentName, err := apkPreExclusionGateRecordNames(publication.Name)
	if err != nil {
		return err
	}
	raw, err := readAPKTransitionBytes(journal, retireName, 16384)
	var expected apkTransitionHostEntry
	if err == nil {
		var intent apkTerminalGateRetirement
		if decodeAPKTransitionJSON(raw, &intent) != nil {
			return errors.New("APK pre-exclusion retirement intent is invalid")
		}
		expected = intent.Original
	} else if errors.Is(err, os.ErrNotExist) {
		expected, err = readAPKPublishedGate(directory, publication, mode)
		if errors.Is(err, os.ErrNotExist) {
			observed, err := apkExecutionJSON(apkPreExclusionAbsentGate{apkGatePublicationSchema, publicationSHA, publication.Name})
			if err != nil {
				return err
			}
			if err := check(); err != nil {
				return err
			}
			if err := writeAPKTerminalExact(journal, absentName, observed); err != nil {
				return err
			}
			if guard != nil {
				if err := guard(absentName, observed); err != nil {
					return err
				}
			}
			return errors.Join(check(), inspectAPKPreExclusionGate(directory, journal, publication, publicationSHA, mode))
		}
		if err != nil {
			return err
		}
	} else {
		return err
	}
	if !matchAPKGatePublication(expected, publication.Birth, publication) {
		return errors.New("APK gate retirement no longer has declared inode custody")
	}
	if err := check(); err != nil {
		return err
	}
	if err := retireAPKTerminalGateGuarded(ctx, directory, journal, publication.Name, expected, mode, retireName, unix.Renameat2, guard); err != nil {
		return err
	}
	if err := check(); err != nil {
		return err
	}
	if err := inspectAPKPreExclusionGate(directory, journal, publication, publicationSHA, mode); err != nil {
		return err
	}
	for _, name := range []string{publication.Name} {
		if _, err := directory.root.Lstat(name); !errors.Is(err, os.ErrNotExist) {
			return errors.Join(errors.New("APK retired gate remains present"), err)
		}
	}
	return nil
}
