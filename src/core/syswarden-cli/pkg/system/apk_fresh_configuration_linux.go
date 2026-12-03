//go:build linux

package system

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"reflect"
	"sort"

	"golang.org/x/sys/unix"
)

// StageFreshAPKConfiguration admits only the fixed configuration-only callback
// used by the fresh native hook. It creates fresh intent itself, never consumes
// pre-existing pending intent, and retains that debt on every failure.
func StageFreshAPKConfiguration(ctx context.Context, configure func() error) error {
	if os.Geteuid() != 0 || configure == nil {
		return errors.New("fresh APK configuration staging requires root and a fixed action")
	}
	return stageFreshAPKLaunchersWithConfigurationAt(ctx, "/", configure)
}

type apkFreshConfigurationLeaf struct {
	root     *os.Root
	name     string
	file     *os.File
	identity apkTransitionIdentity
	raw      []byte
}

// Keep each authorizing inode alive across the callback. The pending reference
// blocks ordinary CLI/core mutations; it is never an ambient debt exemption.
func stageFreshAPKConfigurationUnderCustody(s *apkLauncherLifecycleStore, database apkLauncherPayloadFile, intent apkFreshLauncherIntent, pending, intentRaw, before, previous []byte, predecessor *apkLauncherLifecycleRemoval, configure, closePrior func() error, ops apkRecoveryClosureIO) (committed bool, result error) {
	var leaves []apkFreshConfigurationLeaf
	closeLeaves := func() error {
		var err error
		for i := len(leaves) - 1; i >= 0; i-- {
			err = errors.Join(err, leaves[i].file.Close())
		}
		leaves = nil
		return err
	}
	defer func() { result = errors.Join(result, closeLeaves()) }()
	var closureJournal *apkRecoveryJournal
	hold := func(root *os.Root, name string, raw []byte) error {
		file, err := root.OpenFile(name, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
		if err != nil {
			return err
		}
		leaf := apkFreshConfigurationLeaf{root: root, name: name, file: file, raw: raw}
		leaves = append(leaves, leaf)
		info, err := file.Stat()
		identity, identityErr := apkLauncherIdentity(info)
		if err != nil || identityErr != nil || !info.Mode().IsRegular() || !serviceFileOwnedByCurrentUser(info) || identity.Links != 1 || identity.Mode&0022 != 0 || identity.Size != int64(len(raw)) || root != s.anchor && identity.Mode != unix.S_IFREG|0600 {
			return errors.New("fresh APK configuration custody leaf is unsafe")
		}
		leaves[len(leaves)-1].identity = identity
		return nil
	}
	for _, leaf := range []struct {
		root *os.Root
		name string
		raw  []byte
	}{{s.directory.root, "pending.json", pending}, {s.journal.root, "intent.json", intentRaw}, {s.journal.root, "before-installed", before}, {s.anchor, "lib/apk/db/installed", before}} {
		if err := hold(leaf.root, leaf.name, leaf.raw); err != nil {
			return false, err
		}
	}
	if leaves[len(leaves)-1].identity != database.Identity {
		return false, errors.New("fresh APK native absence identity changed before configuration")
	}
	names := []string{"before-installed", "intent.json"}
	if len(previous) != 0 {
		if err := hold(s.journal.root, "previous-current.json", previous); err != nil {
			return false, err
		}
		if err := hold(s.directory.root, "current.json", previous); err != nil {
			return false, err
		}
		names = append(names, "previous-current.json")
	}
	sort.Strings(names)
	checkNames := func() error {
		for _, leaf := range leaves {
			for _, inspect := range []func() (os.FileInfo, error){leaf.file.Stat, func() (os.FileInfo, error) { return leaf.root.Lstat(leaf.name) }} {
				info, err := inspect()
				identity, identityErr := apkLauncherIdentity(info)
				if err != nil || identityErr != nil || identity != leaf.identity {
					return errors.New("fresh APK configuration custody identity changed")
				}
			}
		}
		if len(previous) == 0 {
			if _, err := s.directory.root.Lstat("current.json"); !errors.Is(err, os.ErrNotExist) {
				return errors.New("fresh APK configuration acquired unexpected current lineage")
			}
		}
		file, err := s.journal.root.Open(".")
		if err != nil {
			return err
		}
		expected := append([]string(nil), names...)
		if closureJournal != nil {
			if _, present := closureJournal.leaves["configuration-staged.json.pending"]; present {
				expected = append(expected, "configuration-staged.json.pending")
			}
		}
		sort.Strings(expected)
		actual, readErr := file.Readdirnames(5)
		closeErr := file.Close()
		sort.Strings(actual)
		if readErr != nil && !errors.Is(readErr, io.EOF) || closeErr != nil || !reflect.DeepEqual(actual, expected) {
			return errors.New("fresh APK configuration journal membership changed")
		}
		return s.check()
	}
	revalidate := func() error {
		if err := checkNames(); err != nil {
			return err
		}
		for _, leaf := range leaves {
			actual, err := io.ReadAll(io.NewSectionReader(leaf.file, 0, int64(len(leaf.raw))+1))
			if err != nil || !bytes.Equal(actual, leaf.raw) {
				return errors.New("fresh APK configuration custody bytes changed")
			}
		}
		files, err := captureAPKLauncherPayload(s.ctx, s.anchor)
		if err != nil || !reflect.DeepEqual(files, intent.Payload) {
			return errors.New("fresh APK payload changed before configuration handoff")
		}
		parents, aliases, err := captureFreshAPKLauncherPaths(s.anchor)
		if err != nil || !sameFreshAPKParents(intent.Parents, parents) || aliases != intent.Aliases {
			return errors.New("fresh APK launcher boundary changed during configuration staging")
		}
		if predecessor != nil {
			if err := predecessor.attestTerminal(); err != nil {
				return err
			}
			if err := s.verifyPreviousFreshLineageBound(predecessor.journal, predecessor.intent, 31); err != nil {
				return err
			}
		}
		actualDatabase, _, err := apkLauncherReadFile(s.ctx, s.anchor, "lib/apk/db/installed", maximumAPKInstalledDatabaseSize, 0, false)
		if err != nil || actualDatabase != database {
			return errors.New("fresh APK native absence evidence changed during configuration staging")
		}
		// The large payload and prior lineage checks must not leave an earlier
		// journal leaf replacement unobserved at the final callback boundary.
		return checkNames()
	}
	if err := revalidate(); err != nil {
		return false, err
	}
	if err := errors.Join(configure(), revalidate()); err != nil {
		return false, err
	}
	closureJournal = &apkRecoveryJournal{directory: s.journal, leaves: map[string]apkRecoveryJournalLeaf{}, original: map[string]string{}, parent: s.check}
	defer func() { result = errors.Join(result, closureJournal.Close()) }()
	for _, name := range names {
		if err := closureJournal.capture(s.ctx, name, ""); err != nil {
			return false, err
		}
	}
	proof, err := freshAPKConfigurationCompletionBytes(apkTransitionDigest(intentRaw))
	if err != nil {
		return false, err
	}
	err = completeAPKRecoveryClosureUsing(s.ctx, closureJournal, "configuration-staged.json", proof, revalidate,
		func() error { return errors.Join(closeLeaves(), closePrior(), closureJournal.Close()) }, ops)
	return err == nil, err
}

type apkFreshConfigurationCompletion struct {
	Schema       string `json:"schema"`
	Purpose      string `json:"purpose"`
	IntentSHA256 string `json:"intent_sha256"`
	Action       string `json:"action"`
	ConfigRoot   string `json:"config_root"`
}

func freshAPKConfigurationCompletionBytes(intent string) ([]byte, error) {
	if !validSHA256(intent) {
		return nil, errors.New("fresh APK configuration receipt requires an exact intent")
	}
	return apkLauncherCanonical(apkFreshConfigurationCompletion{apkFreshLauncherSchema, "fresh-configuration-staged", intent, "validated-inactive-configuration-only", "/etc/syswarden/config"})
}

type apkFreshConfigurationCompletionCustody struct {
	directory *pinnedServiceDirectory
	file      *os.File
	identity  apkTransitionIdentity
	want      []byte
	required  bool
}

func captureFreshAPKConfigurationCompletion(directory *pinnedServiceDirectory, intent string, required bool) (_ *apkFreshConfigurationCompletionCustody, result error) {
	want, err := freshAPKConfigurationCompletionBytes(intent)
	if err != nil {
		return nil, err
	}
	proof := &apkFreshConfigurationCompletionCustody{directory: directory, want: want, required: required}
	if required {
		proof.file, err = directory.root.OpenFile("configuration-staged.json", os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
		if err != nil {
			return nil, err
		}
		defer func() {
			if result != nil {
				result = errors.Join(result, proof.Close())
			}
		}()
		info, err := proof.file.Stat()
		identity, identityErr := apkLauncherIdentity(info)
		if err != nil || identityErr != nil || !serviceFileOwnedByCurrentUser(info) || identity.Mode != unix.S_IFREG|0600 || identity.Links != 1 || identity.Size != int64(len(want)) {
			return nil, errors.New("fresh APK configuration success receipt is unsafe")
		}
		proof.identity = identity
	}
	if err := proof.Revalidate(); err != nil {
		return nil, err
	}
	return proof, nil
}

func (proof *apkFreshConfigurationCompletionCustody) Revalidate() error {
	for _, name := range []string{"configuration-staged.json.pending", "configuration-staged.json.unresolved"} {
		if _, err := proof.directory.root.Lstat(name); !errors.Is(err, os.ErrNotExist) {
			return errors.New("fresh APK configuration completion remains unresolved")
		}
	}
	if !proof.required {
		if _, err := proof.directory.root.Lstat("configuration-staged.json"); !errors.Is(err, os.ErrNotExist) {
			return errors.New("offline fresh APK intent has unexpected configuration authority")
		}
		return nil
	}
	if proof.file == nil {
		return errors.New("fresh APK configuration success custody is closed")
	}
	actual, err := io.ReadAll(io.NewSectionReader(proof.file, 0, int64(len(proof.want))+1))
	if err != nil || !bytes.Equal(actual, proof.want) {
		return errors.New("fresh APK configuration success is missing or bound to another action")
	}
	for _, inspect := range []func() (os.FileInfo, error){proof.file.Stat, func() (os.FileInfo, error) { return proof.directory.root.Lstat("configuration-staged.json") }} {
		info, err := inspect()
		identity, identityErr := apkLauncherIdentity(info)
		if err != nil || identityErr != nil || identity != proof.identity {
			return errors.New("fresh APK configuration success receipt changed")
		}
	}
	return nil
}

func (proof *apkFreshConfigurationCompletionCustody) Close() error {
	if proof == nil || proof.file == nil {
		return nil
	}
	err := proof.file.Close()
	proof.file = nil
	return err
}

func validateFreshAPKConfigurationCompletion(directory *pinnedServiceDirectory, intent string, required bool) error {
	proof, err := captureFreshAPKConfigurationCompletion(directory, intent, required)
	if err != nil {
		return err
	}
	return proof.Close()
}

// All effect-bearing resources close before the durable positive receipt. Late
// read-only directory cleanup cannot revoke that completed configuration stage.
func freshAPKConfigurationCleanup(err error, committed bool) error {
	if committed && err != nil {
		return fmt.Errorf("fresh APK configuration staging completed; final read-only custody cleanup failed: %w", err)
	}
	return err
}
