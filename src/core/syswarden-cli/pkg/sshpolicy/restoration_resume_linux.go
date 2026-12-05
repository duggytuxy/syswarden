//go:build linux

package sshpolicy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"maps"
	"os"
	"path"
	"slices"

	"golang.org/x/sys/unix"
)

// A continuation repairs only the durability of a fully recorded, qualified
// restoring observation and an optional unexpired, unanswered challenge. It cannot
// infer a missing observation, replace evidence or replay the restoring signal.
func resumeSSHRestorationSession(ctx context.Context, plan, recovery, enrollment string, q *sshQualifiedBuild, generation string) (result RuntimeRecoverySummary, issued AccessChallengePublication, resumed bool, err error) {
	if q == nil {
		return result, issued, false, ErrInventoryUnsafe
	}
	err = withSSHRestoredAccessSession(ctx, plan, recovery, enrollment, sshRestorationGenerationOpener(openSSHRestoredAccessSession, generation), func(s *sshAccessSession) error {
		check := func() error { return errors.Join(s.check(), q.check()) }
		image, readErr := readSSHPrivateChild(s.journal.directory, sshRestorationRecordName(s.journal, sshRestoredAccessIssuanceName), s.journal.uid, maxSSHAccessIssuanceBytes)
		var occupied *sshFileImage
		if readErr == nil {
			occupied = &image
		} else if !errors.Is(readErr, unix.ENOENT) {
			return readErr
		}
		var actionErr error
		result, issued, resumed, actionErr = resumeSSHRestorationExchange(ctx, s, plan, recovery, q.digest, sshStateInventoryDigest(q.inventory), occupied, check, sshPublicationDefaults())
		return actionErr
	})
	if err != nil {
		result = RuntimeRecoverySummary{}
		issued = AccessChallengePublication{}
	}
	return result, issued, resumed, err
}

func resumeSSHRestorationObservation(ctx context.Context, s *sshAccessSession, plan, recovery, build, inputs string,
	check func() error, ops sshPublicationOps) (result RuntimeRecoverySummary, resumed bool, err error) {
	result, _, resumed, err = resumeSSHRestorationExchange(ctx, s, plan, recovery, build, inputs, nil, check, ops)
	return result, resumed, err
}

// An occupied issuance can continue only while its original authority and
// challenge are fresh and no receipt or terminal exists. Its exact inode is
// synchronized and reapproved; no new nonce, deadline or reload is invented.
func resumeSSHRestorationExchange(ctx context.Context, s *sshAccessSession, plan, recovery, build, inputs string, issuance *sshFileImage,
	check func() error, ops sshPublicationOps) (result RuntimeRecoverySummary, issued AccessChallengePublication, resumed bool, err error) {
	if ctx == nil || s == nil || s.journal == nil || s.authority == nil || s.run == nil || s.observe == nil || check == nil || ops.sync == nil ||
		!lowerDigest.MatchString(build) || !lowerDigest.MatchString(inputs) {
		return result, issued, false, ErrInventoryUnsafe
	}
	if err := errors.Join(ctx.Err(), check(), s.authority.recheck()); err != nil {
		return result, issued, false, err
	}
	if s.journal.generation != nil && (s.journal.generation.image == nil || s.journal.generation.intent.Build != build || s.journal.generation.intent.Inputs != inputs) {
		return result, issued, false, ErrInventoryChanged
	}
	var record sshRestoredAccessIssuance
	if issuance != nil {
		if s.clock == nil {
			return result, issued, false, ErrInventoryUnsafe
		}
		record, err = decodeSSHRestoredAccessIssuance(issuance.data, digestBytes(issuance.data), s.authority, s.clock())
		if err != nil || record.Schema != sshRestorationExchangeVersion(s.journal) {
			return result, issued, false, errors.Join(ErrInventoryUnsafe, err)
		}
		authorize, _ := sshRestoredAccessClockGuard(ctx, s.authority, s.clock, &record.Challenge)
		original := check
		check = func() error { return errors.Join(original(), authorize()) }
	}
	_, reloadErr := readSSHPrivateChild(s.journal.directory, sshRuntimeRecoveryReloadName, s.journal.uid, maxSSHJournalBytes)
	observationImage, observationErr := readSSHPrivateChild(s.journal.directory, sshRuntimeRecoveryObservationName, s.journal.uid, maxSSHJournalBytes)
	if errors.Is(reloadErr, unix.ENOENT) && errors.Is(observationErr, unix.ENOENT) {
		if issuance != nil {
			return result, issued, false, ErrInventoryUnsafe
		}
		return result, issued, false, errors.Join(check(), s.journal.recheck())
	}
	resumed = true
	if err := errors.Join(reloadErr, observationErr); err != nil {
		return result, issued, resumed, errors.Join(ErrInventoryUnsafe, err)
	}
	var observation sshRuntimeRecoveryObservation
	if err := json.Unmarshal(observationImage.data, &observation); err != nil || observation.Schema != 2 ||
		!validSSHRestoredConsumptionObservation(observation) || observation.Build != build || observation.Inputs != inputs {
		return result, issued, resumed, errors.Join(ErrInventoryUnsafe, err)
	}
	_, err = withSSHRestoredAccessAssessment(ctx, s.journal, plan, recovery, s.parser, s.run, check, s.observe, issuance, nil,
		func(a *sshRestoredAccessAssessment, summary RecoveryAssessment, guard func() error) error {
			if summary.Schema != 2 || !summary.ConfigurationRestored || !summary.ParserVerified || !summary.ReloadIntentObserved ||
				!summary.ReloadObservationObserved || summary.ReloadObservationSHA256 != digestBytes(observationImage.data) ||
				summary.ReloadObservationImageSHA256 != sshImageDigest(observationImage) || summary.RestoredSHA256 != observation.Restored {
				return ErrInventoryChanged
			}
			inventory, err := collectInventory(s.journal.root, s.journal.uid)
			if err != nil || observation.Configuration != sshStateInventoryDigest(inventory) {
				return errors.Join(ErrInventoryChanged, err)
			}
			current, err := stableSSHRollback(s.journal, summary.Transaction)
			if err != nil {
				return err
			}
			if issuance != nil {
				if err := matchSSHRestoredAccessIssuance(a, summary, s.parser, s.authority, record); err != nil {
					return err
				}
			}
			// A bounded, read-only durability batch does not reload SSH or publish
			// fresh evidence. Observe the runtime before and after that batch;
			// retain exact history, configuration, build and authority custody at
			// every synchronization. Never rewrite or replace original records.
			if a.synchronizationGuard == nil {
				return ErrInventoryUnsafe
			}
			if err := guard(); err != nil {
				return err
			}
			records := sshRestorationCompleteRecords(s.journal, a.records)
			for _, name := range slices.Sorted(maps.Keys(records)) {
				if err := syncSSHRestorationRecord(s.journal, name, records[name], a.synchronizationGuard, ops.sync); err != nil {
					return err
				}
			}
			if issuance != nil {
				if err := syncSSHRestorationRecord(s.journal, sshRestorationRecordName(s.journal, sshRestoredAccessIssuanceName), sshImageDigest(*issuance), a.synchronizationGuard, ops.sync); err != nil {
					return err
				}
			}
			if err := syncSSHRollbackGuarded(ctx, s.journal, summary.Transaction, current, check, ops, a.synchronizationGuard); err != nil {
				return err
			}
			if issuance != nil {
				issued = AccessChallengePublication{Transaction: summary.Transaction, Request: bytes.Clone(record.Request), Challenge: bytes.Clone(record.Challenge),
					IssuanceSHA256: digestBytes(issuance.data), IssuanceImageSHA256: sshImageDigest(*issuance), IssuanceDurable: true, RecoveryRequired: true}
			}
			result = RuntimeRecoverySummary{Schema: 2, Operation: "restore-original", PlanSHA256: plan, RecoverySHA256: recovery,
				Transaction: summary.Transaction, IntentDurable: true, ConfigurationRestored: true, RecoveryRequired: true,
				ReloadObservationDurable: true, ReloadObservationSHA256: summary.ReloadObservationSHA256,
				ReloadObservationImageSHA256: summary.ReloadObservationImageSHA256}
			// RequestReturned deliberately stays false: this invocation has
			// observed and synchronized history, not sent or replayed a signal.
			return guard()
		})
	if err != nil {
		result = RuntimeRecoverySummary{}
		issued = AccessChallengePublication{}
	}
	return result, issued, resumed, err
}

func syncSSHRestorationRecord(journal *sshJournal, name, expected string, guard func() error, sync func(*os.File) error) (err error) {
	if journal == nil || guard == nil || sync == nil || name == "" || name == "." || path.Base(name) != name || !lowerDigest.MatchString(expected) {
		return ErrInventoryUnsafe
	}
	if err := guard(); err != nil {
		return err
	}
	fd, err := unix.Openat(int(journal.directory.Fd()), name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC|unix.O_NOCTTY, 0)
	if err != nil {
		return err
	}
	file := os.NewFile(uintptr(fd), "ssh-restoration-history-sync")
	defer func() { err = errors.Join(err, file.Close()) }()
	image, err := readSSHImage(file, journal.uid, 1, maxSSHJournalBytes)
	if err != nil || sshImageDigest(image) != expected {
		return errors.Join(ErrInventoryChanged, err)
	}
	if err := guard(); err != nil {
		return err
	}
	if err := sync(file); err != nil {
		return err
	}
	image, err = readSSHImage(file, journal.uid, 1, maxSSHJournalBytes)
	if err != nil || sshImageDigest(image) != expected {
		return errors.Join(ErrInventoryChanged, err)
	}
	return guard()
}
