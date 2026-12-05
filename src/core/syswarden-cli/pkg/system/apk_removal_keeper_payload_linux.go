//go:build linux

package system

import (
	"context"
	"errors"
	"io"
	"path/filepath"
)

const apkRemovalKeeperPayloadDirectory = "payload-evidence"

// The original record binds retained runtime bytes, not authenticated release
// provenance or permission to restore. Historical v1 journals stay readable and
// never acquire a payload claim merely because another directory exists.
func validateAPKRemovalKeeperPayloadRecord(r apkRemovalKeeperJournalRecord) error {
	if r.Schema == apkRemovalKeeperHostJournalSchema || apkRemovalKeeperReleaseSchema(r.Schema) {
		if !validSHA256(r.OriginalHostSHA256) {
			return errors.New("APK keeper host evidence digest is missing")
		}
	} else if r.OriginalHostSHA256 != "" {
		return errors.New("legacy APK keeper record cannot claim host custody")
	}
	switch r.Schema {
	case apkRemovalKeeperJournalSchema:
		if r.OriginalPayload != nil || r.OriginalPayloadSHA256 != "" {
			return errors.New("legacy APK keeper record cannot claim runtime custody")
		}
	case apkRemovalKeeperPayloadJournalSchema, apkRemovalKeeperHostJournalSchema, apkRemovalKeeperReleaseJournalSchema, apkRemovalKeeperDormantJournalSchema:
		if !validSHA256(r.OriginalPayloadSHA256) {
			return errors.New("APK keeper original runtime digest is missing")
		}
		if _, err := apkOriginalExpected(r.OriginalPayload); err != nil {
			return err
		}
		raw, err := apkExecutionJSON(r.OriginalPayload)
		if err != nil || apkTransitionDigest(raw) != r.OriginalPayloadSHA256 {
			return errors.Join(errors.New("APK keeper original runtime proposal differs"), err)
		}
	default:
		return errors.New("APK keeper original record schema is unsupported")
	}
	if r.Schema == apkRemovalKeeperDormantJournalSchema {
		if !validSHA256(r.OriginalDormantServicesSHA256) {
			return errors.New("APK dormant service evidence digest is missing")
		}
	} else if r.OriginalDormantServicesSHA256 != "" {
		return errors.New("legacy APK journal cannot claim dormant service custody")
	}
	return validateAPKRemovalOriginalReleaseRecord(r)
}

func (j *apkRemovalKeeperJournal) retainPayload(ctx context.Context, host string) error {
	if err := j.checkDirectories(ctx); err != nil {
		return err
	}
	// A failed copy remains unresolved custody. Never reuse or overwrite it.
	if err := j.directory.root.Mkdir(apkRemovalKeeperPayloadDirectory, 0700); err != nil {
		return err
	}
	if err := j.directory.sync(); err != nil {
		return err
	}
	var err error
	j.payload, err = retainAPKOriginalPayloadAt(ctx, host, filepath.Join(j.path, apkRemovalKeeperPayloadDirectory), j.record.OriginalPayload, j.record.OriginalPayloadSHA256)
	if err != nil {
		return err
	}
	return j.revalidatePayload(ctx)
}

func (j *apkRemovalKeeperJournal) revalidatePayload(ctx context.Context) error {
	if j.payload == nil || j.payload.execution == nil {
		return errors.New("APK keeper retained runtime is incomplete")
	}
	if err := j.payload.RevalidateRetained(ctx); err != nil {
		return err
	}
	f, err := j.payload.execution.root.Open(".")
	if err != nil {
		return err
	}
	names, readErr := f.Readdirnames(3)
	closeErr := f.Close()
	if readErr != nil && !errors.Is(readErr, io.EOF) {
		return errors.Join(readErr, closeErr)
	}
	if closeErr != nil || len(names) != 2 {
		return errors.Join(errors.New("APK keeper runtime evidence inventory differs"), closeErr)
	}
	for _, name := range names {
		if name != "original-runtime" && name != "original-runtime.json" {
			return errors.New("APK keeper runtime evidence contains an unknown entry")
		}
	}
	return j.payload.RevalidateRetained(ctx)
}
