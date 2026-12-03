//go:build linux

package system

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
)

const apkRemovalReapedLeaf = "original-roles-reaped.json"
const apkRemovalReapedSchema = "syswarden-apk-recovery-original-roles/v1"

// A protected prospective receipt records only the already observed reaping of
// the four original pidfds. It cannot prove continuous exclusion, current-family
// absence, unchanged host state or recovery completion. It is never synthesized
// from numeric PIDs, an old unchanged-host observation or a legacy journal.
type apkRemovalOriginalRolesReceipt struct {
	Schema              string                              `json:"schema"`
	OriginalSHA256      string                              `json:"original_sha256"`
	RecoveryRequired    bool                                `json:"recovery_required"`
	ContinuousExclusion bool                                `json:"continuous_exclusion"`
	Observation         apkRemovalKeeperRecoveryObservation `json:"observation"`
}

func (j *apkRemovalKeeperJournal) validateOriginalRoles(r apkRemovalOriginalRolesReceipt) error {
	if j == nil || !apkRemovalKeeperReleaseSchema(j.record.Schema) || r.Schema != apkRemovalReapedSchema || r.ContinuousExclusion {
		return errors.New("APK original-role receipt has unsupported authority or schema")
	}
	if _, exists := j.leaves["keeper-loss-observed.json"]; exists {
		return errors.New("APK host restoration cannot reuse unchanged-host observation")
	}
	host, err := j.readHostEvidence()
	if err != nil || host.Schema != apkRemovalHostAttributesSchema {
		return errors.Join(errors.New("APK original-role receipt lacks attribute-bound host evidence"), err)
	}
	return j.validateObservation(apkRemovalKeeperJournalObservation{
		Schema: "syswarden-apk-removal-keeper-observation/v1", OriginalSHA256: r.OriginalSHA256,
		RecoveryRequired: r.RecoveryRequired, Observation: r.Observation,
	})
}

func (j *apkRemovalKeeperJournal) readOriginalRoles(ctx context.Context) (*apkRemovalOriginalRolesReceipt, error) {
	if err := j.Revalidate(ctx); err != nil {
		return nil, err
	}
	leaf, ok := j.leaves[apkRemovalReapedLeaf]
	if !ok {
		return nil, errors.New("APK original-role reaping was not durably recorded")
	}
	raw, err := io.ReadAll(io.NewSectionReader(leaf.file, 0, leaf.identity.Size))
	if err != nil {
		return nil, err
	}
	var r apkRemovalOriginalRolesReceipt
	if err = decodeAPKTransitionJSON(raw, &r); err != nil {
		return nil, err
	}
	if err = j.validateOriginalRoles(r); err != nil {
		return nil, err
	}
	return &r, j.Revalidate(ctx)
}

func (s *apkRemovalKeeperHostRecovery) recordOriginalRoles(ctx context.Context) error {
	if err := s.check(ctx); err != nil {
		return err
	}
	j := s.bridge.journal
	r := apkRemovalOriginalRolesReceipt{Schema: apkRemovalReapedSchema, OriginalSHA256: j.digest, RecoveryRequired: true, Observation: s.lease.Observation}
	if err := j.validateOriginalRoles(r); err != nil {
		return err
	}
	raw, err := apkExecutionJSON(r)
	if err != nil {
		return err
	}
	if err = j.publish(ctx, apkRemovalReapedLeaf, bytes.NewReader(raw), int64(len(raw))); err != nil {
		return err
	}
	if err = j.capture(apkRemovalReapedLeaf, apkTransitionDigest(raw), 4096); err != nil {
		return err
	}
	return s.check(ctx)
}

// Reopen never creates the receipt or repairs a partial record. Both record
// shape and exact protected file custody must be established before use.
func (j *apkRemovalKeeperJournal) captureOriginalRoles() error {
	if _, err := j.directory.root.Lstat(apkRemovalReapedLeaf); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	raw, err := readAPKRemovalKeeperReceipt(j.directory, apkRemovalReapedLeaf)
	if err != nil {
		return err
	}
	var r apkRemovalOriginalRolesReceipt
	if err = decodeAPKTransitionJSON(raw, &r); err != nil {
		return err
	}
	if err = j.validateOriginalRoles(r); err != nil {
		return err
	}
	return j.capture(apkRemovalReapedLeaf, apkTransitionDigest(raw), 4096)
}
