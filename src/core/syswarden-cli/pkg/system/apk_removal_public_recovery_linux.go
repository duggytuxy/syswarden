//go:build linux

package system

import (
	"context"
	"crypto/ed25519"
	"errors"
	"golang.org/x/sys/unix"
	"io"
	"os"
	"path/filepath"
	"strings"

	"syswarden-cli/config"
)

// APKRemovalRecoveryReview is an observation of retained evidence. It is not
// live process custody or permission to replay a removal after a restart.
type APKRemovalRecoveryReview struct {
	OriginalRolesReapingRecorded bool   `json:"original_roles_reaping_recorded,omitempty"`
	OriginalReleaseAuthenticated bool   `json:"original_release_authenticated"`
	OriginalArtifactSHA256       string `json:"original_artifact_sha256,omitempty"`
	Schema                       string `json:"schema"`
	OriginalSHA256               string `json:"original_sha256"`
	PackageName                  string `json:"package_name"`
	SnapshotSHA256               string `json:"snapshot_sha256"`
	KeeperLossObserved           bool   `json:"keeper_loss_observed"`
	RecoveryRequired             bool   `json:"recovery_required"`
	MutationAuthorized           bool   `json:"mutation_authorized"`
	RuntimePayloadRetained       bool   `json:"runtime_payload_retained"`
	RuntimePayloadSHA256         string `json:"runtime_payload_sha256,omitempty"`
	HostEvidenceRetained         bool   `json:"host_evidence_retained"`
	HostEvidenceSHA256           string `json:"host_evidence_sha256,omitempty"`
	RuntimeRulesRetained         bool   `json:"runtime_rules_retained"`
	DormantServiceInputsRetained bool   `json:"dormant_service_inputs_retained,omitempty"`
	DormantServiceInputsSHA256   string `json:"dormant_service_inputs_sha256,omitempty"`
}

type apkRemovalStore struct {
	paths       []string
	directories []*pinnedServiceDirectory
}

func (s *apkRemovalStore) Close() error {
	var result error
	for i := len(s.directories) - 1; i >= 0; i-- {
		d := s.directories[i]
		result = errors.Join(result, d.file.Close(), d.root.Close())
	}
	s.directories = nil
	return result
}

func (s *apkRemovalStore) Revalidate(ctx context.Context) error {
	if ctx == nil || len(s.directories) != len(s.paths) || len(s.paths) != 4 {
		return errors.New("APK removal store custody is unavailable")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	for i, d := range s.directories {
		if err := attestRetainedDirectoryParent(s.paths[i], d, false); err != nil {
			return err
		}
	}
	info, err := s.directories[3].file.Stat()
	if err != nil || info.Mode() != os.ModeDir|0700 {
		return errors.Join(errors.New("APK removal store is not private"), err)
	}
	return ctx.Err()
}

// Only the final private store may be provisioned. Every ancestor is retained
// and revalidated; inspection never creates or repairs directories.
func openAPKRemovalStore(ctx context.Context, host string, create bool) (store *apkRemovalStore, result error) {
	if ctx == nil || !filepath.IsAbs(host) || filepath.Clean(host) != host {
		return nil, errors.New("APK removal store requires an exact host and context")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s := &apkRemovalStore{}
	defer func() {
		if result != nil {
			result = errors.Join(result, s.Close())
			store = nil
		}
	}()
	current := host
	parts := append([]string{""}, strings.Split(strings.TrimPrefix(config.APKRemovalRecoveryRoot, "/"), "/")...)
	for i, part := range parts {
		if part != "" {
			current = filepath.Join(current, part)
		}
		if create && i == len(parts)-1 {
			parent := s.directories[i-1]
			if err := parent.root.Mkdir(part, 0700); err != nil && !errors.Is(err, os.ErrExist) {
				return nil, err
			}
			if err := parent.sync(); err != nil {
				return nil, err
			}
		}
		d, err := openExistingPinnedServiceDirectory(current)
		if err != nil {
			return nil, err
		}
		s.paths = append(s.paths, current)
		s.directories = append(s.directories, d)
	}
	return s, s.Revalidate(ctx)
}

func armStoredAPKRemovalKeeperBridgeWithRelease(ctx context.Context, host string, plan apkRemovalBarrierPlan, snapshot *os.File, keeper, helper apkNativeProcess, handles []*os.File, original *authenticatedAPKCandidate) (bridge *apkRemovalKeeperBridge, result error) {
	capture := captureAPKRemovalHostEvidence
	if original != nil {
		capture = captureAPKRemovalHostAttributes
	}
	hostEvidence, err := capture(ctx, host)
	if err != nil {
		return nil, err
	}
	hostRaw, err := apkExecutionJSON(hostEvidence)
	if err != nil {
		return nil, err
	}
	payload, err := captureAPKOriginalPayloadProposalAt(ctx, host)
	if err != nil {
		return nil, err
	}
	payloadRaw, err := apkExecutionJSON(payload)
	if err != nil {
		return nil, err
	}
	record := apkRemovalKeeperJournalRecord{Schema: apkRemovalKeeperHostJournalSchema, OriginalHostSHA256: apkTransitionDigest(hostRaw), Plan: plan, Keeper: keeper, Helper: helper, OriginalPayload: payload, OriginalPayloadSHA256: apkTransitionDigest(payloadRaw)}
	if original != nil {
		record.Schema = apkRemovalKeeperReleaseJournalSchema
		record.OriginalRelease = apkRemovalReleaseBinding(original)
		if err := verifyAPKRemovalOriginalRelease(ctx, record, original.manifest, original.signature, original.file, original.keys); err != nil {
			return nil, err
		}
	}
	if err := validateAPKRemovalKeeperJournalRecord(record); err != nil {
		return nil, err
	}
	raw, err := apkExecutionJSON(record)
	if err != nil {
		return nil, err
	}
	store, err := openAPKRemovalStore(ctx, host, true)
	if err != nil {
		return nil, err
	}
	defer func() {
		if result != nil {
			result = errors.Join(result, store.Close())
		}
	}()
	if err := store.claimEmpty(ctx); err != nil {
		return nil, err
	}
	path := filepath.Join(store.paths[3], apkTransitionDigest(raw))
	b, err := armAPKRemovalKeeperBridgeWithDormantServices(ctx, host, path, plan, snapshot, keeper, helper, handles, payload, record.OriginalPayloadSHA256, hostEvidence, original, nil, nil)
	if err != nil {
		return nil, err
	}
	b.store = store
	if err := store.Revalidate(ctx); err != nil {
		return nil, errors.Join(err, b.Close())
	}
	return b, nil
}

func InspectAPKRemovalRecovery(ctx context.Context, originalSHA256 string) (*APKRemovalRecoveryReview, error) {
	if os.Geteuid() != 0 || os.Getegid() != 0 {
		return nil, errors.New("APK removal recovery inspection requires root ownership")
	}
	return inspectAPKRemovalRecoveryAt(ctx, "/", originalSHA256)
}

func inspectAPKRemovalRecoveryAt(ctx context.Context, host, originalSHA256 string) (review *APKRemovalRecoveryReview, result error) {
	keys, err := embeddedTrustedReleaseKeys()
	if err != nil {
		return nil, err
	}
	return inspectAPKRemovalRecoveryWithKeys(ctx, host, originalSHA256, keys)
}

func inspectAPKRemovalRecoveryWithKeys(ctx context.Context, host, originalSHA256 string, keys map[string]ed25519.PublicKey) (review *APKRemovalRecoveryReview, result error) {
	if !validSHA256(originalSHA256) {
		return nil, errors.New("APK removal inspection requires the exact lowercase original SHA-256")
	}
	s, err := openAPKRemovalStore(ctx, host, false)
	if err != nil {
		return nil, err
	}
	defer func() {
		result = errors.Join(result, s.Revalidate(ctx), refuseAPKRemovalArchivalProducer(s, originalSHA256), s.Close())
		if result != nil {
			review = nil
		}
	}()
	if err := refuseAPKRemovalArchivalProducer(s, originalSHA256); err != nil {
		return nil, err
	}
	j, err := reopenAPKRemovalKeeperJournal(ctx, filepath.Join(s.paths[3], originalSHA256), originalSHA256)
	if err != nil {
		return nil, err
	}
	defer func() {
		result = errors.Join(result, j.Close())
		if result != nil {
			review = nil
		}
	}()
	if err := j.Revalidate(ctx); err != nil {
		return nil, err
	}
	_, observed := j.leaves["keeper-loss-observed.json"]
	review = &APKRemovalRecoveryReview{
		Schema:         "syswarden-apk-removal-recovery-review/v1",
		OriginalSHA256: j.digest, PackageName: j.record.Plan.Original.Selected.PackageName,
		SnapshotSHA256: j.record.Plan.SnapshotSHA256, KeeperLossObserved: observed,
		RecoveryRequired: true, MutationAuthorized: false,
	}
	_, review.OriginalRolesReapingRecorded = j.leaves[apkRemovalReapedLeaf]
	if j.payload != nil {
		review.RuntimePayloadRetained = true
		review.RuntimePayloadSHA256 = j.record.OriginalPayload.PayloadSHA256
	}
	if j.record.OriginalHostSHA256 != "" {
		review.HostEvidenceRetained = true
		review.HostEvidenceSHA256 = j.record.OriginalHostSHA256
	}
	if j.record.OriginalRelease != nil {
		if err := j.authenticateRelease(ctx, keys); err != nil {
			return nil, err
		}
		review.OriginalReleaseAuthenticated = true
		review.OriginalArtifactSHA256 = j.record.OriginalRelease.Artifact.SHA256
	}
	if j.record.OriginalDormantServicesSHA256 != "" {
		if _, err := j.readDormantServices(); err != nil {
			return nil, err
		}
		review.DormantServiceInputsRetained = true
		review.DormantServiceInputsSHA256 = j.record.OriginalDormantServicesSHA256
	}
	return review, nil
}

// Serialize original publication across keepers. A prior or partial attempt is
// recovery debt, even when its original record cannot yet be decoded.
func (s *apkRemovalStore) claimEmpty(ctx context.Context) error {
	if err := s.Revalidate(ctx); err != nil {
		return err
	}
	d := s.directories[3]
	if err := unix.Flock(d.fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return err
	}
	f, err := d.root.Open(".")
	if err != nil {
		return err
	}
	names, readErr := f.Readdirnames(1)
	closeErr := f.Close()
	if readErr != nil && !errors.Is(readErr, io.EOF) || closeErr != nil {
		return errors.Join(readErr, closeErr)
	}
	if len(names) != 0 {
		return errors.New("APK removal recovery store has unresolved custody; preserve it before another bridge")
	}
	return s.Revalidate(ctx)
}

// The selector is the exact original v5 record digest, also used by manager
// candidate receipts. Other candidates remain independently inspectable.
const apkRemovalArchivalProducerPrefix = "producer-"

func refuseAPKRemovalArchivalProducer(store *apkRemovalStore, digest string) error {
	if store == nil || len(store.directories) != 4 || !validSHA256(digest) {
		return errors.New("APK archival debt inspection lacks an exact retained selector")
	}
	_, err := store.directories[3].root.Lstat(apkRemovalArchivalProducerPrefix + digest)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return errors.Join(errors.New("APK archival producer debt is not an actionable recovery journal"), err)
}
