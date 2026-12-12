package network

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syswarden-cli/pkg/system"
	"time"
)

const (
	feedSnapshotMarker         = ".syswarden-snapshot-"
	maximumFeedSnapshotEntries = system.MaximumGeneratedFeedSnapshots
)

// FeedProvenanceStatus is the bounded public view of an active feed snapshot.
// SourceIdentity is deliberately omitted because it is an internal correlation
// value rather than an operator-facing source identifier.
type FeedProvenanceStatus struct {
	SchemaVersion     string `json:"schema_version"`
	FeedName          string `json:"feed_name"`
	SourceOrigin      string `json:"source_origin"`
	RetrievedAt       string `json:"retrieved_at"`
	Freshness         string `json:"freshness"`
	AgeSeconds        *int64 `json:"age_seconds,omitempty"`
	LicenseIdentifier string `json:"license_identifier"`
	EvidenceQuality   string `json:"evidence_quality"`
	ByteSize          int64  `json:"byte_size"`
	SHA256            string `json:"sha256"`
	AcceptedCount     int    `json:"accepted_count"`
	SkippedCount      int    `json:"skipped_count"`
	RejectedCount     int    `json:"rejected_count"`
	State             string `json:"state"`
}

var feedPublicationHook = func(string) error { return nil }

func feedSnapshotPrefix(target feedFileTarget) string {
	return "." + target.name + feedSnapshotMarker
}

func feedSnapshotTarget(target feedFileTarget, digest string) (feedFileTarget, error) {
	if digest != strings.ToLower(digest) || !approvedSHA256.MatchString(digest) {
		return feedFileTarget{}, fmt.Errorf("feed snapshot digest is not canonical SHA-256")
	}
	name := feedSnapshotPrefix(target) + digest
	if filepath.Base(name) != name || strings.ContainsAny(name, `/\\`) {
		return feedFileTarget{}, fmt.Errorf("feed snapshot name is invalid")
	}
	return feedFileTarget{directory: target.directory, name: name}, nil
}

func trustedOwnerOnlyFeed(identity feedFileIdentity, label string) error {
	if identity.info == nil || !identity.info.Mode().IsRegular() || identity.info.Mode() != 0600 ||
		!identity.ownerKnown || identity.uid != os.Geteuid() || identity.gid != os.Getegid() {
		return fmt.Errorf("%s has untrusted mode or owner", label)
	}
	links, ok := feedFileLinkCount(identity.info)
	if !ok || links != 1 {
		return fmt.Errorf("%s has an untrusted link count", label)
	}
	return nil
}

func readProvenanceDocumentInDirectory(directory *os.Root, target feedFileTarget) (feedProvenance, feedFileIdentity, error) {
	metadataTarget := provenanceTarget(target)
	content, identity, err := readFeedFileSnapshotInDirectory(directory, metadataTarget)
	if err != nil {
		return feedProvenance{}, feedFileIdentity{}, err
	}
	if err := trustedOwnerOnlyFeed(identity, "feed provenance file"); err != nil {
		return feedProvenance{}, feedFileIdentity{}, err
	}
	metadata, err := decodeFeedProvenance(content, target)
	if err != nil {
		return feedProvenance{}, feedFileIdentity{}, err
	}
	return metadata, identity, nil
}

// A single rename of the IPv4 provenance file commits both generations.
// The paired record remains authoritative until the standalone IPv6 pointer
// is durable. A restart can therefore observe only the old or the new pair.
func activeFeedProvenance(directory *os.Root, target feedFileTarget) (feedProvenance, feedFileIdentity, feedFileTarget, error) {
	if target.name == "syswarden_threatintel.ipv6" {
		anchor := feedFileTarget{directory: target.directory, name: "syswarden_threatintel.ipv4"}
		pair, identity, err := readProvenanceDocumentInDirectory(directory, anchor)
		if err == nil && pair.PairedIPv6 != nil {
			return *pair.PairedIPv6, identity, anchor, nil
		}
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return feedProvenance{}, feedFileIdentity{}, target, fmt.Errorf("read paired publication: %w", err)
		}
	}
	metadata, identity, err := readProvenanceDocumentInDirectory(directory, target)
	return metadata, identity, target, err
}

func readAttestedFeedInDirectory(directory *os.Root, target feedFileTarget) ([]byte, feedProvenance, error) {
	metadata, metadataIdentity, pointer, err := activeFeedProvenance(directory, target)
	if err != nil {
		return nil, feedProvenance{}, err
	}
	content, err := readBoundFeedSnapshot(directory, target, metadata)
	if err != nil {
		return nil, feedProvenance{}, err
	}
	if metadata.CombinedIPv4 != nil {
		if err := verifyCombinedContent(directory, target, metadata, content); err != nil {
			return nil, feedProvenance{}, err
		}
	}
	if err := verifyFeedDestination(directory, provenanceTarget(pointer), metadataIdentity, true); err != nil {
		return nil, feedProvenance{}, fmt.Errorf("feed provenance changed while reading: %w", err)
	}
	return content, metadata, nil
}

func readBoundFeedSnapshot(directory *os.Root, target feedFileTarget, metadata feedProvenance) ([]byte, error) {
	snapshotTarget, err := feedSnapshotTarget(target, metadata.SHA256)
	if err != nil {
		return nil, err
	}
	content, snapshotIdentity, err := readFeedFileSnapshotInDirectory(directory, snapshotTarget)
	if err != nil {
		// A missing provenance file means the optional feed was never committed.
		// A provenance commit whose selected generation is missing is corruption,
		// not an optional absence, and must remain visible to consumers.
		return nil, fmt.Errorf("read active feed snapshot: %v", err)
	}
	if err := trustedOwnerOnlyFeed(snapshotIdentity, "active feed snapshot"); err != nil {
		return nil, err
	}
	digest := sha256.Sum256(content)
	if metadata.ByteSize != int64(len(content)) || metadata.SHA256 != hex.EncodeToString(digest[:]) {
		return nil, fmt.Errorf("feed provenance does not bind the active snapshot")
	}
	if err := verifyFeedDestination(directory, snapshotTarget, snapshotIdentity, true); err != nil {
		return nil, fmt.Errorf("active feed snapshot changed while reading: %w", err)
	}
	return content, nil
}

func verifyCompatibilityFeedInDirectory(directory *os.Root, target feedFileTarget, content []byte) error {
	visible, identity, err := readFeedFileSnapshotInDirectory(directory, target)
	if err != nil {
		return err
	}
	if err := trustedOwnerOnlyFeed(identity, "feed compatibility file"); err != nil {
		return err
	}
	if !bytesEqual(visible, content) {
		return fmt.Errorf("feed compatibility file does not match the active attested snapshot")
	}
	return nil
}

func bytesEqual(left, right []byte) bool {
	if len(left) != len(right) {
		return false
	}
	leftDigest := sha256.Sum256(left)
	rightDigest := sha256.Sum256(right)
	return leftDigest == rightDigest
}

func marshalFeedProvenance(metadata feedProvenance, target feedFileTarget) ([]byte, error) {
	if err := validateFeedProvenance(metadata, target); err != nil {
		return nil, err
	}
	content, err := json.Marshal(metadata)
	if err != nil {
		return nil, err
	}
	content = append(content, '\n')
	if len(content) > maximumFeedProvenanceBytes {
		return nil, fmt.Errorf("feed provenance exceeds the publication limit")
	}
	return content, nil
}

func ensureFeedSnapshotInDirectory(directory *os.Root, target feedFileTarget, content []byte) (feedFileTarget, error) {
	digest := sha256.Sum256(content)
	digestText := hex.EncodeToString(digest[:])
	snapshotTarget, err := feedSnapshotTarget(target, digestText)
	if err != nil {
		return feedFileTarget{}, err
	}
	identity, exists, err := inspectFeedDestination(directory, snapshotTarget)
	if err != nil {
		return feedFileTarget{}, fmt.Errorf("inspect feed snapshot: %w", err)
	}
	if exists {
		if err := trustedOwnerOnlyFeed(identity, "existing feed snapshot"); err != nil {
			return feedFileTarget{}, err
		}
		if identity.digest != digest || identity.info.Size() != int64(len(content)) {
			return feedFileTarget{}, fmt.Errorf("existing feed snapshot content mismatch")
		}
		if system.IsGeneratedFeedArtifactName(snapshotTarget.name) {
			if _, err := feedArtifactOrigin(directory, snapshotTarget, identity); err != nil {
				return feedFileTarget{}, err
			}
		}
		return snapshotTarget, nil
	}
	if err := writeNewFeedFileInDirectory(directory, snapshotTarget, content); err != nil {
		return feedFileTarget{}, fmt.Errorf("publish feed snapshot: %w", err)
	}
	identity, exists, err = inspectFeedDestination(directory, snapshotTarget)
	if err != nil || !exists {
		return feedFileTarget{}, fmt.Errorf("reattest published feed snapshot: %w", err)
	}
	if err := trustedOwnerOnlyFeed(identity, "published feed snapshot"); err != nil {
		return feedFileTarget{}, err
	}
	if identity.digest != digest || identity.info.Size() != int64(len(content)) {
		return feedFileTarget{}, fmt.Errorf("published feed snapshot content mismatch")
	}
	return snapshotTarget, nil
}

// A generated compatibility file may have reached disk just before the
// paired commit. Neither its name nor a digest match grants removal rights.
func verifyStagedFeedSnapshot(directory *os.Root, target feedFileTarget, visible feedFileIdentity) error {
	snapshot, err := feedSnapshotTarget(target, hex.EncodeToString(visible.digest[:]))
	if err != nil {
		return err
	}
	id, exists, err := inspectFeedDestination(directory, snapshot)
	if err != nil {
		return err
	}
	if !exists || id.digest != visible.digest || id.info.Size() != visible.info.Size() {
		return errors.New("no matching staged snapshot")
	}
	if err := trustedOwnerOnlyFeed(id, "staged feed snapshot"); err != nil {
		return err
	}
	if owned, err := feedArtifactOrigin(directory, snapshot, id); err != nil || !owned {
		return errors.Join(errors.New("staged snapshot lacks verified writer origin"), err)
	}
	return verifyFeedDestination(directory, snapshot, id, true)
}

func cleanupFeedSnapshotsInDirectory(directory *os.Root, target feedFileTarget, keep ...string) error {
	keepSet := make(map[string]struct{}, len(keep))
	for _, digest := range keep {
		if digest == "" {
			continue
		}
		snapshot, err := feedSnapshotTarget(target, digest)
		if err != nil {
			return err
		}
		keepSet[snapshot.name] = struct{}{}
	}
	directoryFile, err := directory.Open(".")
	if err != nil {
		return fmt.Errorf("open feed directory for snapshot enumeration: %w", err)
	}
	entries, readErr := directoryFile.ReadDir(-1)
	closeErr := directoryFile.Close()
	if readErr != nil {
		return fmt.Errorf("enumerate feed snapshots: %w", readErr)
	}
	if closeErr != nil {
		return fmt.Errorf("close feed snapshot enumeration: %w", closeErr)
	}
	prefix := feedSnapshotPrefix(target)
	matched := 0
	reserved := len(keepSet)
	for _, entry := range entries {
		if !strings.HasPrefix(entry.Name(), prefix) {
			continue
		}
		matched++
		if matched > maximumFeedSnapshotEntries {
			return fmt.Errorf("feed snapshot inventory exceeds %d entries", maximumFeedSnapshotEntries)
		}
		digest := strings.TrimPrefix(entry.Name(), prefix)
		if _, err := feedSnapshotTarget(target, digest); err != nil {
			return fmt.Errorf("feed snapshot inventory contains an invalid name")
		}
		identity, exists, err := inspectFeedDestination(directory, feedFileTarget{directory: target.directory, name: entry.Name()})
		if err != nil || !exists {
			return fmt.Errorf("inspect historical feed snapshot: %w", err)
		}
		if err := trustedOwnerOnlyFeed(identity, "historical feed snapshot"); err != nil {
			return err
		}
		_, retained := keepSet[entry.Name()]
		if !system.IsGeneratedFeedArtifactName(entry.Name()) {
			if !retained {
				reserved++
			}
			continue
		}
		// A digest-shaped name alone does not authorize deletion. Older
		// unmarked generations remain available for explicit private retention.
		owned, err := feedArtifactOrigin(directory, feedFileTarget{directory: target.directory, name: entry.Name()}, identity)
		if err != nil {
			return fmt.Errorf("inspect historical feed origin: %w", err)
		}
		if retained {
			continue
		}
		if !owned {
			reserved++
			continue
		}
		if err := verifyFeedDestination(directory, feedFileTarget{directory: target.directory, name: entry.Name()}, identity, true); err != nil {
			return err
		}
		if err := directory.Remove(entry.Name()); err != nil {
			return fmt.Errorf("remove historical feed snapshot: %w", err)
		}
	}
	if reserved > maximumFeedSnapshotEntries {
		return errors.New("retained feed snapshots leave insufficient space for this generation")
	}
	return syncFeedDirectory(directory)
}

func writeProvenanceCommitInDirectory(directory *os.Root, target feedFileTarget, metadata feedProvenance) error {
	content, err := marshalFeedProvenance(metadata, target)
	if err != nil {
		return err
	}
	metadataTarget := provenanceTarget(target)
	existing, exists, err := inspectFeedDestination(directory, metadataTarget)
	if err != nil {
		return fmt.Errorf("inspect existing feed provenance: %w", err)
	}
	if exists {
		if err := trustedOwnerOnlyFeed(existing, "existing feed provenance"); err != nil {
			return err
		}
		// Staging can outlive the initial ownership check. An unmarked
		// replacement must never become the commit point for this selection.
		if metadata.CombinedIPv4 != nil || metadata.PairedIPv6 != nil {
			if err := requireFeedWriterOrigin(directory, metadataTarget, existing); err != nil {
				return err
			}
		}
		existingContent, _, readErr := readFeedFileSnapshotInDirectory(directory, metadataTarget)
		if readErr != nil {
			return fmt.Errorf("read existing feed provenance: %w", readErr)
		}
		if _, decodeErr := decodeFeedProvenance(existingContent, target); decodeErr != nil {
			return fmt.Errorf("existing feed provenance is invalid: %w", decodeErr)
		}
		return writeFeedFileInDirectoryExpected(directory, metadataTarget, content, &existing, nil)
	}
	return writeNewFeedFileInDirectory(directory, metadataTarget, content)
}

func publishAttestedFeedInDirectory(
	directory *os.Root,
	target feedFileTarget,
	content []byte,
	metadata feedProvenance,
	visibleIdentity feedFileIdentity,
	visibleExists bool,
) error {
	if err := stageAttestedFeedInDirectory(directory, target, content, metadata, visibleIdentity, visibleExists); err != nil {
		return err
	}
	if err := writeProvenanceCommitInDirectory(directory, target, metadata); err != nil {
		return fmt.Errorf("commit feed provenance: %w", err)
	}
	return nil
}

func stageAttestedFeedInDirectory(
	directory *os.Root,
	target feedFileTarget,
	content []byte,
	metadata feedProvenance,
	visibleIdentity feedFileIdentity,
	visibleExists bool,
	contributions ...[]byte,
) error {
	if int64(len(content)) != metadata.ByteSize {
		return fmt.Errorf("feed provenance byte count does not match candidate")
	}
	digest := sha256.Sum256(content)
	if hex.EncodeToString(digest[:]) != metadata.SHA256 {
		return fmt.Errorf("feed provenance digest does not match candidate")
	}
	keep := metadata.snapshotDigests()
	if _, current, err := readAttestedFeedInDirectory(directory, target); err == nil {
		keep = append(keep, current.snapshotDigests()...)
	} else if !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("validate active feed snapshot before publication: %w", err)
	}
	// A previous attempt can leave a staged compatibility copy. Its matching
	// snapshot proves ownership if this attempt also stops before commit.
	if visibleExists {
		keep = append(keep, hex.EncodeToString(visibleIdentity.digest[:]))
	}
	// Reserve all distinct names before writing. Otherwise a third refresh
	// with three new digests could exceed the native inventory limit of eight.
	if err := cleanupFeedSnapshotsInDirectory(directory, target, keep...); err != nil {
		return err
	}
	if pair := metadata.CombinedIPv4; pair != nil {
		if len(contributions) != 2 {
			return errors.New("missing combined feed snapshots")
		}
		for i, part := range []feedProvenance{pair.Standard, pair.Custom} {
			data := contributions[i]
			if int64(len(data)) != part.ByteSize || fmt.Sprintf("%x", sha256.Sum256(data)) != part.SHA256 {
				return errors.New("unbound source snapshot")
			}
			if _, err := ensureFeedSnapshotInDirectory(directory, target, data); err != nil {
				return err
			}
		}
		if err := verifyCombinedContent(directory, target, metadata, content); err != nil {
			return err
		}
	} else if len(contributions) != 0 {
		return errors.New("unexpected source snapshots")
	}
	if _, err := ensureFeedSnapshotInDirectory(directory, target, content); err != nil {
		return err
	}
	if err := feedPublicationHook("snapshot-durable"); err != nil {
		return err
	}
	if visibleExists {
		if err := writeFeedFileInDirectoryExpected(directory, target, content, &visibleIdentity, nil); err != nil {
			return fmt.Errorf("publish feed compatibility file: %w", err)
		}
	} else if err := writeNewFeedFileInDirectory(directory, target, content); err != nil {
		return fmt.Errorf("publish feed compatibility file: %w", err)
	}
	if err := feedPublicationHook("compatibility-durable"); err != nil {
		return err
	}
	return nil
}

// Before a later writer replaces either pointer or retires a family, finish
// any interrupted paired commit while holding the same exclusive lock.
func lockFeedPublication(directory *os.Root, target feedFileTarget) (*os.File, error) {
	lock, err := lockFeedDirectory(directory)
	if err != nil {
		return nil, err
	}
	if target.name == "syswarden_threatintel.ipv4" || target.name == "syswarden_threatintel.ipv6" {
		if err := finishPairedFeedCommit(directory, target.directory); err != nil {
			unlockFeedDirectory(lock)
			return nil, err
		}
	}
	return lock, nil
}

// A paired publication can replace both pointers, including during recovery.
// Verify the old standalone IPv6 file even while the IPv4 anchor shadows it.
func checkProvenanceDestination(directory *os.Root, target feedFileTarget) error {
	pointer := provenanceTarget(target)
	id, exists, err := inspectFeedDestination(directory, pointer)
	if err != nil || !exists {
		return err
	}
	if err := trustedOwnerOnlyFeed(id, "paired provenance"); err != nil {
		return err
	}
	return requireFeedWriterOrigin(directory, pointer, id)
}

func requireFeedWriterOrigin(directory *os.Root, target feedFileTarget, id feedFileIdentity) error {
	if owned, err := feedArtifactOrigin(directory, target, id); err != nil || !owned {
		return errors.Join(fmt.Errorf("unverified feed destination %s was retained", target.name), err)
	}
	return nil
}

func finishPairedFeedCommit(directory *os.Root, base string) error {
	v4 := feedFileTarget{directory: base, name: "syswarden_threatintel.ipv4"}
	current, _, err := readProvenanceDocumentInDirectory(directory, v4)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if current.PairedIPv6 == nil {
		return nil
	}
	v6 := feedFileTarget{directory: base, name: "syswarden_threatintel.ipv6"}
	for _, target := range []feedFileTarget{v4, v6} {
		if err := checkProvenanceDestination(directory, target); err != nil {
			return err
		}
		if _, _, err := readAttestedFeedInDirectory(directory, target); err != nil {
			return fmt.Errorf("verify committed feed pair: %w", err)
		}
	}
	if err := writeProvenanceCommitInDirectory(directory, v6, *current.PairedIPv6); err != nil {
		return err
	}
	if err := feedPublicationHook("pair-ipv6-durable"); err != nil {
		return err
	}
	current.PairedIPv6 = nil
	return writeProvenanceCommitInDirectory(directory, v4, current)
}

// ReadAttestedFeedFile returns only bytes selected by an owner-only, strict
// provenance commit. The mutable compatibility file is never used as policy
// input, so an interrupted two-name update or direct substitution cannot widen
// policy.
func ReadAttestedFeedFile(path string) ([]byte, FeedProvenanceStatus, error) {
	suffix := filepath.Ext(path)
	target, err := approvedFeedFileForPath(path, suffix)
	if err != nil {
		return nil, FeedProvenanceStatus{}, err
	}
	directory, err := openFeedDirectory(target, suffix, false)
	if err != nil {
		return nil, FeedProvenanceStatus{}, err
	}
	defer func() { _ = directory.Close() }()
	content, metadata, err := readAttestedFeedInDirectory(directory, target)
	if err != nil {
		return nil, FeedProvenanceStatus{}, err
	}
	status, err := publicFeedProvenanceStatus(metadata)
	if err != nil {
		return nil, FeedProvenanceStatus{}, err
	}
	return content, status, nil
}

func publicFeedProvenanceStatus(metadata feedProvenance) (FeedProvenanceStatus, error) {
	freshness := string(metadata.State)
	var ageSeconds *int64
	if metadata.RetrievedAt != "" {
		retrievedAt, parseErr := time.Parse(time.RFC3339, metadata.RetrievedAt)
		if parseErr != nil {
			return FeedProvenanceStatus{}, fmt.Errorf("parse attested feed retrieval time: %w", parseErr)
		}
		age := feedProvenanceNow().UTC().Sub(retrievedAt)
		if age < 0 {
			age = 0
		}
		seconds := int64(age / time.Second)
		ageSeconds = &seconds
		if metadata.State == feedStateCurrent && age > maximumCurrentFeedAge {
			freshness = "expired"
		}
	}
	return FeedProvenanceStatus{
		SchemaVersion:     metadata.SchemaVersion,
		FeedName:          metadata.FeedName,
		SourceOrigin:      metadata.SourceURL,
		RetrievedAt:       metadata.RetrievedAt,
		Freshness:         freshness,
		AgeSeconds:        ageSeconds,
		LicenseIdentifier: metadata.LicenseIdentifier,
		EvidenceQuality:   metadata.EvidenceQuality,
		ByteSize:          metadata.ByteSize,
		SHA256:            metadata.SHA256,
		AcceptedCount:     metadata.AcceptedCount,
		SkippedCount:      metadata.SkippedCount,
		RejectedCount:     metadata.RejectedCount,
		State:             string(metadata.State),
	}, nil
}

// WriteFeedProvenanceAudit reports committed snapshots and their sources.
// It cannot establish which generation is active in the kernel.
func WriteFeedProvenanceAudit(writer io.Writer) {
	writeFeedAudit(writer, readOfflineQualificationFeed)
}

func writeFeedAudit(writer io.Writer, read offlineQualificationFeedReader) {
	if writer == nil {
		return
	}
	for _, path := range []string{
		"/etc/syswarden/lists/syswarden_threatintel.ipv4",
		"/etc/syswarden/lists/syswarden_threatintel.ipv6",
	} {
		_, evidence, err := read(path)
		status := evidence.status
		if errors.Is(err, fs.ErrNotExist) {
			_, _ = fmt.Fprintf(writer, "  [INFO] Threat feed %s has no active attested snapshot.\n", filepath.Base(path))
			continue
		}
		if err != nil {
			_, _ = fmt.Fprintf(writer, "  [FAIL] Threat feed %s attestation failed: %v\n", filepath.Base(path), err)
			continue
		}
		ageSeconds := int64(-1)
		if status.AgeSeconds != nil {
			ageSeconds = *status.AgeSeconds
		}
		_, _ = fmt.Fprintf(
			writer,
			"  [OBSERVED] Threat feed %s state=%s freshness=%s age_seconds=%d evidence=%s source_origin=%s retrieved_at=%s sha256=%s accepted=%d skipped=%d rejected=%d license=%s.\n",
			status.FeedName,
			status.State,
			status.Freshness,
			ageSeconds,
			status.EvidenceQuality,
			status.SourceOrigin,
			status.RetrievedAt,
			status.SHA256,
			status.AcceptedCount,
			status.SkippedCount,
			status.RejectedCount,
			status.LicenseIdentifier,
		)
		if pair := evidence.combinedIPv4; pair != nil {
			writeContributorAudit(writer, "Standard", pair.Standard)
			writeContributorAudit(writer, "Custom", pair.Custom)
		}
	}
}

// Use the same verified read for both sources. Endpoint paths, verification
// tokens, checksum locations and individual digests remain private.
func writeContributorAudit(writer io.Writer, role string, metadata feedProvenance) {
	status, err := publicFeedProvenanceStatus(metadata)
	if err != nil || status.AgeSeconds == nil {
		_, _ = fmt.Fprintf(writer, "    [FAIL] %s IPv4 source freshness is unavailable.\n", role)
		return
	}
	_, _ = fmt.Fprintf(writer,
		"    [OBSERVED] %s IPv4 freshness=%s age_seconds=%d evidence=%s source_origin=%s retrieved_at=%s accepted=%d.\n",
		role, status.Freshness, *status.AgeSeconds, status.EvidenceQuality, status.SourceOrigin, status.RetrievedAt, status.AcceptedCount)
}
