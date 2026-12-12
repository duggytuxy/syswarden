//go:build linux

package telemetry

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"syscall"
	"time"
	"unicode"
)

var canonicalProvenanceKey = regexp.MustCompile("^[a-z0-9_]+$")

const (
	threatFeedIPv4               = "syswarden_threatintel.ipv4"
	threatFeedIPv6               = "syswarden_threatintel.ipv6"
	sidecarEvidence              = "https-sha256-sidecar"
	feedProvenanceSchemaV1       = "syswarden.feed-provenance.v1"
	maximumFeedProvenanceBytes   = int64(64 * 1024)
	maximumFeedSnapshotBytes     = int64(32 * 1024 * 1024)
	maximumFeedEntries           = 250000
	maximumFeedSources           = 16
	maximumFeedLicenseBytes      = 128
	maximumCurrentFeedAge        = 2 * time.Hour
	maximumFeedClockSkew         = 5 * time.Minute
	feedSnapshotGenerationMarker = ".syswarden-snapshot-"
)

var threatFeedNow = time.Now

// ThreatFeedStatus is a display-only view of the exact snapshot selected by a
// feed provenance commit. It never influences severity or firewall policy.
// Source identities are deliberately excluded because they may correlate a
// private configured URL.
type ThreatFeedStatus struct {
	FeedName          string              `json:"feed_name"`
	AddressFamily     string              `json:"address_family"`
	State             string              `json:"state"`
	Freshness         string              `json:"freshness"`
	Attestation       string              `json:"attestation"`
	SourceOrigins     []string            `json:"source_origins"`
	RetrievedAt       string              `json:"retrieved_at,omitempty"`
	AgeSeconds        *int64              `json:"age_seconds,omitempty"`
	LicenseIdentifier string              `json:"license_identifier,omitempty"`
	EvidenceQuality   string              `json:"evidence_quality,omitempty"`
	SHA256            string              `json:"sha256,omitempty"`
	AcceptedCount     int                 `json:"accepted_count"`
	SkippedCount      int                 `json:"skipped_count"`
	RejectedCount     int                 `json:"rejected_count"`
	CombinedIPv4      *CombinedIPv4Status `json:"combined_ipv4,omitempty"`
}

type feedProvenanceProjection struct {
	SchemaVersion       string          `json:"schema_version"`
	FeedName            string          `json:"feed_name"`
	SourceURL           string          `json:"source_url"`
	SourceIdentity      string          `json:"source_identity"`
	AuthoritySHA256     string          `json:"authority_sha256,omitempty"`
	RetrievedAt         string          `json:"retrieved_at"`
	LicenseIdentifier   string          `json:"license_identifier"`
	EvidenceQuality     string          `json:"evidence_quality"`
	ByteSize            int64           `json:"byte_size"`
	SHA256              string          `json:"sha256"`
	AcceptedCount       int             `json:"accepted_count"`
	SkippedCount        int             `json:"skipped_count"`
	RejectedCount       int             `json:"rejected_count"`
	State               string          `json:"state"`
	LastKnownGoodSHA256 string          `json:"last_known_good_sha256"`
	PairedIPv6          json.RawMessage `json:"paired_ipv6,omitempty"`
	CombinedIPv4        json.RawMessage `json:"combined_ipv4,omitempty"`
	combined            *combinedIPv4Projection
}

type feedProjectionIdentity struct {
	info  fs.FileInfo
	mode  fs.FileMode
	uid   uint32
	gid   uint32
	nlink uint64
	size  int64
	mtime time.Time
}

func unavailableThreatFeedStatus(feedName, family, attestation string) ThreatFeedStatus {
	return ThreatFeedStatus{
		FeedName:      feedName,
		AddressFamily: family,
		State:         "unavailable",
		Freshness:     "unavailable",
		Attestation:   attestation,
		SourceOrigins: []string{},
	}
}

func collectThreatFeedStatuses(listDirectory string, now time.Time) []ThreatFeedStatus {
	statuses := make([]ThreatFeedStatus, 2)
	// Keep the same shared lock across both families, including a paired commit.
	dirErr := withThreatFeedDirectory(listDirectory, func(directory *os.Root) error {
		for index, family := range []string{"ipv4", "ipv6"} {
			status, _, err := readThreatFeedSnapshot(directory, family, now)
			if err != nil {
				status = failedThreatFeedStatus(family, err)
			}
			statuses[index] = status
		}
		return nil
	})
	if dirErr != nil {
		statuses[0] = failedThreatFeedStatus("ipv4", dirErr)
		statuses[1] = failedThreatFeedStatus("ipv6", dirErr)
	}
	return statuses
}

func failedThreatFeedStatus(family string, err error) ThreatFeedStatus {
	attestation := "rejected"
	if errors.Is(err, fs.ErrNotExist) {
		attestation = "missing"
	}
	return unavailableThreatFeedStatus("syswarden_threatintel."+family, family, attestation)
}

func withThreatFeedDirectory(listDirectory string, read func(*os.Root) error) error {
	if filepath.Clean(listDirectory) != listDirectory || !filepath.IsAbs(listDirectory) {
		return fmt.Errorf("feed directory is not absolute and canonical")
	}
	directory, err := openThreatFeedProjectionDirectory(listDirectory)
	if err != nil {
		return err
	}
	defer directory.Close()
	lock, err := directory.Open(".")
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_SH); err != nil {
		return err
	}
	defer func() { _ = syscall.Flock(int(lock.Fd()), syscall.LOCK_UN) }()
	return read(directory)
}

// IPv4 is the commit point for a paired update. Never fall back to a
// standalone IPv6 pointer when that commit is present but unreadable.
func readThreatFeedSnapshot(directory *os.Root, family string, now time.Time) (ThreatFeedStatus, []byte, error) {
	if family != "ipv4" && family != "ipv6" {
		return ThreatFeedStatus{}, nil, fmt.Errorf("feed identity is not approved")
	}
	feedName := "syswarden_threatintel." + family
	provenanceName := threatFeedIPv4 + ".provenance.json"
	wire, provenanceIdentity, err := readOwnedFeedProjectionFile(directory, provenanceName, maximumFeedProvenanceBytes)
	var metadata feedProvenanceProjection
	var origins []string
	var retrievedAt time.Time
	if err == nil {
		metadata, origins, retrievedAt, err = decodeFeedProvenanceProjection(wire, threatFeedIPv4, now)
	}
	if err != nil && !(family == "ipv6" && errors.Is(err, fs.ErrNotExist)) {
		return ThreatFeedStatus{}, nil, err
	}
	if family == "ipv6" {
		wire = metadata.PairedIPv6
		if wire == nil {
			provenanceName = threatFeedIPv6 + ".provenance.json"
			wire, provenanceIdentity, err = readOwnedFeedProjectionFile(directory, provenanceName, maximumFeedProvenanceBytes)
			if err != nil {
				return ThreatFeedStatus{}, nil, err
			}
		}
		metadata, origins, retrievedAt, err = decodeFeedProvenanceProjection(wire, feedName, now)
		if err != nil {
			return ThreatFeedStatus{}, nil, err
		}
	}
	snapshot, snapshotIdentity, err := readProjectionSnapshot(directory, metadata)
	if err != nil {
		return ThreatFeedStatus{}, nil, err
	}
	var combined *CombinedIPv4Status
	if metadata.combined != nil {
		combined, err = metadata.combined.verify(directory, snapshot)
		if err != nil {
			return ThreatFeedStatus{}, nil, err
		}
	}
	if err := reattestFeedProjectionFile(directory, provenanceName, provenanceIdentity); err != nil {
		return ThreatFeedStatus{}, nil, fmt.Errorf("feed provenance changed while reading: %w", err)
	}
	if err := reattestFeedProjectionFile(directory, metadata.snapshotName(), snapshotIdentity); err != nil {
		return ThreatFeedStatus{}, nil, fmt.Errorf("active feed snapshot changed while reading: %w", err)
	}

	freshness, ageSeconds := metadata.freshness(retrievedAt, now)
	return ThreatFeedStatus{
		FeedName:          metadata.FeedName,
		AddressFamily:     family,
		State:             metadata.State,
		Freshness:         freshness,
		Attestation:       "verified",
		SourceOrigins:     origins,
		RetrievedAt:       metadata.RetrievedAt,
		AgeSeconds:        ageSeconds,
		LicenseIdentifier: metadata.LicenseIdentifier,
		EvidenceQuality:   metadata.EvidenceQuality,
		SHA256:            metadata.SHA256,
		AcceptedCount:     metadata.AcceptedCount,
		SkippedCount:      metadata.SkippedCount,
		RejectedCount:     metadata.RejectedCount,
		CombinedIPv4:      combined,
	}, snapshot, nil
}

func (metadata feedProvenanceProjection) freshness(retrievedAt, now time.Time) (string, *int64) {
	freshness := metadata.State
	var ageSeconds *int64
	if !retrievedAt.IsZero() {
		age := now.UTC().Sub(retrievedAt)
		if age < 0 {
			age = 0
		}
		seconds := int64(age / time.Second)
		ageSeconds = &seconds
		if metadata.State == "current" && age > maximumCurrentFeedAge {
			freshness = "expired"
		}
	}
	return freshness, ageSeconds
}

func (metadata feedProvenanceProjection) snapshotName() string {
	return "." + metadata.FeedName + feedSnapshotGenerationMarker + metadata.SHA256
}

func readProjectionSnapshot(directory *os.Root, metadata feedProvenanceProjection) ([]byte, feedProjectionIdentity, error) {
	snapshot, snapshotIdentity, err := readOwnedFeedProjectionFile(directory, metadata.snapshotName(), metadata.ByteSize)
	if err != nil {
		return nil, feedProjectionIdentity{}, fmt.Errorf("active feed snapshot: %v", err)
	}
	digest := sha256.Sum256(snapshot)
	if metadata.ByteSize != int64(len(snapshot)) || metadata.SHA256 != hex.EncodeToString(digest[:]) {
		return nil, feedProjectionIdentity{}, fmt.Errorf("feed provenance does not bind the active snapshot")
	}
	if bytes.Count(snapshot, []byte{'\n'}) != metadata.AcceptedCount || len(snapshot) == 0 || snapshot[len(snapshot)-1] != '\n' {
		return nil, feedProjectionIdentity{}, fmt.Errorf("active feed snapshot count is inconsistent")
	}
	return snapshot, snapshotIdentity, nil
}

func openThreatFeedProjectionDirectory(path string) (*os.Root, error) {
	current, err := os.OpenRoot(string(filepath.Separator))
	if err != nil {
		return nil, fmt.Errorf("open filesystem root for feed projection: %w", err)
	}
	for _, component := range strings.Split(strings.TrimPrefix(filepath.ToSlash(path), "/"), "/") {
		if component == "" {
			continue
		}
		info, err := current.Lstat(component)
		if err != nil {
			_ = current.Close()
			return nil, err
		}
		if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			_ = current.Close()
			return nil, fmt.Errorf("feed directory component is not a real directory")
		}
		next, err := current.OpenRoot(component)
		if err != nil {
			_ = current.Close()
			return nil, err
		}
		opened, err := next.Stat(".")
		if err != nil || !opened.IsDir() || !os.SameFile(info, opened) {
			_ = next.Close()
			_ = current.Close()
			return nil, fmt.Errorf("feed directory component changed while opening")
		}
		_ = current.Close()
		current = next
	}
	return current, nil
}

func readOwnedFeedProjectionFile(directory *os.Root, name string, maximumBytes int64) ([]byte, feedProjectionIdentity, error) {
	if filepath.Base(name) != name || strings.ContainsAny(name, `/\\`) {
		return nil, feedProjectionIdentity{}, fmt.Errorf("feed projection name is invalid")
	}
	before, err := directory.Lstat(name)
	if err != nil {
		return nil, feedProjectionIdentity{}, err
	}
	identity, err := feedProjectionIdentityFromInfo(before, maximumBytes)
	if err != nil {
		return nil, feedProjectionIdentity{}, err
	}
	file, err := directory.Open(name)
	if err != nil {
		return nil, feedProjectionIdentity{}, err
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil {
		return nil, feedProjectionIdentity{}, err
	}
	openedIdentity, err := feedProjectionIdentityFromInfo(opened, maximumBytes)
	if err != nil || !sameFeedProjectionIdentity(identity, openedIdentity) || !os.SameFile(before, opened) {
		return nil, feedProjectionIdentity{}, fmt.Errorf("feed projection changed while opening")
	}
	wire, err := io.ReadAll(io.LimitReader(file, maximumBytes+1))
	if err != nil {
		return nil, feedProjectionIdentity{}, err
	}
	if int64(len(wire)) > maximumBytes {
		return nil, feedProjectionIdentity{}, fmt.Errorf("feed projection exceeds its size limit")
	}
	if err := reattestFeedProjectionFile(directory, name, identity); err != nil {
		return nil, feedProjectionIdentity{}, err
	}
	return wire, identity, nil
}

func feedProjectionIdentityFromInfo(info fs.FileInfo, maximumBytes int64) (feedProjectionIdentity, error) {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.Mode().IsRegular() || info.Mode() != 0600 || int64(stat.Uid) != int64(os.Geteuid()) ||
		int64(stat.Gid) != int64(os.Getegid()) || stat.Nlink != 1 || info.Size() <= 0 || info.Size() > maximumBytes {
		return feedProjectionIdentity{}, fmt.Errorf("feed projection file has an unsafe identity")
	}
	return feedProjectionIdentity{
		info: info, mode: info.Mode(), uid: stat.Uid, gid: stat.Gid, nlink: uint64(stat.Nlink),
		size: info.Size(), mtime: info.ModTime(),
	}, nil
}

func sameFeedProjectionIdentity(left, right feedProjectionIdentity) bool {
	return os.SameFile(left.info, right.info) && left.mode == right.mode && left.uid == right.uid &&
		left.gid == right.gid && left.nlink == right.nlink && left.size == right.size && left.mtime.Equal(right.mtime)
}

func reattestFeedProjectionFile(directory *os.Root, name string, expected feedProjectionIdentity) error {
	current, err := directory.Lstat(name)
	if err != nil {
		return err
	}
	identity, err := feedProjectionIdentityFromInfo(current, expected.size)
	if err != nil || !sameFeedProjectionIdentity(expected, identity) {
		return fmt.Errorf("feed projection identity changed")
	}
	return nil
}

func decodeFeedProvenanceProjection(wire []byte, feedName string, now time.Time) (feedProvenanceProjection, []string, time.Time, error) {
	return decodeFeedProjectionRecord(wire, feedName, now, false)
}

func decodeFeedProjectionRecord(wire []byte, feedName string, now time.Time, child bool) (feedProvenanceProjection, []string, time.Time, error) {
	if len(wire) == 0 || int64(len(wire)) > maximumFeedProvenanceBytes {
		return feedProvenanceProjection{}, nil, time.Time{}, fmt.Errorf("feed provenance size is invalid")
	}
	if err := rejectDuplicateJSONKeys(wire); err != nil {
		return feedProvenanceProjection{}, nil, time.Time{}, err
	}
	// encoding/json also accepts case-insensitive aliases for struct tags.
	// They must not overwrite an authority or a paired commit during decoding.
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(wire, &fields); err != nil {
		return feedProvenanceProjection{}, nil, time.Time{}, err
	}
	for key, value := range fields {
		if !canonicalProvenanceKey.MatchString(key) || bytes.Equal(value, []byte("null")) {
			return feedProvenanceProjection{}, nil, time.Time{}, fmt.Errorf("feed provenance field is not canonical")
		}
	}
	decoder := json.NewDecoder(bytes.NewReader(wire))
	decoder.DisallowUnknownFields()
	var metadata feedProvenanceProjection
	if err := decoder.Decode(&metadata); err != nil {
		return feedProvenanceProjection{}, nil, time.Time{}, err
	}
	if err := requireFeedProjectionJSONEOF(decoder); err != nil {
		return feedProvenanceProjection{}, nil, time.Time{}, err
	}
	if metadata.SchemaVersion != feedProvenanceSchemaV1 || metadata.FeedName != feedName {
		return feedProvenanceProjection{}, nil, time.Time{}, fmt.Errorf("feed provenance identity mismatch")
	}
	if (child || metadata.CombinedIPv4 != nil) && (fields["skipped_count"] == nil || fields["rejected_count"] == nil) {
		return feedProvenanceProjection{}, nil, time.Time{}, fmt.Errorf("combined IPv4 provenance lacks source counters")
	}
	if child && (metadata.PairedIPv6 != nil || metadata.CombinedIPv4 != nil) {
		return feedProvenanceProjection{}, nil, time.Time{}, fmt.Errorf("a combined source must be a flat feed record")
	}
	if (metadata.CombinedIPv4 != nil) != (metadata.EvidenceQuality == combinedIPv4Evidence) {
		return feedProvenanceProjection{}, nil, time.Time{}, fmt.Errorf("combined feed evidence is inconsistent")
	}
	if metadata.CombinedIPv4 != nil {
		if feedName != threatFeedIPv4 || fields["authority_sha256"] != nil {
			return feedProvenanceProjection{}, nil, time.Time{}, fmt.Errorf("invalid combined IPv4 authority")
		}
		combined, err := decodeCombinedIPv4Projection(metadata, now)
		if err != nil {
			return feedProvenanceProjection{}, nil, time.Time{}, err
		}
		metadata.combined = combined
	}
	if metadata.PairedIPv6 != nil {
		if feedName != threatFeedIPv4 {
			return feedProvenanceProjection{}, nil, time.Time{}, fmt.Errorf("only IPv4 can commit paired IPv6 provenance")
		}
		if _, _, _, err := decodeFeedProvenanceProjection(metadata.PairedIPv6, threatFeedIPv6, now); err != nil {
			return feedProvenanceProjection{}, nil, time.Time{}, fmt.Errorf("invalid paired IPv6 provenance: %w", err)
		}
	}
	origins := strings.Split(metadata.SourceURL, ",")
	identities := strings.Split(metadata.SourceIdentity, ",")
	if len(origins) == 0 || len(origins) > maximumFeedSources || len(origins) != len(identities) || !sort.StringsAreSorted(origins) {
		return feedProvenanceProjection{}, nil, time.Time{}, fmt.Errorf("feed provenance source inventory is invalid")
	}
	seenOrigins := make(map[string]struct{}, len(origins))
	seenIdentities := make(map[string]struct{}, len(identities))
	for index, origin := range origins {
		parsed, err := url.Parse(origin)
		if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil || parsed.Path != "" ||
			parsed.RawPath != "" || parsed.RawQuery != "" || parsed.Fragment != "" || parsed.String() != origin ||
			strings.ContainsAny(parsed.Host, ", \t\r\n") {
			return feedProvenanceProjection{}, nil, time.Time{}, fmt.Errorf("feed provenance source origin is invalid")
		}
		if _, duplicate := seenOrigins[origin]; duplicate {
			return feedProvenanceProjection{}, nil, time.Time{}, fmt.Errorf("feed provenance source inventory contains duplicates")
		}
		seenOrigins[origin] = struct{}{}
		identity := identities[index]
		if !strings.HasPrefix(identity, "sha256:") || !isLowerSHA256(strings.TrimPrefix(identity, "sha256:")) {
			return feedProvenanceProjection{}, nil, time.Time{}, fmt.Errorf("feed provenance source identity is invalid")
		}
		if _, duplicate := seenIdentities[identity]; duplicate {
			return feedProvenanceProjection{}, nil, time.Time{}, fmt.Errorf("feed provenance source inventory contains duplicates")
		}
		seenIdentities[identity] = struct{}{}
	}
	var retrievedAt time.Time
	switch metadata.EvidenceQuality {
	case "source-validated", "operator-pinned-sha256", sidecarEvidence, combinedIPv4Evidence, "https-origin-quorum", "https-origin-intersection", "authenticated-source-union", "https-unverified-narrowing":
		parsed, err := time.Parse(time.RFC3339, metadata.RetrievedAt)
		if err != nil || parsed.UTC().Format(time.RFC3339) != metadata.RetrievedAt || parsed.After(now.UTC().Add(maximumFeedClockSkew)) {
			return feedProvenanceProjection{}, nil, time.Time{}, fmt.Errorf("feed provenance retrieval time is invalid")
		}
		retrievedAt = parsed
	case "legacy-local-validation":
		if metadata.RetrievedAt != "" || metadata.State != "stale" {
			return feedProvenanceProjection{}, nil, time.Time{}, fmt.Errorf("legacy feed provenance state is invalid")
		}
	default:
		return feedProvenanceProjection{}, nil, time.Time{}, fmt.Errorf("feed provenance evidence quality is invalid")
	}
	if metadata.LicenseIdentifier != strings.TrimSpace(metadata.LicenseIdentifier) || len(metadata.LicenseIdentifier) == 0 ||
		len(metadata.LicenseIdentifier) > maximumFeedLicenseBytes || strings.IndexFunc(metadata.LicenseIdentifier, func(value rune) bool {
		return unicode.IsControl(value) || !unicode.IsPrint(value)
	}) >= 0 {
		return feedProvenanceProjection{}, nil, time.Time{}, fmt.Errorf("feed provenance license identifier is invalid")
	}
	if metadata.ByteSize <= 0 || metadata.ByteSize > maximumFeedSnapshotBytes || metadata.AcceptedCount <= 0 ||
		metadata.AcceptedCount > maximumFeedEntries || metadata.SkippedCount < 0 || metadata.SkippedCount > maximumFeedEntries ||
		metadata.RejectedCount < 0 || metadata.RejectedCount > maximumFeedEntries || !isLowerSHA256(metadata.SHA256) ||
		!isLowerSHA256(metadata.LastKnownGoodSHA256) || metadata.SHA256 != metadata.LastKnownGoodSHA256 {
		return feedProvenanceProjection{}, nil, time.Time{}, fmt.Errorf("feed provenance bounds or digest are invalid")
	}
	sidecar := metadata.EvidenceQuality == sidecarEvidence
	if sidecar && metadata.AuthoritySHA256 == "" {
		return feedProvenanceProjection{}, nil, time.Time{}, fmt.Errorf("sidecar provenance requires a digest")
	}
	if metadata.AuthoritySHA256 != "" &&
		(!isLowerSHA256(metadata.AuthoritySHA256) || len(origins) != 1 || (!sidecar && metadata.EvidenceQuality != "operator-pinned-sha256")) {
		return feedProvenanceProjection{}, nil, time.Time{}, fmt.Errorf("feed provenance authority digest is invalid")
	}
	switch metadata.State {
	case "current":
		if metadata.RejectedCount != 0 {
			return feedProvenanceProjection{}, nil, time.Time{}, fmt.Errorf("current feed provenance has rejected entries")
		}
	case "stale", "unavailable":
		if metadata.State == "unavailable" && metadata.RejectedCount != 0 {
			return feedProvenanceProjection{}, nil, time.Time{}, fmt.Errorf("unavailable feed provenance has rejected entries")
		}
	case "rejected":
		if metadata.RejectedCount == 0 {
			return feedProvenanceProjection{}, nil, time.Time{}, fmt.Errorf("rejected feed provenance has no rejected entries")
		}
	default:
		return feedProvenanceProjection{}, nil, time.Time{}, fmt.Errorf("feed provenance state is invalid")
	}
	return metadata, origins, retrievedAt, nil
}

func requireFeedProjectionJSONEOF(decoder *json.Decoder) error {
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		if err == nil {
			return fmt.Errorf("feed provenance has trailing JSON")
		}
		return err
	}
	return nil
}

func isLowerSHA256(value string) bool {
	if len(value) != sha256.Size*2 || value != strings.ToLower(value) {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}
