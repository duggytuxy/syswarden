package network

import (
	"crypto/sha256"
	"encoding/hex"
	"io/fs"
	"path/filepath"
	"sort"
	"strings"
	"syswarden-cli/pkg/system"
	"testing"
)

func retiredOSINTFixtureSources() []string {
	return []string{"https://cinsscore.com/list/ci-badguys.txt", "https://lists.blocklist.de/lists/all.txt"}
}

func offlineQualificationSources(rawURLs []string) (string, string) {
	type sourcePair struct {
		origin   string
		identity string
	}
	pairs := make([]sourcePair, 0, len(rawURLs))
	for _, rawURL := range rawURLs {
		origin, identity, err := sanitizedFeedSource(rawURL)
		if err != nil {
			panic(err)
		}
		pairs = append(pairs, sourcePair{origin: origin, identity: identity})
	}
	sort.Slice(pairs, func(left, right int) bool { return pairs[left].origin < pairs[right].origin })
	origins := make([]string, 0, len(pairs))
	identities := make([]string, 0, len(pairs))
	for _, pair := range pairs {
		origins = append(origins, pair.origin)
		identities = append(identities, pair.identity)
	}
	return strings.Join(origins, ","), strings.Join(identities, ",")
}

func offlineQualificationStatus(path string, content []byte) offlineQualificationFeedEvidence {
	digest := sha256.Sum256(content)
	evidence := offlineQualificationFeedEvidence{
		status: FeedProvenanceStatus{
			FeedName:      filepath.Base(path),
			ByteSize:      int64(len(content)),
			SHA256:        hex.EncodeToString(digest[:]),
			AcceptedCount: 1,
			State:         "current",
		},
	}
	sources := retiredOSINTFixtureSources()
	quality := feedEvidenceIntersection
	if strings.HasSuffix(path, ".ipv4") {
		mirrors := system.ThreatIntelMirrors("1")
		if len(mirrors) < 2 {
			panic("built-in Data-Shield source inventory is incomplete")
		}
		sources = mirrors[:2]
		quality = feedEvidenceOriginQuorum
	}
	origins, identities := offlineQualificationSources(sources)
	evidence.status.SourceOrigin = origins
	evidence.status.EvidenceQuality = quality
	evidence.sourceIdentity = identities
	return evidence
}

func dataShieldOfflineQualificationStatus(path string, content []byte, listChoice string) offlineQualificationFeedEvidence {
	evidence := offlineQualificationStatus(path, content)
	mirrors := system.ThreatIntelMirrors(listChoice)
	if len(mirrors) < 2 {
		panic("built-in Data-Shield source inventory is incomplete")
	}
	origins, identities := offlineQualificationSources(mirrors[:2])
	evidence.status.SourceOrigin = origins
	evidence.status.EvidenceQuality = feedEvidenceOriginQuorum
	evidence.sourceIdentity = identities
	return evidence
}

func customOfflineQualificationStatus(path string, content []byte, rawURL, authoritySHA256 string) offlineQualificationFeedEvidence {
	evidence := offlineQualificationStatus(path, content)
	origin, identity, err := sanitizedFeedSource(rawURL)
	if err != nil {
		panic(err)
	}
	evidence.status.SourceOrigin = origin
	evidence.status.EvidenceQuality = feedEvidencePinnedDigest
	evidence.sourceIdentity = identity
	evidence.authoritySHA256 = authoritySHA256
	return evidence
}

func TestOfflineQualificationFeedsReuseAttestedLastKnownGoodWithoutFetcher(t *testing.T) {
	reads := 0
	reader := func(path string) ([]byte, offlineQualificationFeedEvidence, error) {
		reads++
		if strings.HasSuffix(path, ".ipv6") {
			return nil, offlineQualificationFeedEvidence{}, fs.ErrNotExist
		}
		content := []byte("1.1.1.1/32\n")
		return content, offlineQualificationStatus(path, content), nil
	}
	if err := attestOfflineQualificationFeedsWith(ThreatIntelSelection{CustomURL: "https://codeberg.org/", ListChoice: "1"}, "be", "fr", reader); err != nil {
		t.Fatalf("offline last-known-good attestation failed: %v", err)
	}
	if reads != 2 {
		t.Fatalf("offline feed reads = %d, want 2", reads)
	}
}

func TestOfflineQualificationFeedsFailClosedOnMissingOrInvalidRequiredSnapshot(t *testing.T) {
	tests := []struct {
		name   string
		reader offlineQualificationFeedReader
	}{
		{
			name: "missing required IPv4",
			reader: func(string) ([]byte, offlineQualificationFeedEvidence, error) {
				return nil, offlineQualificationFeedEvidence{}, fs.ErrNotExist
			},
		},
		{
			name: "nonpublic IPv4",
			reader: func(path string) ([]byte, offlineQualificationFeedEvidence, error) {
				content := []byte("192.0.2.1/32\n")
				return content, offlineQualificationStatus(path, content), nil
			},
		},
		{
			name: "provenance digest mismatch",
			reader: func(path string) ([]byte, offlineQualificationFeedEvidence, error) {
				content := []byte("1.1.1.1/32\n")
				status := offlineQualificationStatus(path, content)
				status.status.SHA256 = strings.Repeat("0", sha256.Size*2)
				return content, status, nil
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			reader := func(path string) ([]byte, offlineQualificationFeedEvidence, error) {
				if strings.HasSuffix(path, ".ipv6") {
					return nil, offlineQualificationFeedEvidence{}, fs.ErrNotExist
				}
				return test.reader(path)
			}
			err := attestOfflineQualificationFeedsWith(ThreatIntelSelection{ListChoice: "1"}, "", "", reader)
			if err == nil {
				t.Fatal("offline qualification accepted an invalid required feed")
			}
		})
	}
}

func TestOfflineQualificationFeedsRequireAbsenceInExplicitNoFeedModes(t *testing.T) {
	reader := func(string) ([]byte, offlineQualificationFeedEvidence, error) {
		return nil, offlineQualificationFeedEvidence{}, fs.ErrNotExist
	}
	for _, selection := range []struct {
		name       string
		listChoice string
		lanMode    bool
	}{
		{name: "disabled", listChoice: "3"},
		{name: "lan", listChoice: "1", lanMode: true},
	} {
		t.Run(selection.name, func(t *testing.T) {
			if err := attestOfflineQualificationFeedsWith(ThreatIntelSelection{CustomURL: "https://codeberg.org/", ListChoice: selection.listChoice, LANMode: selection.lanMode}, "", "", reader); err != nil {
				t.Fatalf("explicit no-feed selection failed: %v", err)
			}
		})
	}
}

func TestOfflineQualificationFeedsRejectActiveSnapshotInNoFeedMode(t *testing.T) {
	content := []byte("1.1.1.1/32\n")
	reader := func(path string) ([]byte, offlineQualificationFeedEvidence, error) {
		if strings.HasSuffix(path, ".ipv4") {
			return content, offlineQualificationStatus(path, content), nil
		}
		return nil, offlineQualificationFeedEvidence{}, fs.ErrNotExist
	}
	for _, selection := range []struct {
		name       string
		listChoice string
		lanMode    bool
	}{
		{name: "disabled", listChoice: "3"},
		{name: "lan", listChoice: "1", lanMode: true},
	} {
		t.Run(selection.name, func(t *testing.T) {
			err := attestOfflineQualificationFeedsWith(ThreatIntelSelection{CustomURL: "https://codeberg.org/", ListChoice: selection.listChoice, LANMode: selection.lanMode}, "", "", reader)
			if err == nil || !strings.Contains(err.Error(), "refuses active threat intelligence snapshot") {
				t.Fatalf("active no-feed snapshot error = %v", err)
			}
		})
	}
}

func TestUnselectedThreatIntelTargetsCoverSelectionTransitions(t *testing.T) {
	tests := []struct {
		name, ipv4URL, ipv6URL, choice string
		lan                            bool
		want                           []string
	}{
		{name: "lan", choice: "1", lan: true, want: []string{"syswarden_threatintel.ipv4", "syswarden_threatintel.ipv6"}},
		{name: "none", choice: "3", want: []string{"syswarden_threatintel.ipv4", "syswarden_threatintel.ipv6"}},
		{name: "custom v4 only", choice: "2", ipv4URL: "https://feeds.example/v4", want: []string{"syswarden_threatintel.ipv6"}},
		{name: "custom v6 only", choice: "2", ipv6URL: "https://feeds.example/v6", want: []string{"syswarden_threatintel.ipv4"}},
		{name: "custom dual stack", choice: "2", ipv4URL: "https://feeds.example/v4", ipv6URL: "https://feeds.example/v6"},
		{name: "managed", choice: "1", want: []string{"syswarden_threatintel.ipv6"}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			targets := (ThreatIntelSelection{CustomURL: test.ipv4URL, CustomURLIPv6: test.ipv6URL, ListChoice: test.choice, LANMode: test.lan}).unselectedTargets()
			got := make([]string, 0, len(targets))
			for _, target := range targets {
				got = append(got, target.name)
			}
			if strings.Join(got, ",") != strings.Join(test.want, ",") {
				t.Fatalf("removal targets = %#v, want %#v", got, test.want)
			}
		})
	}
}

func TestOfflineQualificationCustomFeedsBindConfiguredSourceAndDigest(t *testing.T) {
	content := []byte("1.1.1.1/32\n")
	digest := sha256.Sum256(content)
	digestText := hex.EncodeToString(digest[:])
	configuredURL := "https://feeds.example.test/custom.ipv4"
	baseReader := func(path string) ([]byte, offlineQualificationFeedEvidence, error) {
		if strings.HasSuffix(path, ".ipv6") {
			return nil, offlineQualificationFeedEvidence{}, fs.ErrNotExist
		}
		evidence := customOfflineQualificationStatus(path, content, configuredURL, digestText)
		return content, evidence, nil
	}
	if err := attestOfflineQualificationFeedsWith(ThreatIntelSelection{CustomURL: configuredURL, CustomHash: digestText, ListChoice: "2"}, "", "", baseReader); err != nil {
		t.Fatalf("matching custom feed rejected: %v", err)
	}

	for _, test := range []struct {
		name       string
		url        string
		digest     string
		mutateRead func(offlineQualificationFeedEvidence) offlineQualificationFeedEvidence
	}{
		{name: "changed URL", url: "https://other.example.test/custom.ipv4", digest: digestText},
		{name: "changed pin", url: configuredURL, digest: strings.Repeat("b", sha256.Size*2)},
		{
			name: "untrusted provenance class", url: configuredURL, digest: digestText,
			mutateRead: func(evidence offlineQualificationFeedEvidence) offlineQualificationFeedEvidence {
				evidence.status.EvidenceQuality = feedEvidenceSourceValidated
				return evidence
			},
		},
		{
			name: "substituted authority digest", url: configuredURL, digest: digestText,
			mutateRead: func(evidence offlineQualificationFeedEvidence) offlineQualificationFeedEvidence {
				evidence.authoritySHA256 = strings.Repeat("c", sha256.Size*2)
				return evidence
			},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			reader := baseReader
			if test.mutateRead != nil {
				reader = func(path string) ([]byte, offlineQualificationFeedEvidence, error) {
					body, evidence, readErr := baseReader(path)
					if readErr == nil {
						evidence = test.mutateRead(evidence)
					}
					return body, evidence, readErr
				}
			}
			err := attestOfflineQualificationFeedsWith(ThreatIntelSelection{CustomURL: test.url, CustomHash: test.digest, ListChoice: "2"}, "", "", reader)
			if err == nil || !strings.Contains(err.Error(), "does not match its configured source and pinned digest") {
				t.Fatalf("mismatched custom feed error = %v", err)
			}
		})
	}
}

func TestOfflineQualificationCustomFeedAcceptsRawAuthorityHashSeparateFromCanonicalSnapshot(t *testing.T) {
	raw := []byte("# operator source\n8.8.8.8/32\n1.1.1.1/32\n")
	rawDigest := sha256.Sum256(raw)
	rawDigestText := hex.EncodeToString(rawDigest[:])
	canonical := []byte("1.1.1.1/32\n8.8.8.8/32\n")
	configuredURL := "https://feeds.example.test/noncanonical.ipv4"
	reader := func(path string) ([]byte, offlineQualificationFeedEvidence, error) {
		if strings.HasSuffix(path, ".ipv6") {
			return nil, offlineQualificationFeedEvidence{}, fs.ErrNotExist
		}
		evidence := customOfflineQualificationStatus(path, canonical, configuredURL, rawDigestText)
		evidence.status.AcceptedCount = 2
		return canonical, evidence, nil
	}
	if err := attestOfflineQualificationFeedsWith(ThreatIntelSelection{CustomURL: configuredURL, CustomHash: rawDigestText, ListChoice: "2"}, "", "", reader); err != nil {
		t.Fatalf("raw authority digest separate from canonical snapshot was rejected: %v", err)
	}
}

func TestOfflineStandardRefusesIncompatibleSnapshotWithoutRetirement(t *testing.T) {
	content := []byte("8.8.8.8/32\n")
	for _, family := range []string{".ipv4", ".ipv6"} {
		reader := func(path string) ([]byte, offlineQualificationFeedEvidence, error) {
			if !strings.HasSuffix(path, family) {
				return nil, offlineQualificationFeedEvidence{}, fs.ErrNotExist
			}
			return content, customOfflineQualificationStatus(path, content, "https://operator.example/feed", strings.Repeat("a", 64)), nil
		}
		if err := attestOfflineQualificationFeedsWith(ThreatIntelSelection{ListChoice: "1"}, "", "", reader); err == nil {
			t.Fatal("offline migration accepted incompatible snapshot", family)
		}
	}
}

func TestOfflineManagedAttestationRejectsCustomEvidenceForBothFamilies(t *testing.T) {
	for _, family := range []int{4, 6} {
		t.Run(map[int]string{4: "IPv4", 6: "IPv6"}[family], func(t *testing.T) {
			content := []byte("1.1.1.1/32\n")
			path := "/etc/syswarden/lists/syswarden_threatintel.ipv4"
			url := "https://feeds.example.test/custom.ipv4"
			if family == 6 {
				content = []byte("2606:4700:4700::1111/128\n")
				path = "/etc/syswarden/lists/syswarden_threatintel.ipv6"
				url = "https://feeds.example.test/custom.ipv6"
			}
			digest := sha256.Sum256(content)
			evidence := customOfflineQualificationStatus(path, content, url, hex.EncodeToString(digest[:]))
			if err := validateManagedThreatIntelEvidence(evidence, "1", family); err == nil {
				t.Fatal("managed qualification accepted custom pinned provenance")
			}
		})
	}
}

func TestManagedIPv4RequiresSelectedDataShieldContribution(t *testing.T) {
	content := []byte("1.1.1.1/32\n")
	makeEvidence := func(quality string, rawURLs []string) offlineQualificationFeedEvidence {
		evidence := offlineQualificationStatus("syswarden_threatintel.ipv4", content)
		origins, identities := offlineQualificationSources(rawURLs)
		evidence.status.SourceOrigin = origins
		evidence.status.EvidenceQuality = quality
		evidence.sourceIdentity = identities
		return evidence
	}
	osint := retiredOSINTFixtureSources()
	standardMirrors := system.ThreatIntelMirrors("1")
	if len(standardMirrors) < 2 {
		t.Fatal("standard Data-Shield source inventory is incomplete")
	}
	for _, test := range []struct {
		name       string
		selection  string
		evidence   offlineQualificationFeedEvidence
		wantReject bool
	}{
		{
			name:      "OSINT-only intersection under standard",
			selection: "1", evidence: makeEvidence(feedEvidenceIntersection, osint), wantReject: true,
		},
		{
			name:      "OSINT-only union under Custom",
			selection: "2", evidence: makeEvidence(feedEvidenceAuthenticatedUnion, osint), wantReject: true,
		},
		{
			name:      "standard Data-Shield and OSINT union under Custom",
			selection: "2",
			evidence: makeEvidence(
				feedEvidenceAuthenticatedUnion,
				append(append([]string(nil), standardMirrors[:2]...), osint...),
			),
			wantReject: true,
		},
		{
			name:      "standard Data-Shield quorum",
			selection: "1", evidence: makeEvidence(feedEvidenceOriginQuorum, standardMirrors[:2]),
		},
		{
			name:       "standard Data-Shield and OSINT union",
			wantReject: true,
			selection:  "1",
			evidence: makeEvidence(
				feedEvidenceAuthenticatedUnion,
				append(append([]string(nil), standardMirrors[:2]...), osint...),
			),
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			err := validateManagedThreatIntelEvidence(test.evidence, test.selection, 4)
			if (err != nil) != test.wantReject {
				t.Fatalf("managed IPv4 evidence error = %v, wantReject=%t", err, test.wantReject)
			}
		})
	}
}
