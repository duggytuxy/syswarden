package network

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"syswarden-cli/pkg/system"
	"syswarden-cli/pkg/threatsource"
)

func TestRetiredCriticalRequestsNeverReachTransport(t *testing.T) {
	const retired = "prod_critical_data-shield_ipv4_blocklist.txt"
	const standard = "prod_data-shield_ipv4_blocklist.txt"
	client := &http.Client{Transport: feedRoundTripFunc(func(*http.Request) (*http.Response, error) {
		t.Fatal("retired feed reached HTTP transport")
		return nil, errors.New("unexpected request")
	})}
	for _, active := range system.ThreatIntelMirrors("1") {
		if _, err := validateHTTPSFeedURL(active); err != nil {
			t.Fatal("standard mirror refused", err)
		}
		historical := strings.Replace(active, standard, retired, 1)
		for _, variant := range []string{historical, strings.Replace(historical, "prod_critical", "%70rod_critical", 1)} {
			for _, copies := range [][2]string{{variant, ""}, {"", variant}} {
				h4, h6 := "", ""
				if copies[0] != "" {
					h4 = strings.Repeat("a", 64)
				} else {
					h6 = strings.Repeat("a", 64)
				}
				if err := (ThreatIntelSelection{ListChoice: "2", CustomURL: copies[0], CustomURLIPv6: copies[1], CustomHash: h4, CustomHashIPv6: h6}).validate(); err == nil {
					t.Fatal("retired provider file became a custom authority")
				}
			}
			if _, err := fetchHTTPSBody(t.Context(), client, variant, 1024, nil); err == nil {
				t.Fatal("retired fetch succeeded")
			}
		}
	}
	for _, independent := range []string{"https://gitlab.com/another/project/" + retired, "https://feed.example/" + retired} {
		u, err := url.Parse(independent)
		if err != nil || threatsource.RetiredCritical(u) {
			t.Fatal("independent authority refused", err)
		}
	}
}

func TestUnknownChoiceAndUnpinnedCustomRefuseBeforeFeedEffects(t *testing.T) {
	for _, choice := range []string{"", "4", "critical", "invalid", "2"} {
		for _, lan := range []bool{true, false} {
			s := ThreatIntelSelection{ListChoice: choice, LANMode: lan}
			if err := s.RetireUnselectedFeeds(); err == nil {
				t.Fatal("invalid selection allowed cache retirement")
			}
			for _, download := range []func(ThreatIntelSelection, string, string, string, string, bool) error{DownloadFeeds, DownloadFeedsForInstall} {
				if err := download(s, "", "", "", "", false); err == nil {
					t.Fatal("invalid selection reached download")
				}
			}
			reader := func(string) ([]byte, offlineQualificationFeedEvidence, error) {
				t.Fatal("invalid selection touched a local snapshot")
				return nil, offlineQualificationFeedEvidence{}, fs.ErrNotExist
			}
			if err := attestOfflineQualificationFeedsWith(ThreatIntelSelection{ListChoice: choice, LANMode: lan}, "", "", reader); err == nil {
				t.Fatal("invalid selection accepted offline")
			}
		}
	}
}

func TestPinnedReplacementPublishesOnlyAfterVerificationAndRetainsOldGeneration(t *testing.T) {
	target := feedFileTarget{directory: t.TempDir(), name: "syswarden_threatintel.ipv4"}
	old := []byte("8.8.8.8/32\n")
	prior, err := canonicalizeCIDRFeed(old, testIPv4FeedPolicy(1))
	if err != nil {
		t.Fatal(err)
	}
	if err := publishCanonicalFeedWithProvenanceAt(target, ".ipv4", prior, testIPv4FeedPolicy(1), feedPublicationPolicy{verified: true}, []string{"https://former-one.example/list", "https://former-two.example/list"}, ""); err != nil {
		t.Fatal(err)
	}
	replacement := "1.1.1.1/32\n"
	const endpoint = "https://operator.example/list/"
	client := &http.Client{Transport: feedRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.String() != endpoint {
			t.Fatal("custom URL changed before fetch")
		}
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"text/plain"}}, Body: io.NopCloser(strings.NewReader(replacement))}, nil
	})}
	if err := secureDownloadWithClient(t.Context(), client, endpoint, target, ".ipv4", strings.Repeat("0", 64)); err == nil {
		t.Fatal("wrong pin accepted")
	}
	oldDigest := sha256.Sum256(old)
	retained, err := readFeedProvenance(target, ".ipv4")
	if err != nil || retained.State != feedStateCurrent || retained.SHA256 != hex.EncodeToString(oldDigest[:]) || retained.EvidenceQuality != feedEvidenceOriginQuorum {
		t.Fatal("failed replacement lost the prior source or generation", err)
	}
	digest := sha256.Sum256([]byte(replacement))
	if err := secureDownloadWithClient(t.Context(), client, endpoint, target, ".ipv4", hex.EncodeToString(digest[:])); err != nil {
		t.Fatal(err)
	}
	metadata, err := readFeedProvenance(target, ".ipv4")
	if err != nil || metadata.AuthoritySHA256 != hex.EncodeToString(digest[:]) || metadata.EvidenceQuality != feedEvidencePinnedDigest {
		t.Fatal("replacement missing pinned provenance", err)
	}
	oldTarget, err := feedSnapshotTarget(target, retained.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	content, err := os.ReadFile(filepath.Join(target.directory, oldTarget.name))
	if err != nil || string(content) != string(old) {
		t.Fatal("prior immutable generation unavailable after publication", err)
	}
}

func TestUnavailableStandardCannotEmptyPreviousIPv6Policy(t *testing.T) {
	const path = "/etc/syswarden/lists/syswarden_threatintel.ipv4"
	for _, previousIPv6 := range []bool{true, false} {
		read := func(candidate string) ([]byte, offlineQualificationFeedEvidence, error) {
			if previousIPv6 && strings.HasSuffix(candidate, ".ipv6") {
				content := []byte("2606:4700::/32\n")
				return content, offlineQualificationStatus(candidate, content), nil
			}
			return nil, offlineQualificationFeedEvidence{}, fs.ErrNotExist
		}
		_, _, err := readSelectedThreatIntelFeedWith(path, ThreatIntelSelection{ListChoice: "1"}, read)
		if err == nil || errors.Is(err, fs.ErrNotExist) == previousIPv6 {
			t.Fatalf("previous IPv6=%t, optional Standard result=%v", previousIPv6, err)
		}
	}
}

func TestCustomPartialRefreshKeepsMismatchedFamilyOutOfPolicy(t *testing.T) {
	selection := ThreatIntelSelection{
		ListChoice: "2", CustomURL: "https://operator.example/v4", CustomURLIPv6: "https://operator.example/v6",
		CustomHash: strings.Repeat("a", 64), CustomHashIPv6: strings.Repeat("b", 64),
	}
	// IPv4 was published successfully. IPv6 still points to the previous
	// pinned generation because its replacement did not pass the new pin.
	reader := func(path string) ([]byte, offlineQualificationFeedEvidence, error) {
		if strings.HasSuffix(path, ".ipv4") {
			content := []byte("8.8.8.8/32\n")
			return content, customOfflineQualificationStatus(path, content, selection.CustomURL, selection.CustomHash), nil
		}
		content := []byte("2606:4700::/32\n")
		return content, customOfflineQualificationStatus(path, content, selection.CustomURLIPv6, strings.Repeat("0", 64)), nil
	}
	for _, family := range selectedThreatIntelFeeds(selection.CustomURL, selection.CustomURLIPv6, selection.ListChoice, false) {
		_, _, err := readSelectedThreatIntelFeedWith(family.path, selection, reader)
		if (err == nil) != (family.family == 4) {
			t.Fatalf("IPv%d partial refresh consumption: %v", family.family, err)
		}
	}
}

func TestDeselectionPreservesSameBytesWithoutWriterOrigin(t *testing.T) {
	target := feedFileTarget{directory: t.TempDir(), name: "syswarden_threatintel.ipv4"}
	content := []byte("8.8.8.8/32\n")
	feed, err := canonicalizeCIDRFeed(content, testIPv4FeedPolicy(1))
	if err != nil {
		t.Fatal(err)
	}
	if err := publishCanonicalFeedWithProvenanceAt(target, ".ipv4", feed, testIPv4FeedPolicy(1), feedPublicationPolicy{verified: true}, []string{"https://operator.example/feed"}, ""); err != nil {
		t.Fatal(err)
	}
	// Preserve the bytes and mode while replacing the product inode with an
	// independent administrator file that has no product creation marker.
	replacement := filepath.Join(target.directory, "administrator-file")
	if err := os.WriteFile(replacement, content, 0600); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(target.directory, target.name)
	if err := os.Rename(replacement, path); err != nil {
		t.Fatal(err)
	}
	original, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := removeFeedTargets(target); err == nil {
		t.Fatal("unmarked replacement was accepted for retirement")
	}
	retained, err := os.Lstat(path)
	if err != nil || !os.SameFile(original, retained) {
		t.Fatal("administrator inode changed", err)
	}
	if _, err := readFeedProvenance(target, ".ipv4"); err != nil {
		t.Fatal("ambiguous retirement removed the previous provenance", err)
	}
}
