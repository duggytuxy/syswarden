package network

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const (
	customURL4   = "https://feeds.example/addresses4"
	customURL6   = "https://feeds.example/addresses6"
	checksumURL6 = "https://checks.example/digest?token=private-test-value"
)

func sidecarSelection() ThreatIntelSelection {
	return ThreatIntelSelection{ListChoice: "2", CustomURL: customURL4, CustomURLIPv6: customURL6,
		CustomSHA256Sidecar: "auto", CustomSHA256SidecarIPv6: checksumURL6}
}

func rawSHA256(body string) string { return fmt.Sprintf("%x", sha256.Sum256([]byte(body))) }

func customResponses(v4, v6 string) map[string]string {
	return map[string]string{customURL4: v4, customURL6: v6, customURL4 + ".sha256": rawSHA256(v4) + "  addresses4\n", checksumURL6: rawSHA256(v6) + " *addresses6\r\n"}
}

func customClient(t *testing.T, data map[string]string, rotate string) *http.Client {
	t.Helper()
	counts := map[string]int{}
	return &http.Client{Transport: feedRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		key := r.URL.String()
		counts[key]++
		content, ok := data[key]
		if !ok {
			t.Fatalf("request for unexpected resource %s", r.URL.Path)
		}
		response := sidecarTestResponse(content)
		if content == "missing" {
			response.StatusCode = http.StatusNotFound
		}
		if key == rotate && counts[key] > 1 {
			response = sidecarTestResponse(rawSHA256("new generation"))
		}
		return response, nil
	})}
}

func readCustomFixture(t *testing.T, base, name string) ([]byte, error) {
	t.Helper()
	root, err := os.OpenRoot(base)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	return root.ReadFile(name)
}

func testCustomReader(t *testing.T, base string) offlineQualificationFeedReader {
	t.Helper()
	root, err := os.OpenRoot(base)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	return func(path string) ([]byte, offlineQualificationFeedEvidence, error) {
		target := feedFileTarget{directory: base, name: filepath.Base(path)}
		content, metadata, err := readAttestedFeedInDirectory(root, target)
		if err != nil {
			return nil, offlineQualificationFeedEvidence{}, err
		}
		status, err := publicFeedProvenanceStatus(metadata)
		return content, offlineQualificationFeedEvidence{status: status, sourceIdentity: metadata.SourceIdentity, authoritySHA256: metadata.AuthoritySHA256, combinedIPv4: metadata.CombinedIPv4}, err
	}
}

func checkCustomPair(t *testing.T, base string, s ThreatIntelSelection, v4, v6 string) {
	t.Helper()
	read := testCustomReader(t, base)
	if err := attestOfflineQualificationFeedsWith(s, "", "", read); err != nil {
		t.Fatal(err)
	}
	for i, want := range []string{v4, v6} {
		path := fmt.Sprintf("%s/syswarden_threatintel.ipv%d", approvedFeedDirectory, 4+2*i)
		content, _, err := readSelectedThreatIntelFeedWith(path, s, read)
		if err != nil || string(content) != want {
			t.Fatalf("unexpected committed feed %d: %q, %v", i, content, err)
		}
	}
}

func TestCustomFeedVerifiedHTTPSAndRawBytes(t *testing.T) {
	const body = "# before normalization\r\n8.8.8.8\r\n1.1.1.1\r\n8.8.8.8\r\n"
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/deny":
			_, _ = io.WriteString(w, body)
		case "/deny.sha256":
			_, _ = io.WriteString(w, rawSHA256(body))
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	base := t.TempDir()
	selection := ThreatIntelSelection{ListChoice: "2", CustomURL: server.URL + "/deny", CustomSHA256Sidecar: "auto"}
	if err := refreshCustomFeeds(t.Context(), &http.Client{}, selection, base); err == nil {
		t.Fatal("untrusted TLS accepted")
	}
	if err := refreshCustomFeeds(t.Context(), server.Client(), selection, base); err != nil {
		t.Fatal(err)
	}
	read := testCustomReader(t, base)
	data, e, err := read("syswarden_threatintel.ipv4")
	if err != nil || string(data) != "1.1.1.1/32\n8.8.8.8/32\n" || e.authoritySHA256 != rawSHA256(body) ||
		e.status.SHA256 != rawSHA256(string(data)) || e.status.EvidenceQuality != feedEvidenceSidecar {
		t.Fatalf("raw and canonical evidence not separated: %v", err)
	}
	if err := attestOfflineQualificationFeedsWith(selection, "", "", read); err != nil {
		t.Fatal(err)
	}
}

func TestCustomFeedRefreshRejectsWholeGeneration(t *testing.T) {
	base := t.TempDir()
	s := sidecarSelection()
	first := customResponses("1.1.1.1\n", "2606:4700:4700::1111\n")
	if err := refreshCustomFeeds(t.Context(), customClient(t, first, ""), s, base); err != nil {
		t.Fatal(err)
	}
	old4, old6 := "1.1.1.1/32\n", "2606:4700:4700::1111/128\n"
	checkCustomPair(t, base, s, old4, old6)
	unchanged := func() map[string]string {
		entries, err := os.ReadDir(base)
		if err != nil {
			t.Fatal(err)
		}
		result := map[string]string{}
		for _, e := range entries {
			data, err := readCustomFixture(t, base, e.Name())
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(data), "private-test-value") {
				t.Fatal("sidecar credential persisted")
			}
			result[e.Name()] = rawSHA256(string(data))
		}
		return result
	}
	original := unchanged()
	for _, tc := range []struct{ name, key, value, rotate string }{
		{"missing IPv6 checksum", checksumURL6, "missing", ""},
		{"wrong IPv4 digest", customURL4 + ".sha256", rawSHA256("wrong"), ""},
		{"wrong name", checksumURL6, rawSHA256("2001:4860:4860::8888\n") + "  addresses4", ""},
		{"IPv4 changed", "", "", customURL4 + ".sha256"},
		{"IPv6 changed", "", "", checksumURL6},
		{"private IPv4", customURL4, "10.0.0.1\n", ""},
		{"wrong family", customURL6, "8.8.8.8\n", ""},
		{"unsafe IPv6 prefix", customURL6, "2001:4860::/32\n", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data := customResponses("8.8.8.8\n", "2001:4860:4860::8888\n")
			data[tc.key] = tc.value
			if tc.key == customURL4 || tc.key == customURL6 {
				data = customResponses(data[customURL4], data[customURL6])
			}
			if err := refreshCustomFeeds(t.Context(), customClient(t, data, tc.rotate), s, base); err == nil || strings.Contains(err.Error(), "private-test-value") {
				t.Fatalf("refresh not rejected safely: %v", err)
			}
			after := unchanged()
			if len(original) != len(after) {
				t.Fatal("file inventory changed")
			}
			for k, v := range original {
				if after[k] != v {
					t.Fatalf("failed refresh changed %s", k)
				}
			}
			checkCustomPair(t, base, s, old4, old6)
		})
	}
	next := customResponses("8.8.8.8\n", "2001:4860:4860::8888\n")
	if err := refreshCustomFeeds(t.Context(), customClient(t, next, ""), s, base); err != nil {
		t.Fatal(err)
	}
	checkCustomPair(t, base, s, "8.8.8.8/32\n", "2001:4860:4860::8888/128\n")
	for _, changed := range []ThreatIntelSelection{
		{ListChoice: "2", CustomURL: customURL4, CustomSHA256Sidecar: "https://other.example/checksum", CustomURLIPv6: s.CustomURLIPv6, CustomSHA256SidecarIPv6: s.CustomSHA256SidecarIPv6},
		{ListChoice: "2", CustomURL: customURL4, CustomHash: rawSHA256(next[customURL4]), CustomURLIPv6: s.CustomURLIPv6, CustomSHA256SidecarIPv6: s.CustomSHA256SidecarIPv6},
	} {
		if err := attestOfflineQualificationFeedsWith(changed, "", "", testCustomReader(t, base)); err == nil {
			t.Fatal("offline evidence authorized a different endpoint or pin")
		}
	}
}

func TestCustomFeedPairedCommitInterruption(t *testing.T) {
	for _, point := range []string{"snapshot-durable", "compatibility-durable", "pair-durable", "pair-ipv6-durable"} {
		t.Run(point, func(t *testing.T) {
			base := t.TempDir()
			s := sidecarSelection()
			first := customResponses("1.1.1.1\n", "2606:4700:4700::1111\n")
			second := customResponses("8.8.8.8\n", "2001:4860:4860::8888\n")
			if err := refreshCustomFeeds(t.Context(), customClient(t, first, ""), s, base); err != nil {
				t.Fatal(err)
			}
			previous := feedPublicationHook
			t.Cleanup(func() { feedPublicationHook = previous })
			interrupted := errors.New("interrupted publication")
			feedPublicationHook = func(stage string) error {
				if stage == point {
					return interrupted
				}
				return nil
			}
			if err := refreshCustomFeeds(t.Context(), customClient(t, second, ""), s, base); !errors.Is(err, interrupted) {
				t.Fatalf("missed interruption: %v", err)
			}
			feedPublicationHook = previous
			if strings.HasPrefix(point, "pair-") {
				checkCustomPair(t, base, s, "8.8.8.8/32\n", "2001:4860:4860::8888/128\n")
			} else {
				checkCustomPair(t, base, s, "1.1.1.1/32\n", "2606:4700:4700::1111/128\n")
			}
			if err := refreshCustomFeeds(t.Context(), customClient(t, second, ""), s, base); err != nil {
				t.Fatal(err)
			}
			checkCustomPair(t, base, s, "8.8.8.8/32\n", "2001:4860:4860::8888/128\n")
			if err := removeFeedTargets(feedFileTarget{base, "syswarden_threatintel.ipv4"}); err != nil {
				t.Fatal(err)
			}
			read := testCustomReader(t, base)
			if _, _, err := read("syswarden_threatintel.ipv4"); !errors.Is(err, fs.ErrNotExist) {
				t.Fatal("removed family remained active")
			}
			if _, _, err := read("syswarden_threatintel.ipv6"); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestCustomFeedMixedPinAndSidecar(t *testing.T) {
	base := t.TempDir()
	data := customResponses("8.8.8.8\n", "2606:4700:4700::1111\n")
	delete(data, customURL4+".sha256")
	s := sidecarSelection()
	s.CustomHash = rawSHA256(data[customURL4])
	if err := refreshCustomFeeds(t.Context(), customClient(t, data, ""), s, base); err == nil {
		t.Fatal("sidecar replaced an operator pin")
	}
	s.CustomSHA256Sidecar = ""
	if err := refreshCustomFeeds(t.Context(), customClient(t, data, ""), s, base); err != nil {
		t.Fatal(err)
	}
	checkCustomPair(t, base, s, "8.8.8.8/32\n", "2606:4700:4700::1111/128\n")
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := refreshCustomFeeds(ctx, customClient(t, nil, ""), s, base); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancellation lost: %v", err)
	}
}

func TestCustomFeedRejectsAmbiguousPair(t *testing.T) {
	base := t.TempDir()
	data := customResponses("1.1.1.1\n", "2606:4700:4700::1111\n")
	if err := refreshCustomFeeds(t.Context(), customClient(t, data, ""), sidecarSelection(), base); err != nil {
		t.Fatal(err)
	}
	target := feedFileTarget{directory: base, name: "syswarden_threatintel.ipv4"}
	pointer, err := readCustomFixture(t, base, provenanceTarget(target).name)
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{
		`"paired_ipv6":null`, `"Paired_ipv6":{}`, `"paired_ipv6":{"paired_ipv6":{}}`,
		`"SOURCE_IDENTITY":"x"`, `"paired_ipv6":{"authority_sha256":null}`,
	} {
		wire := strings.Replace(string(pointer), "{", "{"+field+",", 1)
		if _, err := decodeFeedProvenance([]byte(wire), target); err == nil {
			t.Error("ambiguous commit accepted", field)
		}
	}
}

func TestCustomFeedRedactsSignedURLsInFailures(t *testing.T) {
	const private = "https://feeds.example/addresses4?key=private-value"
	s := ThreatIntelSelection{ListChoice: "2", CustomURL: private, CustomSHA256Sidecar: checksumURL6}
	data := map[string]string{private: private, checksumURL6: rawSHA256(private)}
	if err := refreshCustomFeeds(t.Context(), customClient(t, data, ""), s, t.TempDir()); err == nil || strings.Contains(err.Error(), "private-value") {
		t.Fatalf("untrusted response reached error output: %v", err)
	}
	if err := publicCustomFeedError(fmt.Errorf("request: %s", private)); strings.Contains(err.Error(), "private-value") {
		t.Fatal("transport error disclosed URL")
	}
	data[checksumURL6] = rawSHA256("different")
	if err := refreshCustomFeeds(t.Context(), customClient(t, data, ""), s, t.TempDir()); !errors.Is(err, errFeedDigestMismatch) {
		t.Fatalf("raw digest mismatch must precede address validation: %v", err)
	}
}

func TestCustomFeedCanceledStagingAndImmediateDeselection(t *testing.T) {
	for _, replace := range []string{"none", "compatibility", "snapshot"} {
		t.Run(replace, func(t *testing.T) {
			base := t.TempDir()
			s := ThreatIntelSelection{ListChoice: "2", CustomURL: customURL4, CustomSHA256Sidecar: "auto"}
			data := customResponses("1.1.1.1\n", "")
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			previous := feedPublicationHook
			t.Cleanup(func() { feedPublicationHook = previous })
			feedPublicationHook = func(stage string) error {
				if stage == "compatibility-durable" {
					cancel()
				}
				return nil
			}
			if err := refreshCustomFeeds(ctx, customClient(t, data, ""), s, base); !errors.Is(err, context.Canceled) {
				t.Fatalf("canceled publication: %v", err)
			}
			feedPublicationHook = previous
			target := feedFileTarget{directory: base, name: "syswarden_threatintel.ipv4"}
			if _, _, err := testCustomReader(t, base)(target.name); !errors.Is(err, fs.ErrNotExist) {
				t.Fatal("uncommitted feed became active")
			}
			if replace != "none" {
				copied := target
				payload := []byte("1.1.1.1/32\n")
				if replace == "snapshot" {
					var err error
					copied, err = feedSnapshotTarget(target, rawSHA256(string(payload)))
					if err != nil {
						t.Fatal(err)
					}
				}
				file := filepath.Join(base, "independent")
				if err := os.WriteFile(file, payload, 0600); err != nil {
					t.Fatal(err)
				}
				if err := os.Rename(file, filepath.Join(base, copied.name)); err != nil {
					t.Fatal(err)
				}
				if err := removeFeedTargets(target); err == nil {
					t.Fatal("administrator replacement accepted for removal")
				}
				if entries, err := os.ReadDir(base); err != nil || len(entries) != 2 {
					t.Fatal("ambiguous artifacts not preserved", err)
				}
				return
			}
			if err := removeFeedTargets(target); err != nil {
				t.Fatal(err)
			}
			if entries, err := os.ReadDir(base); err != nil || len(entries) != 0 {
				t.Fatal("owned staging artifacts remain", err)
			}
		})
	}
}

func TestCustomFeedRejectsImplausibleSecondFamilyBeforeStaging(t *testing.T) {
	base := t.TempDir()
	s := sidecarSelection()
	var old, newer strings.Builder
	for i := 1; i <= 12; i++ {
		fmt.Fprintf(&old, "2606:4700:4700::%x/128\n", i)
		fmt.Fprintf(&newer, "2001:4860:4860::%x/128\n", i)
	}
	first := customResponses("1.1.1.1\n", old.String())
	if err := refreshCustomFeeds(t.Context(), customClient(t, first, ""), s, base); err != nil {
		t.Fatal(err)
	}
	next := customResponses("8.8.8.8\n", newer.String())
	if err := refreshCustomFeeds(t.Context(), customClient(t, next, ""), s, base); err == nil || !strings.Contains(err.Error(), "overlap") {
		t.Fatalf("unrelated sidecar generation bypassed overlap check: %v", err)
	}
	checkCustomPair(t, base, s, "1.1.1.1/32\n", old.String())
	if data, err := readCustomFixture(t, base, "syswarden_threatintel.ipv4"); err != nil || string(data) != "1.1.1.1/32\n" {
		t.Fatal("first family was staged before both passed")
	}
}
