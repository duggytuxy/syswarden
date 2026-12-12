package network

import (
	"bytes"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"syswarden-cli/config"
	"syswarden-cli/pkg/system"
)

func combinedIPv4Range(first, last int) string {
	var body strings.Builder
	for i := first; i <= last; i++ {
		fmt.Fprintf(&body, "8.8.8.%d/32\n", i)
	}
	return body.String()
}

func combinedResponses(standard, v4, v6 string) map[string]string {
	data := make(map[string]string)
	for _, mirror := range system.ThreatIntelMirrors(config.ThreatListStandard) {
		data[mirror] = standard
	}
	if v4 != "" {
		data[customURL4] = v4
		data[customURL4+".sha256"] = rawSHA256(v4) + "  addresses4\n"
	}
	if v6 != "" {
		data[customURL6] = v6
		data[checksumURL6] = rawSHA256(v6) + " *addresses6\r\n"
	}
	return data
}

// Only the origin and its CDN agree. The other publishers each have a
// different, individually valid 16-entry response.
func splitCombinedQuorum(t *testing.T, data map[string]string) {
	t.Helper()
	aliases := 0
	for i, mirror := range system.ThreatIntelMirrors(config.ThreatListStandard) {
		if strings.HasPrefix(mirror, "https://raw.githubusercontent.com/") ||
			strings.HasPrefix(mirror, "https://cdn.jsdelivr.net/") {
			aliases++
			data[mirror] = combinedIPv4Range(1, 16)
			continue
		}
		data[mirror] = combinedIPv4Range(2+i, 17+i)
	}
	if aliases != 2 {
		t.Fatal("expected the GitHub origin and its CDN in the Standard mirror set")
	}
}

func TestCombinedRefreshIPv6OnlyStillRequiresStandardIPv4(t *testing.T) {
	const v6 = "2606:4700:4700::1111\n"
	standard := combinedIPv4Range(1, 16)
	s := ThreatIntelSelection{ListChoice: config.ThreatListCustom, IncludeStandard: true,
		CustomURLIPv6: customURL6, CustomHashIPv6: "sha256:" + rawSHA256(v6)}
	if !s.IncludesFamily(4) || !s.IncludesFamily(6) {
		t.Fatal("combined IPv6 selection must also consume Standard IPv4")
	}
	base := t.TempDir()
	data := combinedResponses(standard, "", v6)
	delete(data, checksumURL6)
	splitCombinedQuorum(t, data)
	if err := refreshCustomFeeds(t.Context(), customClient(t, data, ""), s, base); !errors.Is(err, errFeedMirrorQuorum) {
		t.Fatalf("one logical Standard origin must not establish quorum: %v", err)
	}
	if err := attestOfflineQualificationFeedsWith(s, "", "", testCustomReader(t, base)); err == nil {
		t.Fatal("missing Standard quorum accepted offline")
	}

	data = combinedResponses(standard, "", v6)
	delete(data, checksumURL6)
	if err := refreshCustomFeeds(t.Context(), customClient(t, data, ""), s, base); err != nil {
		t.Fatal(err)
	}
	checkCustomPair(t, base, s, standard, "2606:4700:4700::1111/128\n")
	for name, quality := range map[string]string{
		"syswarden_threatintel.ipv4": feedEvidenceOriginQuorum,
		"syswarden_threatintel.ipv6": feedEvidencePinnedDigest,
	} {
		_, evidence, err := testCustomReader(t, base)(name)
		if err != nil || evidence.status.EvidenceQuality != quality {
			t.Fatalf("%s evidence = %q, %v", name, evidence.status.EvidenceQuality, err)
		}
	}
}

func TestCombinedRefreshRebuildsUnionFromCurrentContributors(t *testing.T) {
	base := t.TempDir()
	s := ThreatIntelSelection{ListChoice: config.ThreatListCustom, IncludeStandard: true,
		CustomURL: customURL4, CustomSHA256Sidecar: "auto"}
	first := combinedIPv4Range(1, 16)
	next := combinedIPv4Range(2, 17)
	const shared = "8.8.8.1\n"
	const custom = "9.9.9.9/32\n"
	for _, step := range []struct{ name, standard, extra, want string }{
		{"duplicate in both", first, shared + custom + shared, first + custom},
		{"only Standard retains it", first, custom, first + custom},
		{"only Custom retains it", next, shared + custom, combinedIPv4Range(1, 17) + custom},
		{"both withdraw it", next, custom, next + custom},
		{"custom entry withdrawn", next, "8.8.8.2\n", next},
	} {
		data := combinedResponses(step.standard, step.extra, "")
		if err := refreshCustomFeeds(t.Context(), customClient(t, data, ""), s, base); err != nil {
			t.Fatalf("%s: %v", step.name, err)
		}
		read := testCustomReader(t, base)
		if err := attestOfflineQualificationFeedsWith(s, "", "", read); err != nil {
			t.Fatalf("%s: %v", step.name, err)
		}
		got, status, err := readSelectedThreatIntelFeedWith(approvedFeedDirectory+"/syswarden_threatintel.ipv4", s, read)
		if err != nil || string(got) != step.want || status.AcceptedCount != strings.Count(step.want, "\n") || status.EvidenceQuality != feedEvidenceCombined {
			t.Fatalf("%s: unexpected union %q, quality %q, count %d, error %v", step.name, got, status.EvidenceQuality, status.AcceptedCount, err)
		}
	}
}

func TestCombinedRefreshDoesNotRelabelIdenticalStandaloneBytes(t *testing.T) {
	// All three modes produce identical bytes and select only IPv4. Only the
	// committed source evidence can distinguish them during an offline switch.
	body := combinedIPv4Range(1, 16)
	data := combinedResponses(body, body, "")
	delete(data, customURL4+".sha256")
	combined := ThreatIntelSelection{ListChoice: config.ThreatListCustom, IncludeStandard: true,
		CustomURL: customURL4, CustomHash: rawSHA256(body)}
	custom := combined
	custom.IncludeStandard = false
	standard := ThreatIntelSelection{ListChoice: config.ThreatListStandard}
	base := t.TempDir()
	check := func(want ThreatIntelSelection) {
		t.Helper()
		read := testCustomReader(t, base)
		for _, mode := range []ThreatIntelSelection{combined, custom, standard} {
			offline := attestOfflineQualificationFeedsWith(mode, "", "", read)
			got, _, runtime := readSelectedThreatIntelFeedWith(approvedFeedDirectory+"/syswarden_threatintel.ipv4", mode, read)
			if mode == want {
				if offline != nil || runtime != nil || string(got) != body {
					t.Fatalf("committed mode failed: offline %v, runtime %v", offline, runtime)
				}
			} else if offline == nil || runtime == nil || len(got) != 0 {
				t.Fatalf("incorrect source mode accepted: offline %v, runtime %v", offline, runtime)
			}
		}
	}
	for _, mode := range []ThreatIntelSelection{combined, custom} {
		if err := refreshCustomFeeds(t.Context(), customClient(t, data, ""), mode, base); err != nil {
			t.Fatal(err)
		}
		check(mode)
	}
	target := feedFileTarget{directory: base, name: "syswarden_threatintel.ipv4"}
	if err := downloadMirrorQuorumWithClient(t.Context(), customClient(t, data, ""),
		system.ThreatIntelMirrors(config.ThreatListStandard), target, ".ipv4", 2, testIPv4FeedPolicy(16), feedPublicationPolicy{}); err != nil {
		t.Fatal(err)
	}
	check(standard)
}

func TestCombinedRefreshKeepsBothCommittedFamiliesOnFailure(t *testing.T) {
	base := t.TempDir()
	s := sidecarSelection()
	s.IncludeStandard = true
	previousNow := feedProvenanceNow
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	feedProvenanceNow = func() time.Time { return now }
	t.Cleanup(func() { feedProvenanceNow = previousNow })
	standard := combinedIPv4Range(1, 16)
	first := combinedResponses(standard, "9.9.9.9\n", "2606:4700:4700::1111\n")
	if err := refreshCustomFeeds(t.Context(), customClient(t, first, ""), s, base); err != nil {
		t.Fatal(err)
	}
	v4 := feedFileTarget{directory: base, name: "syswarden_threatintel.ipv4"}
	if err := markFeedProvenanceState(v4, ".ipv4", feedStateStale, 0, nil); err != nil {
		t.Fatal(err)
	}
	now = now.Add(maximumCurrentFeedAge + time.Second)
	commits := make(map[string][]byte)
	for _, family := range []string{"ipv4", "ipv6"} {
		name := "syswarden_threatintel." + family + ".provenance.json"
		wire, err := readCustomFixture(t, base, name)
		if err != nil {
			t.Fatal(err)
		}
		commits[name] = wire
	}
	for _, failure := range []string{"bad checksum", "malformed", "oversized sidecar", "oversized feed", "lost quorum", "interrupted second write"} {
		t.Run(failure, func(t *testing.T) {
			data := combinedResponses(combinedIPv4Range(2, 17), "9.9.9.10\n", "2001:4860:4860::8888\n")
			var wantErr error
			switch failure {
			case "bad checksum":
				data[checksumURL6] = rawSHA256("different")
				wantErr = errFeedDigestMismatch
			case "malformed":
				data[customURL4] = "invalid address\n"
				data[customURL4+".sha256"] = rawSHA256(data[customURL4])
			case "oversized sidecar":
				data[checksumURL6] = strings.Repeat("a", maximumSidecarBytes+1)
			case "lost quorum":
				splitCombinedQuorum(t, data)
				wantErr = errFeedMirrorQuorum
			case "interrupted second write":
				previous := feedPublicationHook
				t.Cleanup(func() { feedPublicationHook = previous })
				wantErr = errors.New("interrupted before paired commit")
				staged := 0
				feedPublicationHook = func(stage string) error {
					if stage == "compatibility-durable" {
						staged++
						if staged == 2 {
							return wantErr
						}
					}
					return nil
				}
			}
			if failure == "oversized feed" {
				// Retry delays use virtual time. The body itself is valid so only
				// the declared response length can prevent publication.
				synctest.Test(t, func(t *testing.T) {
					client := &http.Client{Transport: feedRoundTripFunc(func(r *http.Request) (*http.Response, error) {
						body, ok := data[r.URL.String()]
						if !ok {
							t.Fatal("unexpected combined feed request")
						}
						resp := sidecarTestResponse(body)
						if r.URL.String() == customURL6 {
							resp.ContentLength = maximumCIDRFeedBytes + 1
						}
						return resp, nil
					})}
					if err := refreshCustomFeeds(t.Context(), client, s, base); err == nil {
						t.Fatal("oversized feed accepted")
					}
				})
			} else if err := refreshCustomFeeds(t.Context(), customClient(t, data, ""), s, base); err == nil || (wantErr != nil && !errors.Is(err, wantErr)) {
				t.Fatalf("unexpected refresh result: %v", err)
			}
			checkCustomPair(t, base, s, standard+"9.9.9.9/32\n", "2606:4700:4700::1111/128\n")
			for name, before := range commits {
				after, err := readCustomFixture(t, base, name)
				if err != nil || !bytes.Equal(before, after) {
					t.Fatalf("changed prior commit %s: %v", name, err)
				}
			}
			for family, want := range map[string]string{"ipv4": "stale", "ipv6": "expired"} {
				_, e, err := testCustomReader(t, base)("syswarden_threatintel." + family)
				if err != nil || e.status.Freshness != want {
					t.Fatalf("prior %s freshness = %q, want %q: %v", family, e.status.Freshness, want, err)
				}
			}
		})
	}
}
