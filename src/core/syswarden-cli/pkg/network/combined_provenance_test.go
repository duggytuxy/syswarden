package network

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"
)

func combinedSelection4() ThreatIntelSelection {
	return ThreatIntelSelection{ListChoice: "2", IncludeStandard: true, CustomURL: customURL4, CustomSHA256Sidecar: "auto"}
}

func TestCombinedRepeatedInterruptionPreservesRetirementProof(t *testing.T) {
	base := t.TempDir()
	target := feedFileTarget{directory: base, name: "syswarden_threatintel.ipv4"}
	s := combinedSelection4()
	refresh := func(i int) error {
		data := combinedResponses(combinedIPv4Range(i, i+15), fmt.Sprintf("9.9.9.%d\n", i), "")
		return refreshCustomFeeds(t.Context(), customClient(t, data, ""), s, base)
	}
	for i := 1; i <= 5; i++ {
		if err := refresh(i); err != nil {
			t.Fatal(err)
		}
	}
	previous := feedPublicationHook
	t.Cleanup(func() { feedPublicationHook = previous })
	stop := errors.New("interrupted refresh")
	for i, point := range []string{"compatibility-durable", "snapshot-durable"} {
		feedPublicationHook = func(stage string) error {
			if stage == point {
				return stop
			}
			return nil
		}
		if err := refresh(6 + i); !errors.Is(err, stop) {
			t.Fatalf("expected interruption at %s: %v", point, err)
		}
		got, _, err := testCustomReader(t, base)(target.name)
		if err != nil || string(got) != combinedIPv4Range(5, 20)+"9.9.9.5/32\n" {
			t.Fatalf("lost last commit after %s: %v", point, err)
		}
		files, err := os.ReadDir(base)
		if err != nil {
			t.Fatal(err)
		}
		count := 0
		for _, file := range files {
			if strings.HasPrefix(file.Name(), feedSnapshotPrefix(target)) {
				count++
			}
		}
		if count > maximumFeedSnapshotEntries {
			t.Fatalf("too many immutable snapshots: %d", count)
		}
	}
	feedPublicationHook = previous
	if err := removeFeedTargets(target); err != nil {
		t.Fatal(err)
	}
	files, err := os.ReadDir(base)
	if err != nil {
		t.Fatal(err)
	}
	for _, file := range files {
		if strings.Contains(file.Name(), target.name) {
			t.Fatalf("unexpected retained feed %s", file.Name())
		}
	}
}

func TestCombinedRejectsCollapseEvenIfUnionDoesNotChange(t *testing.T) {
	base := t.TempDir()
	s := combinedSelection4()
	all := combinedIPv4Range(1, 100)
	refresh := func(standard, extra string) error {
		return refreshCustomFeeds(t.Context(), customClient(t, combinedResponses(standard, extra, ""), ""), s, base)
	}
	if err := refresh(all, all); err != nil {
		t.Fatal(err)
	}
	for _, pair := range [][2]string{{combinedIPv4Range(1, 16), all}, {all, combinedIPv4Range(1, 10)}} {
		if err := refresh(pair[0], pair[1]); err == nil || !strings.Contains(err.Error(), "collapsed") {
			t.Fatalf("missed source collapse: %v", err)
		}
	}
}

func TestCombinedAttestationRequiresEachSource(t *testing.T) {
	for _, role := range []string{"standard", "custom"} {
		t.Run(role, func(t *testing.T) {
			base := t.TempDir()
			s := combinedSelection4()
			data := combinedResponses(combinedIPv4Range(1, 16), "9.9.9.9\n", "")
			if err := refreshCustomFeeds(t.Context(), customClient(t, data, ""), s, base); err != nil {
				t.Fatal(err)
			}
			target := feedFileTarget{directory: base, name: "syswarden_threatintel.ipv4"}
			read := testCustomReader(t, base)
			_, e, err := read(target.name)
			if err != nil || e.combinedIPv4 == nil {
				t.Fatal("missing source inventory", err)
			}
			wire, err := readCustomFixture(t, base, provenanceTarget(target).name)
			if err != nil {
				t.Fatal(err)
			}
			var record, sources map[string]json.RawMessage
			if json.Unmarshal(wire, &record) != nil || json.Unmarshal(record["combined_ipv4"], &sources) != nil {
				t.Fatal("invalid committed source inventory")
			}
			var omitted map[string]json.RawMessage
			if err := json.Unmarshal(sources["custom"], &omitted); err != nil {
				t.Fatal(err)
			}
			delete(omitted, "rejected_count")
			incomplete, err := json.Marshal(omitted)
			if err != nil {
				t.Fatal(err)
			}
			for _, replacement := range []string{string(incomplete), "null", "{\"combined_ipv4\":{}}"} {
				sources["custom"] = json.RawMessage(replacement)
				record["combined_ipv4"], err = json.Marshal(sources)
				if err != nil {
					t.Fatal(err)
				}
				altered, err := json.Marshal(record)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := decodeFeedProvenance(altered, target); err == nil {
					t.Fatal("accepted malformed contributor")
				}
			}
			digest := e.combinedIPv4.Standard.SHA256
			if role == "custom" {
				digest = e.combinedIPv4.Custom.SHA256
			}
			snapshot, err := feedSnapshotTarget(target, digest)
			if err != nil {
				t.Fatal(err)
			}
			root, err := os.OpenRoot(base)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = root.Close() }()
			if err := root.Remove(snapshot.name); err != nil {
				t.Fatal(err)
			}
			if _, _, err := readSelectedThreatIntelFeedWith(approvedFeedDirectory+"/"+target.name, s, read); err == nil || errors.Is(err, fs.ErrNotExist) {
				t.Fatalf("missing source treated as optional: %v", err)
			}
			if err := attestOfflineQualificationFeedsWith(s, "", "", read); err == nil {
				t.Fatal("accepted incomplete offline source evidence")
			}
		})
	}
}

func TestCombinedAuditSeparatesFreshnessAndHidesPrivateFields(t *testing.T) {
	base := t.TempDir()
	s := combinedSelection4()
	previous := feedProvenanceNow
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	feedProvenanceNow = func() time.Time { return now }
	t.Cleanup(func() { feedProvenanceNow = previous })
	data := combinedResponses(combinedIPv4Range(1, 16), "9.9.9.9\n", "")
	client := customClient(t, data, "")
	original := client.Transport
	// A slower later download or sidecar check must not renew an older contribution.
	client.Transport = feedRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.String() == customURL4 {
			now = now.Add(time.Minute)
		}
		return original.RoundTrip(r)
	})
	if err := refreshCustomFeeds(t.Context(), client, s, base); err != nil {
		t.Fatal(err)
	}
	now = now.Add(maximumCurrentFeedAge - time.Minute + time.Second)
	var out strings.Builder
	read := testCustomReader(t, base)
	writeFeedAudit(&out, read)
	for _, want := range []string{"Standard IPv4 freshness=expired", "Custom IPv4 freshness=current", "accepted=16.", "accepted=1.", feedEvidenceSidecar, feedEvidenceOriginQuorum} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("missing audit field %q", want)
		}
	}
	for _, sensitive := range []string{customURL4, rawSHA256("9.9.9.9\n"), rawSHA256("9.9.9.9/32\n")} {
		if strings.Contains(out.String(), sensitive) {
			t.Fatal("audit leaked private source details")
		}
	}
	got, _, err := readSelectedThreatIntelFeedWith(approvedFeedDirectory+"/syswarden_threatintel.ipv4", s, read)
	if err != nil || string(got) != combinedIPv4Range(1, 16)+"9.9.9.9/32\n" {
		t.Fatalf("expiry changed the accepted bytes: %v", err)
	}
}

func TestCombinedUnionBoundAfterDeduplication(t *testing.T) {
	standard := canonicalCIDRFeed{prefixes: make([]netip.Prefix, maximumCanonicalFeedEntries)}
	addr := netip.MustParseAddr("11.0.0.1")
	for i := range standard.prefixes {
		standard.prefixes[i] = netip.PrefixFrom(addr, 32)
		addr = addr.Next()
	}
	custom := canonicalCIDRFeed{prefixes: standard.prefixes[:1]}
	union, err := unionIPv4(standard, custom)
	if err != nil || len(union.prefixes) != maximumCanonicalFeedEntries {
		t.Fatal("overlap counted against capacity", err)
	}
	custom.prefixes = []netip.Prefix{netip.PrefixFrom(addr, 32)}
	if _, err := unionIPv4(standard, custom); err == nil {
		t.Fatal("accepted oversized effective list")
	}
}

func TestCombinedUnionRevalidatesSourceMembershipAndOrder(t *testing.T) {
	const first = "8.8.8.0/24\n"
	const second = "8.8.8.0/32\n"
	const third = "9.9.9.9/32\n"
	standard, custom := []byte(first+third), []byte(second+third)
	if err := verifyIPv4Union([]byte(first+second+third), standard, custom, 3); err != nil {
		t.Fatal(err)
	}
	for _, altered := range []string{first + third, second + first + third, first + second + third + third, first + second + third + "10.0.0.1/32\n", first + second + "9.9.9.9/32"} {
		if err := verifyIPv4Union([]byte(altered), standard, custom, strings.Count(altered, "\n")); err == nil {
			t.Fatal("accepted inconsistent union")
		}
	}
}
