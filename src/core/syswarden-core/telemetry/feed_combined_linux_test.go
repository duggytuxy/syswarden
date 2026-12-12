//go:build linux

package telemetry

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const (
	standardIPv4Fixture = "1.1.1.1/32\n" +
		"2.0.0.1/32\n2.0.0.2/32\n2.0.0.3/32\n2.0.0.4/32\n2.0.0.5/32\n" +
		"2.0.0.6/32\n2.0.0.7/32\n2.0.0.8/32\n2.0.0.9/32\n2.0.0.10/32\n" +
		"2.0.0.11/32\n2.0.0.12/32\n2.0.0.13/32\n2.0.0.14/32\n8.8.8.0/24\n"
	customIPv4Fixture   = "1.1.1.1/32\n8.8.8.0/25\n9.9.9.9/32\n"
	combinedIPv4Fixture = standardIPv4Fixture + "8.8.8.0/25\n9.9.9.9/32\n"
)

func combinedFixtureJSON(t *testing.T, data any) json.RawMessage {
	t.Helper()
	wire, err := json.Marshal(data)
	if err != nil {
		t.Fatal(err)
	}
	return wire
}

func combinedIPv4Records(t *testing.T, directory string, now time.Time, union string) (feedProvenanceProjection, feedProvenanceProjection, feedProvenanceProjection) {
	t.Helper()
	earlier := now.Add(-maximumCurrentFeedAge - time.Minute)
	standard := writeThreatFeedProjectionFixture(t, directory, threatFeedIPv4, standardIPv4Fixture, "current", earlier)
	standard.EvidenceQuality = "https-origin-quorum"
	standard.SourceURL = "https://a.example.test,https://b.example.test"
	standard.SourceIdentity = "sha256:" + strings.Repeat("a", 64) + ",sha256:" + strings.Repeat("c", 64)
	custom := writeThreatFeedProjectionFixture(t, directory, threatFeedIPv4, customIPv4Fixture, "current", now)
	custom.EvidenceQuality = "operator-pinned-sha256"
	custom.AuthoritySHA256 = strings.Repeat("f", 64)
	parent := writeThreatFeedProjectionFixture(t, directory, threatFeedIPv4, union, "current", earlier)
	parent.EvidenceQuality = "standard-plus-custom"
	parent.SourceURL, parent.SourceIdentity = standard.SourceURL, standard.SourceIdentity
	return parent, standard, custom
}

func TestCombinedIPv4ProjectionBindsSourcesWithoutDoubleCounting(t *testing.T) {
	now := time.Date(2026, 12, 12, 13, 0, 0, 0, time.UTC)
	for _, quality := range []string{"operator-pinned-sha256", "https-sha256-sidecar"} {
		t.Run(quality, func(t *testing.T) {
			directory := t.TempDir()
			parent, standard, custom := combinedIPv4Records(t, directory, now, combinedIPv4Fixture)
			custom.EvidenceQuality = quality
			standardFreshness, customFreshness := "expired", "current"
			if quality == "https-sha256-sidecar" {
				standard.RetrievedAt, custom.RetrievedAt = custom.RetrievedAt, standard.RetrievedAt
				standardFreshness, customFreshness = customFreshness, standardFreshness
			}
			parent.CombinedIPv4 = combinedFixtureJSON(t, map[string]any{"standard": standard, "custom": custom})
			v6 := writeThreatFeedProjectionFixture(t, directory, threatFeedIPv6, "2606:4700:4700::1111/128\n", "current", now)
			parent.PairedIPv6 = combinedFixtureJSON(t, v6)
			if err := os.Remove(filepath.Join(directory, threatFeedIPv6+".provenance.json")); err != nil {
				t.Fatal(err)
			}
			writeThreatFeedProvenanceFixture(t, directory, parent)
			statuses := collectThreatFeedStatuses(directory, now)
			status := statuses[0]
			if status.Attestation != "verified" || status.AcceptedCount != 18 || status.Freshness != "expired" ||
				status.EvidenceQuality != parent.EvidenceQuality || status.CombinedIPv4 == nil || statuses[1].SHA256 != v6.SHA256 {
				t.Fatalf("unexpected combined status: %#v", statuses)
			}
			s, c := status.CombinedIPv4.Standard, status.CombinedIPv4.Custom
			if s.AcceptedCount != 16 || c.AcceptedCount != 3 || s.EvidenceQuality != standard.EvidenceQuality ||
				c.EvidenceQuality != quality || s.Freshness != standardFreshness || c.Freshness != customFreshness ||
				s.RetrievedAt != standard.RetrievedAt || c.RetrievedAt != custom.RetrievedAt ||
				strings.Join(s.SourceOrigins, ",") != standard.SourceURL || strings.Join(c.SourceOrigins, ",") != custom.SourceURL {
				t.Fatalf("unexpected source status: %#v", status.CombinedIPv4)
			}
			if !knownThreatFeedIP(directory, "9.9.9.9", now) {
				t.Fatal("committed custom host missing from combined snapshot")
			}
			display := string(combinedFixtureJSON(t, statuses))
			for _, private := range []string{"authority_sha256", "source_identity", "sha256:", custom.AuthoritySHA256, custom.SHA256, standard.SHA256} {
				if strings.Contains(display, private) {
					t.Fatal("combined status disclosed private source evidence")
				}
			}
			if strings.Contains(string(combinedFixtureJSON(t, statuses[1])), "combined_ipv4") {
				t.Fatal("standalone status gained combined fields")
			}
		})
	}
}

func TestCombinedIPv4ProjectionRequiresStandardMinimumBeforeUnion(t *testing.T) {
	directory := t.TempDir()
	now := time.Date(2026, 12, 12, 13, 0, 0, 0, time.UTC)
	parent, standard, custom := combinedIPv4Records(t, directory, now, combinedIPv4Fixture)
	// The removed address remains in Custom. The union and all three hashes
	// are valid, but Standard now contributes only 15 entries.
	small := writeThreatFeedProjectionFixture(t, directory, threatFeedIPv4,
		strings.TrimPrefix(standardIPv4Fixture, "1.1.1.1/32\n"), "current", now)
	small.SourceURL, small.SourceIdentity = standard.SourceURL, standard.SourceIdentity
	small.EvidenceQuality, small.RetrievedAt = standard.EvidenceQuality, standard.RetrievedAt
	parent.CombinedIPv4 = combinedFixtureJSON(t, map[string]any{"standard": small, "custom": custom})
	writeThreatFeedProvenanceFixture(t, directory, parent)
	status := collectThreatFeedStatuses(directory, now)[0]
	if status.Attestation != "rejected" || status.AcceptedCount != 0 || status.CombinedIPv4 != nil || knownThreatFeedIP(directory, "9.9.9.9", now) {
		t.Fatal("large union masked an undersized Standard contribution")
	}
}

func TestCombinedIPv4ProjectionRejectsUnboundEvidence(t *testing.T) {
	now := time.Date(2026, 12, 12, 13, 0, 0, 0, time.UTC)
	directory := t.TempDir()
	parent, standard, custom := combinedIPv4Records(t, directory, now, combinedIPv4Fixture)
	object := func(record feedProvenanceProjection) map[string]any {
		t.Helper()
		var obj map[string]any
		if err := json.Unmarshal(combinedFixtureJSON(t, record), &obj); err != nil {
			t.Fatal(err)
		}
		return obj
	}
	for name, mutate := range map[string]func(map[string]any, map[string]any, map[string]any, map[string]any){
		"missing evidence": func(p, pair, s, c map[string]any) { delete(p, "combined_ipv4") },
		"missing custom":   func(p, pair, s, c map[string]any) { delete(pair, "custom") },
		"third source":     func(p, pair, s, c map[string]any) { pair["third"] = s },
		"case alias": func(p, pair, s, c map[string]any) {
			delete(pair, "standard")
			pair["Standard"] = s
		},
		"wrong mode":          func(p, pair, s, c map[string]any) { p["evidence_quality"] = "https-origin-quorum" },
		"parent authority":    func(p, pair, s, c map[string]any) { p["authority_sha256"] = "" },
		"wrong parent time":   func(p, pair, s, c map[string]any) { p["retrieved_at"] = custom.RetrievedAt },
		"wrong parent origin": func(p, pair, s, c map[string]any) { p["source_url"] = "https://a.example.test,https://c.example.test" },
		"wrong parent identity": func(p, pair, s, c map[string]any) {
			p["source_identity"] = strings.Replace(standard.SourceIdentity, strings.Repeat("a", 64), strings.Repeat("d", 64), 1)
		},
		"wrong family": func(p, pair, s, c map[string]any) { s["feed_name"] = threatFeedIPv6 },
		"swapped":      func(p, pair, s, c map[string]any) { pair["standard"], pair["custom"] = c, s },
		"no quorum": func(p, pair, s, c map[string]any) {
			s["source_url"], s["source_identity"] = custom.SourceURL, custom.SourceIdentity
			p["source_url"], p["source_identity"] = custom.SourceURL, custom.SourceIdentity
		},
		"wrong custom mode": func(p, pair, s, c map[string]any) {
			c["evidence_quality"] = "source-validated"
			delete(c, "authority_sha256")
		},
		"missing source counter": func(p, pair, s, c map[string]any) { delete(c, "skipped_count") },
		"missing custom digest":  func(p, pair, s, c map[string]any) { delete(c, "authority_sha256") },
		"stale source":           func(p, pair, s, c map[string]any) { s["state"] = "stale" },
		"private endpoint":       func(p, pair, s, c map[string]any) { c["source_url"] = "https://feed.example.test/private?key=test" },
		"nested sources": func(p, pair, s, c map[string]any) {
			s["combined_ipv4"] = map[string]any{"standard": standard, "custom": custom}
		},
		"nested pairing": func(p, pair, s, c map[string]any) { c["paired_ipv6"] = s },
		"extra field":    func(p, pair, s, c map[string]any) { c["unknown"] = true },
	} {
		t.Run(name, func(t *testing.T) {
			obj, s, c := object(parent), object(standard), object(custom)
			pair := map[string]any{"standard": s, "custom": c}
			obj["combined_ipv4"] = pair
			mutate(obj, pair, s, c)
			if _, _, _, err := decodeFeedProvenanceProjection(combinedFixtureJSON(t, obj), threatFeedIPv4, now); err == nil {
				t.Fatal("accepted invalid combined evidence")
			}
		})
	}
}

func TestCombinedIPv4ProjectionRejectsMissingOrMismatchedSnapshots(t *testing.T) {
	now := time.Date(2026, 12, 12, 13, 0, 0, 0, time.UTC)
	for name, union := range map[string]string{
		"missing standard": combinedIPv4Fixture,
		"corrupt custom":   combinedIPv4Fixture,
		"extra entry":      combinedIPv4Fixture + "11.1.1.1/32\n",
		"omitted entry":    strings.Replace(combinedIPv4Fixture, "8.8.8.0/24\n", "", 1),
		"reordered":        strings.Replace(combinedIPv4Fixture, "8.8.8.0/24\n8.8.8.0/25", "8.8.8.0/25\n8.8.8.0/24", 1),
		"duplicate entry":  combinedIPv4Fixture + "9.9.9.9/32\n",
	} {
		t.Run(name, func(t *testing.T) {
			directory := t.TempDir()
			parent, standard, custom := combinedIPv4Records(t, directory, now, union)
			parent.CombinedIPv4 = combinedFixtureJSON(t, map[string]any{"standard": standard, "custom": custom})
			writeThreatFeedProvenanceFixture(t, directory, parent)
			switch name {
			case "missing standard":
				if err := os.Remove(filepath.Join(directory, standard.snapshotName())); err != nil {
					t.Fatal(err)
				}
			case "corrupt custom":
				if err := os.WriteFile(filepath.Join(directory, custom.snapshotName()), []byte(strings.Replace(customIPv4Fixture, "9.9.9.9", "9.9.9.8", 1)), 0600); err != nil {
					t.Fatal(err)
				}
			}
			status := collectThreatFeedStatuses(directory, now)[0]
			if status.Attestation != "rejected" || status.CombinedIPv4 != nil || status.AcceptedCount != 0 || knownThreatFeedIP(directory, "9.9.9.9", now) {
				t.Fatal("unbound source bytes accepted")
			}
		})
	}
}

func TestCombinedIPv4CanonicalOrderAndEquality(t *testing.T) {
	shared := []byte("2.2.2.2/32\n11.1.1.0/24\n11.1.1.0/28\n")
	if !matchesCombinedIPv4(shared, shared, shared) {
		t.Fatal("identical sources in numeric address order must be accepted once")
	}
	for _, text := range []string{
		"11.1.1.0/24\n2.2.2.2/32\n", "11.1.1.1/24\n", "2.2.2.2\n",
		"2.2.2.2/32\n2.2.2.2/32\n", "2001:db8::/32\n", "2.2.2.2/32",
	} {
		raw := []byte(text)
		if matchesCombinedIPv4(raw, raw, raw) {
			t.Fatalf("accepted noncanonical source %q", text)
		}
	}
}
