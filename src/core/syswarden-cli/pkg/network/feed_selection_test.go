package network

import (
	"strings"
	"syswarden-cli/pkg/system"
	"testing"
)

func TestStandardOnlySelectionDoesNotInheritSupplementalAuthorities(t *testing.T) {
	base := ThreatIntelSelection{ListChoice: "1"}
	if !base.IncludesFamily(4) || base.IncludesFamily(6) {
		t.Fatal("standard selection inferred supplemental IPv6")
	}
	base.OSINTEnabled = true
	if !base.IncludesFamily(4) || base.IncludesFamily(6) {
		t.Fatal("historical OSINT flag reactivated the retired supplement")
	}
	base.OSINTEnabled = false
	base.LANMode = true
	if base.IncludesFamily(4) || base.IncludesFamily(6) {
		t.Fatal("LAN selection requested internet feeds")
	}
	base = ThreatIntelSelection{ListChoice: "2", CustomURLIPv6: "https://feeds.example.test/list6", CustomHashIPv6: "unused-in-selection"}
	if base.IncludesFamily(4) || !base.IncludesFamily(6) {
		t.Fatal("custom family selection changed")
	}
}

func TestStandardOnlyRejectsPreviousMergedOSINTUntilRebuilt(t *testing.T) {
	content := []byte("1.1.1.1/32\n")
	evidence := offlineQualificationStatus("/etc/syswarden/lists/syswarden_threatintel.ipv4", content)
	if err := validateManagedThreatIntelEvidence(evidence, "1", 4, false); err != nil {
		t.Fatal(err)
	}
	sources := append(append([]string(nil), system.ThreatIntelMirrors("1")...), retiredOSINTFixtureSources()...)
	evidence.status.SourceOrigin, evidence.sourceIdentity = offlineQualificationSources(sources)
	evidence.status.EvidenceQuality = feedEvidenceAuthenticatedUnion
	if err := validateManagedThreatIntelEvidence(evidence, "1", 4, true); err == nil {
		t.Fatal("historical union accepted with legacy OSINT selection")
	}
	if err := validateManagedThreatIntelEvidence(evidence, "1", 4, false); err == nil {
		t.Fatal("unselected OSINT survived runtime consumption")
	}
	ipv6 := offlineQualificationStatus("/etc/syswarden/lists/syswarden_threatintel.ipv6", []byte("2606:4700::/32\n"))
	if err := validateManagedThreatIntelEvidence(ipv6, "1", 6, false); err == nil {
		t.Fatal("OSINT IPv6 accepted without opt-in")
	}
}

func TestUnselectedFeedRefusesBeforeFilesystemRead(t *testing.T) {
	for _, path := range []string{"/etc/syswarden/lists/syswarden_threatintel.ipv6", "/tmp/unselected.ipv4"} {
		if _, _, err := ReadSelectedThreatIntelFeed(path, ThreatIntelSelection{ListChoice: "1"}); err == nil {
			t.Fatal("unselected feed read", path)
		}
	}
}

func TestStandardExcludesRetiredSourcesRegardlessOfLegacySelection(t *testing.T) {
	const choice = "1"
	for _, legacyEnabled := range []bool{false, true} {
		selection := ThreatIntelSelection{ListChoice: choice, OSINTEnabled: legacyEnabled}
		if !selection.IncludesFamily(4) || selection.IncludesFamily(6) {
			t.Fatalf("managed list %s inherited retired supplemental family", choice)
		}
		content := []byte("1.1.1.1/32\n")
		evidence := dataShieldOfflineQualificationStatus("syswarden_threatintel.ipv4", content, choice)
		if err := validateManagedThreatIntelEvidence(evidence, choice, 4, legacyEnabled); err != nil {
			t.Fatal("matching Data-Shield quorum rejected", err)
		}
		for _, retired := range retiredOSINTFixtureSources() {
			origins := append(append([]string(nil), independentStandardPair(choice)...), retired)
			evidence.status.SourceOrigin, evidence.sourceIdentity = offlineQualificationSources(origins)
			for _, quality := range []string{feedEvidenceOriginQuorum, feedEvidenceAuthenticatedUnion} {
				evidence.status.EvidenceQuality = quality
				if err := validateManagedThreatIntelEvidence(evidence, choice, 4, legacyEnabled); err == nil {
					t.Fatalf("list %s accepted retired source under quality %s", choice, quality)
				}
			}
		}
	}
}

func TestRetiredSupplementEntryPointCannotPublish(t *testing.T) {
	v4, _ := osintLifecycleTargets(t, true)
	before := osintLifecycleSnapshot(t, v4.directory)
	if err := DownloadOSINT(t.Context(), v4.directory+"/feed"); err == nil {
		t.Fatal("retired supplement reported a successful refresh")
	}
	after := osintLifecycleSnapshot(t, v4.directory)
	if len(before) != len(after) {
		t.Fatal("retired entry point changed the inventory")
	}
	for name, value := range before {
		if after[name] != value {
			t.Fatal("retired entry point changed existing bytes or metadata", name)
		}
	}
}

const withdrawnStandardFixture = "https://bitbucket.org/duggytuxy/data-shield-ipv4-blocklist/raw/HEAD/prod_data-shield_ipv4_blocklist.txt"

func TestStandardMirrorWithdrawal(t *testing.T) {
	const retired = withdrawnStandardFixture
	mirrors := system.ThreatIntelMirrors("1")
	hosts := []string{"raw.githubusercontent.com", "cdn.jsdelivr.net", "gitlab.com", "codeberg.org"}
	if len(mirrors) != len(hosts) {
		t.Fatal("unexpected standard source count")
	}
	for i, mirror := range mirrors {
		if !strings.HasPrefix(mirror, "https://"+hosts[i]+"/") {
			t.Fatal("unexpected endpoint", i)
		}
	}
	content := []byte("1.1.1.1/32\n")
	evidence := dataShieldOfflineQualificationStatus("syswarden_threatintel.ipv4", content, "1")
	for _, tc := range []struct {
		sources []string
		accept  bool
	}{
		{[]string{mirrors[0], mirrors[1]}, false},
		{[]string{mirrors[0], retired}, false},
		{[]string{mirrors[0], mirrors[1], retired}, false},
		{[]string{mirrors[0], mirrors[2], retired}, true},
		{[]string{mirrors[0], mirrors[2], retired + "?changed"}, false},
		{[]string{mirrors[2], mirrors[3]}, true},
		{mirrors, true},
	} {
		evidence.status.SourceOrigin, evidence.sourceIdentity = offlineQualificationSources(tc.sources)
		if (validateManagedThreatIntelEvidence(evidence, "1", 4, false) == nil) != tc.accept {
			t.Fatal("unexpected quorum for", tc.sources)
		}
	}
}

func TestWithdrawnStandardContributorCanBeReplaced(t *testing.T) {
	base := t.TempDir()
	target := feedFileTarget{directory: base, name: "syswarden_threatintel.ipv4"}
	selection := combinedSelection4()
	all := combinedIPv4Range(1, 100)
	refresh := func(standard string) error {
		client := customClient(t, combinedResponses(standard, all, ""), "")
		return refreshCustomFeeds(t.Context(), client, selection, base)
	}
	if err := refresh(all); err != nil {
		t.Fatal(err)
	}
	previous, err := readFeedProvenance(target, ".ipv4")
	if err != nil {
		t.Fatal(err)
	}
	mirrors := system.ThreatIntelMirrors("1")
	for _, old := range []string{withdrawnStandardFixture + "?changed", withdrawnStandardFixture} {
		previous.SourceURL, previous.SourceIdentity = offlineQualificationSources([]string{mirrors[0], old})
		previous.CombinedIPv4.Standard.SourceURL = previous.SourceURL
		previous.CombinedIPv4.Standard.SourceIdentity = previous.SourceIdentity
		err = publishFeedProvenance(target, ".ipv4", previous)
		if (err == nil) != (old == withdrawnStandardFixture) {
			t.Fatal("incorrect historical source binding", err)
		}
	}
	read := testCustomReader(t, base)
	_, prior, err := read(target.name)
	if err != nil || selection.validateEvidence(prior, 4) == nil {
		t.Fatal("historical record must be readable without qualifying for use", err)
	}
	if err := refresh(combinedIPv4Range(1, 16)); err == nil || !strings.Contains(err.Error(), "collapsed") {
		t.Fatal("lost the Standard replacement limit", err)
	}
	if err := refresh(all); err != nil {
		t.Fatal(err)
	}
	_, current, err := read(target.name)
	if err != nil || strings.Contains(current.status.SourceOrigin, "bitbucket") || selection.validateEvidence(current, 4) != nil {
		t.Fatal("replacement did not establish current evidence", err)
	}
}
