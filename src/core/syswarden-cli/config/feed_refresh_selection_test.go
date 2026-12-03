package config

import (
	"strings"
	"testing"
)

func TestFeedRefreshRequiresExplicitFreshSourceInEveryProfile(t *testing.T) {
	if FeedRefreshSelected(nil) {
		t.Fatal("missing configuration selected a schedule")
	}
	for _, profile := range []string{"", StandardInstallProfile} {
		if FeedRefreshSelected(&Config{InstallProfile: profile, ListChoice: ThreatListNone}) {
			t.Fatal("No lists selected a schedule", profile)
		}
	}
	c := Config{InstallProfile: UnconfiguredInstallProfile, ListChoice: ThreatListNone}
	if FeedRefreshSelected(&c) {
		t.Fatal("empty new profile selected a schedule")
	}
	c.OSINTEnabled = true
	if FeedRefreshSelected(&c) {
		t.Fatal("retired OSINT source selected a schedule")
	}
	for _, selectSource := range []func(*Config){
		func(c *Config) { c.ListChoice = "1" }, func(c *Config) { c.ListChoice = "2" },
	} {
		selected := c
		selectSource(&selected)
		if !FeedRefreshSelected(&selected) {
			t.Fatal("explicit source lost its refresh schedule")
		}
	}
	c.EnableGeo, c.EnableASN, c.UseSpamhaus, c.AllowSaaSMonitors = true, true, true, true
	if FeedRefreshSelected(&c) {
		t.Fatal("independent or non-authoritative sources selected the threat-list job")
	}
	c.ListChoice, c.LANMode = "1", true
	if FeedRefreshSelected(&c) {
		t.Fatal("LAN-only mode scheduled a suppressed public feed")
	}
	model := &ModularConfig{}
	model.Core.InstallProfile = UnconfiguredInstallProfile
	model.Network.Blocklists.ListChoice = ThreatListNone
	effects := configurationEffects(model)
	found := false
	for _, effect := range effects {
		if effect.Area == "Scheduling and services" {
			found = strings.Contains(effect.Detail, "creates no feed refresh schedule")
		}
	}
	if !found {
		t.Fatal("approval preview omitted the absent schedule")
	}
}
