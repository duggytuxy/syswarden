package config

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
)

func TestConfigurationPreviewSpamhausDoesNotAuthorizeSourceOrSchedule(t *testing.T) {
	for _, scenario := range []struct {
		name, list          string
		spamhaus, scheduled bool
	}{
		{"unselected", ThreatListNone, false, false},
		{"spamhaus-only", ThreatListNone, true, false},
		{"independent-remote-list", ThreatListStandard, true, true},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			root, _ := initializedUserModule(t)
			content := fmt.Sprintf("[network.blocklists]\nselector_version=2\nlist_choice=%q\nuse_spamhaus=%t\n", scenario.list, scenario.spamhaus)
			if err := writeSecureFileAtomically(filepath.Join(root, "modules"), userModuleName, []byte(content)); err != nil {
				t.Fatal(err)
			}
			preview, err := PreviewConfiguration(context.Background(), root)
			if err != nil {
				t.Fatal(err)
			}
			var additional, scheduling, lists string
			for _, effect := range preview.Effects {
				switch effect.Area {
				case "Additional feeds":
					if additional != "" {
						t.Fatal("duplicate additional-feed effect")
					}
					additional = effect.Detail
				case "Scheduling and services":
					scheduling = effect.Detail
				case "Threat lists":
					lists = effect.Detail
				}
			}
			if scenario.spamhaus {
				for _, required := range []string{"Spamhaus", "non-authoritative", "skip downloading or applying this source", "does not select a feed refresh schedule", "remain unchanged"} {
					if !strings.Contains(additional, required) {
						t.Fatalf("preview misrepresents the selected non-authoritative source: %q", additional)
					}
				}
				if strings.Contains(additional, "can add remote downloads and product block entries") {
					t.Fatal("preview grants unsupported Spamhaus effects")
				}
			} else if additional != "" {
				t.Fatalf("unselected Spamhaus produced an effect: %q", additional)
			}
			configuration := &Config{InstallProfile: UnconfiguredInstallProfile, ListChoice: scenario.list, UseSpamhaus: scenario.spamhaus}
			if FeedRefreshSelected(configuration) != scenario.scheduled {
				t.Fatal("Spamhaus changed scheduling independently of the selected remote list")
			}
			if scenario.scheduled {
				if !strings.Contains(scheduling, "require product feed refresh") || !strings.Contains(lists, "Standard Data-Shield") {
					t.Fatal("non-authoritative Spamhaus suppressed independent selected list effects", scheduling, lists)
				}
			} else if !strings.Contains(scheduling, "creates no feed refresh schedule") || !strings.Contains(lists, "No managed threat list") {
				t.Fatal("Spamhaus alone enabled a remote list or schedule", scheduling, lists)
			}
		})
	}
}
