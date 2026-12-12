package threatsource

import (
	"strings"
	"testing"
)

func TestResolveSidecarURL(t *testing.T) {
	const feed = "https://feed.invalid/path/list-v4_1.txt"
	const explicit = "https://check.invalid/current?tag=blue%2Fgreen"
	for _, tc := range []struct{ feed, setting, want string }{
		{feed, "auto", feed + ".sha256"},
		{feed + "?version=1", explicit, explicit},
		{"https://feed.invalid", "https://feed.invalid/list.sha256", "https://feed.invalid/list.sha256"},
	} {
		if got, err := ResolveSidecarURL(tc.feed, tc.setting); err != nil || got != tc.want {
			t.Fatalf("valid sidecar resolved incorrectly: %v", err)
		}
	}
	for _, setting := range []string{"", "AUTO", " auto", "auto ", "/relative", feed, "https://FEED.invalid:443/path/list-v4_1.txt"} {
		if got, err := ResolveSidecarURL(feed, setting); err == nil || got != "" {
			t.Error("accepted an invalid setting or the feed itself")
		}
	}
	for _, raw := range []string{"https://feed.invalid", feed + "/", feed + "?", feed + "?value=PRIVATE", "https://feed.invalid/.hidden"} {
		if got, err := ResolveSidecarURL(raw, "auto"); err == nil || got != "" || strings.Contains(err.Error(), "PRIVATE") {
			t.Error("unsafe automatic sidecar URL was accepted or disclosed")
		}
	}
	for _, raw := range []string{
		"http://feed.invalid/PRIVATE", "https://:443/PRIVATE", "https://feed.invalid:65536/PRIVATE",
		"https://PRIVATE@feed.invalid/list", feed + "#", feed + "#PRIVATE", feed + "?value=test#PRIVATE",
		"https://feed.invalid/PRIVATE/../file", "https://feed.invalid/PRIVATE//file",
		"https://feed.invalid/PRIVATE/./file", "https://feed.invalid/PRIVATE%2Ffile",
		"https://feed.invalid/list?version=PRIVATE%xx", "https://feed.invalid/PRIVATE%xx", "https://feed.invalid/PRIVATE file", "https://feed.invalid/PRIVATE\\file",
		"https://raw.githubusercontent.com/duggytuxy/Data-Shield_IPv4_Blocklist/main/prod_critical_data-shield_ipv4_blocklist.txt",
	} {
		for _, pair := range [][2]string{{raw, "auto"}, {raw, explicit}, {feed, raw}} {
			got, err := ResolveSidecarURL(pair[0], pair[1])
			if err == nil || got != "" || strings.Contains(err.Error(), "PRIVATE") {
				t.Errorf("unsafe endpoint accepted or disclosed: %q", raw)
			}
		}
	}
}
