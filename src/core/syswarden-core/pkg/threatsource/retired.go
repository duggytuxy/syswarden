// Package threatsource identifies retired built-in feed resources.
package threatsource

import (
	"net/url"
	"path"
	"strings"
)

// RetiredCritical recognizes the retired resource in its publisher repositories.
// Other resources from the same hosting providers remain available to operators.
func RetiredCritical(u *url.URL) bool {
	if u == nil {
		return false
	}
	resource := strings.ToLower(path.Clean(u.Path))
	if path.Base(resource) != "prod_critical_data-shield_ipv4_blocklist.txt" {
		return false
	}
	switch strings.TrimSuffix(strings.ToLower(u.Hostname()), ".") {
	case "raw.githubusercontent.com", "github.com":
		return strings.HasPrefix(resource, "/duggytuxy/data-shield_ipv4_blocklist/")
	case "gitlab.com", "bitbucket.org":
		return strings.HasPrefix(resource, "/duggytuxy/data-shield-ipv4-blocklist/")
	case "codeberg.org":
		return strings.HasPrefix(resource, "/duggytuxy21/data-shield_ipv4_blocklist/")
	case "cdn.jsdelivr.net":
		const repo = "/gh/duggytuxy/data-shield_ipv4_blocklist"
		return strings.HasPrefix(resource, repo+"@") || strings.HasPrefix(resource, repo+"/")
	default:
		return false
	}
}
