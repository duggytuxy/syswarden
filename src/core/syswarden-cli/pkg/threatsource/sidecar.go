package threatsource

import (
	"errors"
	"net/url"
	"path"
	"regexp"
	"strconv"
	"strings"
	"unicode"
)

var feedFilename = regexp.MustCompile("^[A-Za-z0-9][A-Za-z0-9_.-]*$")

// ValidFeedFilename limits automatic and named checksum lookups to one basename.
func ValidFeedFilename(name string) bool {
	return feedFilename.MatchString(name)
}

// ResolveSidecarURL validates both endpoints before any request. Errors must
// never include URLs because an explicit endpoint may carry a signed query.
func ResolveSidecarURL(feedURL, setting string) (string, error) {
	feed, ok := sidecarEndpoint(feedURL)
	if !ok {
		return "", errors.New("invalid custom feed HTTPS URL for SHA-256 sidecar verification")
	}
	if setting == "auto" {
		if feed.RawQuery != "" || feed.ForceQuery || strings.HasSuffix(feed.Path, "/") || !ValidFeedFilename(path.Base(feed.Path)) {
			return "", errors.New("automatic SHA-256 sidecar requires a feed filename and no query")
		}
		return feedURL + ".sha256", nil
	}
	sidecar, ok := sidecarEndpoint(setting)
	if !ok {
		return "", errors.New("SHA-256 sidecar must be auto or a valid HTTPS URL")
	}
	if strings.EqualFold(strings.TrimSuffix(feed.Hostname(), "."), strings.TrimSuffix(sidecar.Hostname(), ".")) &&
		strings.TrimPrefix(feed.Path, "/") == strings.TrimPrefix(sidecar.Path, "/") &&
		feed.RawQuery == sidecar.RawQuery && endpointPort(feed) == endpointPort(sidecar) {
		return "", errors.New("the SHA-256 sidecar and the custom feed must use different URLs")
	}
	return setting, nil
}

func endpointPort(u *url.URL) int {
	if u.Port() == "" {
		return 443
	}
	port, err := strconv.ParseUint(u.Port(), 10, 16)
	if err != nil {
		return 0
	}
	return int(port)
}

func sidecarEndpoint(raw string) (*url.URL, bool) {
	// Keep queries opaque. A literal fragment delimiter is invalid even for an
	// empty fragment, which net/url would otherwise discard.
	if strings.ContainsAny(raw, "#\\") || strings.IndexFunc(raw, unicode.IsSpace) >= 0 {
		return nil, false
	}
	u, err := url.ParseRequestURI(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil ||
		u.Opaque != "" || strings.HasSuffix(u.Host, ":") || endpointPort(u) == 0 ||
		RetiredCritical(u) {
		return nil, false
	}
	if _, err := url.QueryUnescape(u.RawQuery); err != nil {
		return nil, false
	}
	// Do not infer checksum names from escaped paths, traversal or empty segments.
	rawPath, _, _ := strings.Cut(raw, "?")
	if strings.Contains(rawPath, "%") || strings.Contains(u.Path, "//") ||
		(u.Path != "" && u.Path != "/" && path.Clean(u.Path) != strings.TrimSuffix(u.Path, "/")) {
		return nil, false
	}
	return u, true
}
