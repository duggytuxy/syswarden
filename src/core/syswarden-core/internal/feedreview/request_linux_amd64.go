package feedreview

import (
	"context"
	"net/http"
	"net/url"
	"regexp"
	"strings"
)

// ReviewedEndpoint is supplied by the independent source catalog. Pin the
// exact public HTTPS URL separately from the whole source policy. This
// optional adapter is limited to plain DNS names and simple object paths.
type ReviewedEndpoint struct {
	Source    FeedSource
	URLSHA256 string
}

var (
	feedLabel = regexp.MustCompile("^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")
	feedPath  = regexp.MustCompile("^/[a-zA-Z0-9._~/-]+$")
)

func publicFeedPath(endpoint string) bool {
	if len(endpoint) > 2048 || !strings.HasPrefix(endpoint, "https://") {
		return false
	}
	u, err := url.Parse(endpoint)
	if err != nil || u.User != nil || len(u.Host) > 253 || endpoint != "https://"+u.Host+u.Path ||
		!strings.Contains(u.Host, ".") || !feedPath.MatchString(u.Path) {
		return false
	}
	labels := strings.Split(u.Host, ".")
	for _, label := range labels {
		if !feedLabel.MatchString(label) {
			return false
		}
	}
	last := labels[len(labels)-1]
	if last[0] < 'a' || last[0] > 'z' {
		return false
	}
	for _, part := range strings.Split(u.Path[1:], "/") {
		if part == "" || part == "." || part == ".." {
			return false
		}
	}
	return true
}

// Request constructs one GET without sending it. Recheck the plan with
// the original immutable cache and a fresh clock before attaching validators.
// Discard and replan if conditions have changed. The caller still owns the
// publisher lease, destination review, redirect policy and transport.
func (p FetchAttempt) Request(ctx context.Context, approved ReviewedEndpoint, endpoint string, at int64) (*http.Request, error) {
	if ctx == nil || ctx.Err() != nil || p.started <= 0 || at < p.started || p.source != approved.Source ||
		!publicFeedPath(endpoint) || fingerprint([]byte(endpoint)) != approved.URLSHA256 {
		return nil, ErrUnavailable
	}
	if _, ok := ctx.Deadline(); !ok {
		return nil, ErrUnavailable
	}
	current, err := p.prior.Plan(approved.Source, at)
	if err != nil || current.conditions != p.conditions {
		return nil, ErrUnavailable
	}
	return current.conditions.request(ctx, endpoint)
}

// Only use conditions returned by a freshly checked plan or reservation.
func (c Conditions) request(ctx context.Context, endpoint string) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil || ctx.Err() != nil {
		return nil, ErrUnavailable
	}
	req.Header.Set("Accept-Encoding", "identity")
	if tag := c.IfNoneMatch; tag != "" {
		req.Header.Set("If-None-Match", tag)
	}
	if date := c.IfModifiedSince; date != "" {
		req.Header.Set("If-Modified-Since", date)
	}
	return req, nil
}
