package network

import (
	"context"
	"crypto/sha256"
	"errors"
	"net/http"
	"net/url"
	"path"
	"strings"

	"syswarden-cli/pkg/threatsource"
)

const maximumSidecarBytes = 4 << 10

func resolveSidecarURL(feedURL, setting string) (string, error) {
	return threatsource.ResolveSidecarURL(feedURL, setting)
}

func fetchSidecarDigest(ctx context.Context, client *http.Client, feedURL, setting string) (string, error) {
	endpoint, err := resolveSidecarURL(feedURL, setting)
	if err != nil {
		return "", err
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}

	// Start a fresh request without the feed client's cookies or redirect policy.
	var isolated http.Client
	if client != nil {
		isolated.Timeout = client.Timeout
		isolated.Transport = client.Transport
	}
	if tr, ok := isolated.Transport.(*http.Transport); ok && tr != nil && tr.TLSClientConfig != nil {
		tls := tr.TLSClientConfig
		if tls.InsecureSkipVerify || len(tls.Certificates) != 0 || tls.GetClientCertificate != nil {
			return "", errors.New("SHA-256 sidecar requires verified TLS without client credentials")
		}
	}
	body, err := fetchHTTPSBody(ctx, &isolated, endpoint, maximumSidecarBytes, acceptableCIDRContentType)
	if err != nil {
		// A transport or body reader can include a private URL in its diagnostic.
		switch {
		case errors.Is(err, errFeedRedirect):
			return "", errFeedRedirect
		case errors.Is(err, context.DeadlineExceeded):
			return "", context.DeadlineExceeded
		case errors.Is(err, context.Canceled):
			return "", context.Canceled
		default:
			return "", errors.New("SHA-256 sidecar download failed")
		}
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	return parseSidecarDigest(body, feedURL)
}

func parseSidecarDigest(body []byte, feedURL string) (string, error) {
	// Strip at most one line ending. Extra lines, spaces and comments must fail.
	record, newline := strings.CutSuffix(string(body), "\n")
	if newline {
		record = strings.TrimSuffix(record, "\r")
	}
	const width = 2 * sha256.Size
	if len(record) < width || !approvedSHA256.MatchString(record[:width]) {
		return "", errors.New("SHA-256 sidecar requires one hexadecimal digest")
	}
	if suffix := record[width:]; suffix != "" {
		feed, err := url.Parse(feedURL)
		if err != nil {
			return "", errors.New("invalid feed URL for SHA-256 sidecar")
		}
		_, name := path.Split(feed.Path)
		if !threatsource.ValidFeedFilename(name) || (suffix != "  "+name && suffix != " *"+name) {
			return "", errors.New("SHA-256 sidecar requires a single record for the exact feed basename")
		}
	}
	return strings.ToLower(record[:width]), nil
}
