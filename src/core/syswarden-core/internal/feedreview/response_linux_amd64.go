package feedreview

import (
	"context"
	"io"
	"mime"
	"net/http"
	"slices"
	"strconv"

	v5 "syswarden-core/contracts/v5"
)

// ReadAcquisitionResponse consumes and closes one response from an independently
// authorized, deadline-bound GET. The caller must bound headers, prevent redirects,
// attest the actual source and validate the returned bytes before providing proof.
// No response field supplies a verification result.
func ReadAcquisitionResponse(ctx context.Context, source FeedSource, response *http.Response) (out FetchResponse) {
	out = FetchResponse{Source: source, Failed: true}
	if response == nil {
		return out
	}
	out.Status = response.StatusCode
	h := response.Header
	out.RetryAfter = slices.Clone(h.Values("Retry-After"))
	out.Date = h.Get("Date")
	// Do not choose a server clock from multiple fields or rely on metadata
	// that may arrive in trailers after a failed transfer.
	dates := h.Values("Date")
	out.RetryUncertain = len(dates) > 1 || (len(dates) == 1 && dates[0] == "") ||
		len(response.Trailer) != 0 || len(h.Values("Trailer")) != 0
	if response.Body == nil {
		return out
	}
	defer func() {
		closeErr := response.Body.Close()
		out.RetryUncertain = out.RetryUncertain || len(response.Trailer) != 0
		if closeErr != nil || ctx == nil || ctx.Err() != nil || out.RetryUncertain {
			out.Failed, out.Bytes = true, nil
		}
	}()
	if ctx == nil || ctx.Err() != nil || out.RetryUncertain ||
		(out.Status != http.StatusOK && out.Status != http.StatusNotModified) ||
		response.Uncompressed || len(h.Values("Content-Encoding")) != 0 || len(h.Values("Content-Range")) != 0 {
		return out
	}
	for _, name := range []string{"ETag", "Last-Modified", "Content-Length", "Content-Type"} {
		if fields := h.Values(name); len(fields) > 1 || (len(fields) == 1 && fields[0] == "") {
			return out
		}
	}
	if raw := h.Get("Content-Type"); raw != "" {
		kind, _, err := mime.ParseMediaType(raw)
		if err != nil || (kind != "text/plain" && kind != "application/octet-stream") {
			return out
		}
	}
	if raw := h.Get("Content-Length"); raw != "" {
		size, err := strconv.ParseUint(raw, 10, 32)
		if err != nil || size == 0 || size > v5.MaxFeedPartBytes {
			return out
		}
		if out.Status == http.StatusNotModified {
			// The length describes the cached representation.
			out.RepresentationBytes = int64(size)
		} else if int64(size) != response.ContentLength {
			return out
		}
	}
	if out.Status == http.StatusNotModified {
		if body, err := io.ReadAll(io.LimitReader(response.Body, 1)); err != nil || len(body) != 0 {
			return out
		}
	} else {
		if response.ContentLength > v5.MaxFeedPartBytes || response.ContentLength < -1 {
			return out
		}
		body, err := io.ReadAll(io.LimitReader(response.Body, v5.MaxFeedPartBytes+1))
		if err != nil || len(body) == 0 || len(body) > v5.MaxFeedPartBytes ||
			(response.ContentLength >= 0 && response.ContentLength != int64(len(body))) {
			return out
		}
		out.Bytes = body
	}
	out.ETag, out.LastModified = h.Get("ETag"), h.Get("Last-Modified")
	out.Failed = false
	return out
}
