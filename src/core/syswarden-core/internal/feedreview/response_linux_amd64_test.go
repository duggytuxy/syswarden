package feedreview

import (
	"bufio"
	"context"
	"net/http"
	"strings"
	"testing"
)

func TestFeedAcquireBoundedHTTPResponse(t *testing.T) {
	for _, tc := range []struct {
		name, status, headers, body, outcome string
	}{
		{"verified", "200 OK", "Content-Length: 3\r\nETag: \"next\"\r\n", "new", "changed"},
		{"chunked", "200 OK", "Transfer-Encoding: chunked\r\n", "3\r\nnew\r\n0\r\n\r\n", "changed"},
		{"truncated", "200 OK", "Content-Length: 4\r\n", "new", "retry"},
		{"oversize", "200 OK", "Content-Length: 8388609\r\n", "new", "retry"},
		{"partial", "200 OK", "Content-Range: bytes 0-2/9\r\n", "new", "retry"},
		{"compressed", "200 OK", "Content-Encoding: gzip\r\n", "new", "retry"},
		{"error page", "200 OK", "Content-Type: text/html\r\n", "new", "retry"},
		{"redirect", "302 Found", "", "new", "retry"},
		{"duplicate tag", "200 OK", "ETag: \"new\"\r\netag: \"old\"\r\n", "new", "retry"},
		{"valid cache", "304 Not Modified", "Content-Length: 3\r\n", "", "reused"},
		{"wrong length", "304 Not Modified", "Content-Length: 4\r\n", "", "retry"},
		{"duplicate modified", "304 Not Modified", "Last-Modified: \r\nLast-Modified: \r\n", "", "retry"},
		{"delay", "429 Too Many Requests", "Retry-After: 120\r\n", "", "retry"},
		{"duplicate delay", "503 Unavailable", "Retry-After: 120\r\nRetry-After: 600\r\n", "", "suspended"},
		{"ambiguous date", "429 Too Many Requests", "Retry-After: " + acquisitionDate(acquisitionNow+120) + "\r\nDate: " + acquisitionDate(acquisitionNow) + "\r\nDate: " + acquisitionDate(acquisitionNow-60) + "\r\n", "", "suspended"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ledger, owner := leaseFixture()
			before := ledger.caches[owner.Source].clone()
			calls := 0
			fetch := func(ctx context.Context, s FeedSource, conditions Conditions) (FetchResponse, VerifiedFeed) {
				calls++
				raw := "HTTP/1.1 " + tc.status + "\r\n" + tc.headers + "\r\n" + tc.body
				resp, err := http.ReadResponse(bufio.NewReader(strings.NewReader(raw)), nil)
				if err != nil {
					t.Fatal(err)
				}
				out := ReadAcquisitionResponse(ctx, s, resp)
				if out.Failed && len(out.Bytes) != 0 {
					t.Fatal("failed response exposed bytes")
				}
				return out, VerifiedFeed{Source: s, SHA256: fingerprint([]byte("new")), ObservedAt: acquisitionNow, ExpiresAt: acquisitionNow + 600}
			}
			got, err := AcquireOnce(t.Context(), ledger, owner, fixedClock, fetch)
			after := ledger.caches[owner.Source]
			if err != nil || got != tc.outcome || calls != 1 {
				t.Fatal("wrong acquisition result", got, err)
			}
			if got == "changed" {
				if string(after.Bytes) != "new" {
					t.Fatal("lost verified body")
				}
				return
			}
			if strings.HasPrefix(tc.status, "304") && got == "retry" {
				before.ETag, before.LastModified = "", ""
			}
			if !before.same(after) {
				t.Fatal("replaced existing observation")
			}
			if tc.name == "delay" && ledger.checkpoint.Gate.RetryAt != acquisitionNow+120 {
				t.Fatal("lost server delay")
			}
			if got == "retry" || got == "suspended" {
				if _, err := AcquireOnce(t.Context(), ledger, owner, fixedClock, fetch); err == nil || calls != 1 {
					t.Fatal("cooldown released another request")
				}
			}
		})
	}
}

func TestFeedAcquireResponseRetainsUncertainRetryOnRecovery(t *testing.T) {
	for _, raw := range []string{
		"HTTP/1.1 503 Unavailable\r\nRetry-After: 120\r\nDate: \r\n\r\n",
		"HTTP/1.1 429 Rate Limited\r\nTransfer-Encoding: chunked\r\nTrailer: Retry-After\r\n\r\n0\r\nRetry-After: 600\r\n\r\n",
	} {
		l, _, record, next := interruptedAttempt(t)
		before := l.caches[next.Source].clone()
		resp, err := http.ReadResponse(bufio.NewReader(strings.NewReader(raw)), nil)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		out := ReadAcquisitionResponse(ctx, next.Source, resp)
		if !out.RetryUncertain || !out.Failed {
			t.Fatal("cancelled response lost ambiguous retry metadata")
		}
		record.Status, record.Date, record.RetryAfter, record.RetryUncertain = out.Status, out.Date, out.RetryAfter, out.RetryUncertain
		if err := RecoverInterruptedAcquisition(t.Context(), l, record, next, fixedClock); err != nil ||
			!l.checkpoint.Gate.Suspended || l.checkpoint.Gate.RetryAt != 0 || !before.same(l.caches[next.Source]) {
			t.Fatal("successor lost suspension or cached bytes", err)
		}
	}
}
