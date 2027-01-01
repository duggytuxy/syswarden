package feedreview

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type exchangeFunc func(*http.Request) (*http.Response, error)

func (f exchangeFunc) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func TestReviewedExchangeFencesConditionalRequestsAndRateLimits(t *testing.T) {
	const endpoint = "https://feed.example.org/lists/v5.txt"
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	c := publicationFixture(t, 1)
	s := c.sources[0]
	key := s.Lease.Source
	p := NetworkAcquisitionPolicy{Source: key, Family: s.Family, Entries: FeedEntryRange{2, 2}, MaxAddresses: "257"}
	now := c.manifest.ObservedAt + 2
	clock := func() int64 { return now }
	calls, checks := 0, 0
	x := ReviewedExchange{Binding: ReviewedEndpoint{key, fingerprint([]byte(endpoint))}, Endpoint: endpoint}
	x.Transport = exchangeFunc(func(req *http.Request) (*http.Response, error) {
		calls++
		if req.Context() != ctx || req.URL.String() != endpoint || req.Method != "GET" || req.Header.Get("Accept-Encoding") != "identity" || c.ledger.checkpoint.Pending != key {
			t.Fatal("request escaped the reservation")
		}
		h := make(http.Header)
		code, body := http.StatusOK, ""
		if calls == 1 {
			if req.Header.Get("If-None-Match") != "" {
				t.Fatal("borrowed validator")
			}
			h.Set("ETag", `"version"`)
			body = string(c.packet.Parts[0])
		} else {
			if req.Header.Get("If-None-Match") != `"version"` {
				t.Fatal("lost cache condition")
			}
			code = http.StatusNotModified
			if calls > 2 {
				code = http.StatusTooManyRequests
				h.Set("Retry-After", "120")
			}
		}
		return &http.Response{Request: req, StatusCode: code, Header: h, ContentLength: int64(len(body)), Body: io.NopCloser(strings.NewReader(body))}, nil
	})
	x.Verify = func(_ context.Context, source FeedSource, body []byte) (VerifiedFeed, error) {
		checks++
		if string(body) != string(c.packet.Parts[0]) || source != key {
			t.Fatal("wrong verification input")
		}
		body[0] ^= 1
		return VerifiedFeed{Source: source, SHA256: c.manifest.Parts[0].SHA256, ObservedAt: c.manifest.ObservedAt, ExpiresAt: c.manifest.ExpiresAt}, nil
	}
	for _, bad := range []ReviewedExchange{{}, {Binding: x.Binding, Endpoint: endpoint + "x", Transport: x.Transport, Verify: x.Verify}} {
		if _, _, err := bad.AcquireForReview(ctx, c.ledger, s, p, clock); err == nil {
			t.Fatal("unreviewed endpoint")
		}
	}
	if _, _, err := x.AcquireForReview(t.Context(), c.ledger, s, p, clock); err == nil || calls != 0 || c.ledger.writes != 0 {
		t.Fatal("unbounded attempt")
	}
	for _, want := range []string{"changed", "reused", "retry"} {
		outcome, part, err := x.AcquireForReview(ctx, c.ledger, s, p, clock)
		if err != nil || outcome != want || (part != (AcquiredPart{})) != (want == "changed") {
			t.Fatal(outcome, err)
		}
	}
	if _, _, err := x.AcquireForReview(ctx, c.ledger, s, p, clock); !errors.Is(err, ErrCoolingDown) || calls != 3 || checks != 1 || c.ledger.checkpoint.Gate.RetryAt < now+120 {
		t.Fatal("cooldown bypass", calls, checks, err)
	}
}

func TestReviewedExchangeRefusesRedirectAndUnverifiedBody(t *testing.T) {
	for _, mode := range []string{"redirect", "request", "transport", "verification"} {
		t.Run(mode, func(t *testing.T) {
			c := publicationFixture(t, 1)
			s := c.sources[0]
			key := s.Lease.Source
			p := NetworkAcquisitionPolicy{Source: key, Family: s.Family, Entries: FeedEntryRange{2, 2}, MaxAddresses: "257"}
			ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
			defer cancel()
			const endpoint = "https://feed.example.org/lists/v5.txt"
			calls, checks := 0, 0
			x := ReviewedExchange{Endpoint: endpoint, Binding: ReviewedEndpoint{key, fingerprint([]byte(endpoint))}}
			x.Transport = exchangeFunc(func(req *http.Request) (*http.Response, error) {
				calls++
				r := &http.Response{Request: req, StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(string(c.packet.Parts[0]))), ContentLength: -1}
				switch mode {
				case "redirect":
					r.StatusCode = 302
					r.Header.Set("Location", endpoint+"2")
				case "request":
					r.Request = nil
				case "transport":
					r.StatusCode = 503
					r.Header.Set("Retry-After", "180")
					return r, io.ErrUnexpectedEOF
				}
				return r, nil
			})
			x.Verify = func(context.Context, FeedSource, []byte) (VerifiedFeed, error) {
				checks++
				return VerifiedFeed{}, ErrUnavailable
			}
			outcome, part, err := x.AcquireForReview(ctx, c.ledger, s, p, func() int64 { return c.manifest.ObservedAt + 2 })
			want := "retry"
			if mode == "transport" {
				want = "suspended"
			}
			if err != nil || outcome != want || part != (AcquiredPart{}) || calls != 1 || (checks == 1) != (mode == "verification") || len(c.ledger.caches[key].Bytes) != 0 {
				t.Fatal(outcome, calls, checks, err)
			}
		})
	}
}

func TestReviewedExchangeChecksOneTLSOriginAcrossRetries(t *testing.T) {
	const endpoint = "https://feed.example.com/list"
	c := publicationFixture(t, 1)
	scope := c.sources[0]
	key := scope.Lease.Source
	p := NetworkAcquisitionPolicy{Source: key, Family: scope.Family, Entries: FeedEntryRange{2, 2}, MaxAddresses: "257"}
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != "feed.example.com" || r.Method != "GET" || r.URL.RequestURI() != "/list" || r.Header.Get("Accept-Encoding") != "identity" {
			t.Error("wrong wire request")
		}
		n := calls.Add(1)
		if n > 1 && r.Header.Get("If-None-Match") != "\"edition\"" {
			t.Error("missing condition")
		}
		switch n {
		case 1:
			w.Header().Set("Content-Type", "text/plain")
			w.Header().Set("ETag", "\"edition\"")
			if _, err := w.Write(c.packet.Parts[0]); err != nil {
				t.Error(err)
			}
		case 2:
			w.WriteHeader(http.StatusNotModified)
		case 3:
			w.Header().Set("Retry-After", "120")
			w.WriteHeader(http.StatusTooManyRequests)
		default:
			t.Error("unplanned request")
		}
	}))
	defer server.Close()
	tr := server.Client().Transport.(*http.Transport).Clone()
	tr.Proxy = nil
	tr.DisableKeepAlives = true
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if addr != "feed.example.com:443" {
			return nil, ErrUnavailable
		}
		var d net.Dialer
		return d.DialContext(ctx, network, server.Listener.Addr().String())
	}
	defer tr.CloseIdleConnections()
	x := ReviewedExchange{Binding: ReviewedEndpoint{key, fingerprint([]byte(endpoint))}, Endpoint: endpoint, Transport: tr}
	x.Verify = func(_ context.Context, s FeedSource, b []byte) (VerifiedFeed, error) {
		if fingerprint(b) != c.manifest.Parts[0].SHA256 {
			return VerifiedFeed{}, ErrUnavailable
		}
		return VerifiedFeed{Source: s, SHA256: c.manifest.Parts[0].SHA256, ObservedAt: c.manifest.ObservedAt, ExpiresAt: c.manifest.ExpiresAt}, nil
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	now := func() int64 { return c.manifest.ObservedAt + 2 }
	for _, expected := range []string{"changed", "reused", "retry"} {
		if status, _, err := x.AcquireForReview(ctx, c.ledger, scope, p, now); err != nil || status != expected {
			t.Fatal(status, err)
		}
	}
	if _, _, err := x.AcquireForReview(ctx, c.ledger, scope, p, now); err != ErrCoolingDown || calls.Load() != 3 {
		t.Fatal("retried while cooling down", calls.Load(), err)
	}
}
