package network

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"testing"
	"time"
)

const (
	sidecarTestFeed   = "https://feed.example/lists/deny-v4.txt"
	sidecarTestURL    = "https://checks.example/digest?key=private-value"
	sidecarTestDigest = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
)

func sidecarTestResponse(record string) *http.Response {
	return &http.Response{
		StatusCode:    http.StatusOK,
		Header:        http.Header{"Content-Type": {"text/plain; charset=utf-8"}},
		ContentLength: int64(len(record)),
		Body:          io.NopCloser(strings.NewReader(record)),
	}
}

func TestSidecarRejectsAmbiguousEndpointsBeforeTransport(t *testing.T) {
	const retired = "https://raw.githubusercontent.com/duggytuxy/Data-Shield_IPv4_Blocklist/main/prod_critical_data-shield_ipv4_blocklist.txt"
	client := &http.Client{Transport: feedRoundTripFunc(func(*http.Request) (*http.Response, error) {
		t.Fatal("invalid sidecar settings reached transport")
		return nil, errors.New("unexpected request")
	})}
	for _, tc := range []struct{ feed, setting string }{
		{sidecarTestFeed, ""},
		{sidecarTestFeed, "AUTO"},
		{sidecarTestFeed + "?key=private-value", "auto"},
		{sidecarTestFeed + "?", "auto"},
		{"https://feed.example", "auto"},
		{"https://feed.example/dir/", "auto"},
		{"https://feed.example/a%2Fb", "auto"},
		{"https://feed.example/../list", "auto"},
		{"https://private-value@feed.example/list", sidecarTestURL},
		{sidecarTestFeed, "https://user:private-value@checks.example/hash"},
		{sidecarTestFeed, "https://checks.example/%xx-private-value"},
		{sidecarTestFeed, "https://checks.example/hash#private-value"},
		{sidecarTestFeed, "http://checks.example/hash"},
		{sidecarTestFeed, sidecarTestFeed},
		{retired, "auto"},
		{sidecarTestFeed, retired},
	} {
		got, err := fetchSidecarDigest(t.Context(), client, tc.feed, tc.setting)
		if got != "" || err == nil || strings.Contains(err.Error(), "private-value") {
			t.Errorf("unsafe endpoint accepted or disclosed: %q, %v", got, err)
		}
	}
}

func TestSidecarAcceptsExactlyOneDigestForFeedBasename(t *testing.T) {
	upper := strings.ToUpper(sidecarTestDigest)
	for _, record := range []string{
		upper, upper + "\n", upper + "\r\n",
		upper + "  deny-v4.txt\n", upper + " *deny-v4.txt\r\n",
	} {
		got, err := parseSidecarDigest([]byte(record), sidecarTestFeed+"?key=private-value")
		if err != nil || got != sidecarTestDigest {
			t.Errorf("valid sidecar rejected: %q, %v", got, err)
		}
	}
	for _, record := range []string{
		"", "\n", " " + upper, upper + " ", upper + "\r", upper + "\n\n",
		upper[:63], upper + "0", "z" + upper[1:], "sha256:" + upper,
		upper + "\n" + upper, upper + "\n" + strings.Repeat("a", 64),
		upper + "  deny-v4.txt\n" + upper, upper + " # comment", upper + "\x00",
		upper + "  deny-v6.txt", upper + "  DENY-v4.txt", upper + "  ./deny-v4.txt",
		upper + "  ../deny-v4.txt", upper + "  lists/deny-v4.txt", upper + "  deny-v4.txt ",
		upper + " deny-v4.txt", upper + "\tdeny-v4.txt", upper + "  *deny-v4.txt",
	} {
		if got, err := parseSidecarDigest([]byte(record), sidecarTestFeed); err == nil || got != "" {
			t.Errorf("accepted invalid sidecar record %q", record)
		}
	}
	for _, name := range []string{"", ".", "..", "-option", "two words", "a\\b"} {
		if _, err := parseSidecarDigest([]byte(upper+"  "+name), "https://feed.example/"+name); err == nil {
			t.Errorf("accepted unsafe feed basename %q", name)
		}
	}
}

func TestSidecarIsolatesSignedURLsAndCookies(t *testing.T) {
	for _, tc := range []struct{ feed, setting, want string }{
		{sidecarTestFeed, "auto", sidecarTestFeed + ".sha256"},
		{sidecarTestFeed + "?token=feed-only", sidecarTestURL, sidecarTestURL},
	} {
		endpoint, err := url.Parse(tc.want)
		if err != nil {
			t.Fatal(err)
		}
		jar, err := cookiejar.New(nil)
		if err != nil {
			t.Fatal(err)
		}
		jar.SetCookies(endpoint, []*http.Cookie{{Name: "session", Value: "feed-only", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode}})
		calls := 0
		client := &http.Client{Jar: jar, Transport: feedRoundTripFunc(func(req *http.Request) (*http.Response, error) {
			calls++
			if req.Method != http.MethodGet || req.URL.String() != tc.want {
				t.Fatal("sidecar request did not use the exact expected endpoint")
			}
			for _, name := range []string{"Authorization", "Proxy-Authorization", "Cookie", "Referer"} {
				if req.Header.Get(name) != "" {
					t.Errorf("unexpected sidecar header %s", name)
				}
			}
			resp := sidecarTestResponse(sidecarTestDigest + " *deny-v4.txt\n")
			resp.Header.Set("Set-Cookie", "session=changed")
			return resp, nil
		})}
		got, err := fetchSidecarDigest(t.Context(), client, tc.feed, tc.setting)
		if err != nil || got != sidecarTestDigest || calls != 1 {
			t.Fatalf("sidecar result = %q, %v, requests = %d", got, err, calls)
		}
		cookies := jar.Cookies(endpoint)
		if client.Jar != jar || len(cookies) != 1 || cookies[0].Value != "feed-only" {
			t.Error("sidecar request changed the caller's cookie jar")
		}
	}
}

func TestSidecarRejectsBadResponsesWithoutRetryOrDisclosure(t *testing.T) {
	for _, kind := range []string{"redirect", "status", "media", "declared", "streamed", "transport", "body"} {
		t.Run(kind, func(t *testing.T) {
			calls := 0
			stream := strings.NewReader(strings.Repeat("a", 8192))
			client := &http.Client{Transport: feedRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				calls++
				resp := sidecarTestResponse(sidecarTestDigest)
				switch kind {
				case "redirect":
					resp.StatusCode = http.StatusFound
					resp.Header.Set("Location", "https://other.example/private-value")
				case "status":
					resp.StatusCode = http.StatusServiceUnavailable
				case "media":
					resp.Header.Set("Content-Type", "text/html")
				case "declared":
					resp.ContentLength = 4097
				case "streamed":
					resp.ContentLength = -1
					resp.Body = io.NopCloser(stream)
				case "transport":
					return nil, errors.New(req.URL.String())
				case "body":
					resp.Body = io.NopCloser(io.MultiReader(resp.Body, sidecarErrorReader{}))
				}
				return resp, nil
			})}
			got, err := fetchSidecarDigest(t.Context(), client, sidecarTestFeed, sidecarTestURL)
			if err == nil || got != "" || calls != 1 || strings.Contains(err.Error(), "private-value") {
				t.Fatalf("unexpected result: %q, %v, requests = %d", got, err, calls)
			}
			if kind == "redirect" && !errors.Is(err, errFeedRedirect) {
				t.Fatalf("redirect error = %v", err)
			}
			if kind == "streamed" && stream.Len() != 8192-4097 {
				t.Fatalf("unexpected read beyond the 4 KiB limit and one sentinel byte: %d bytes left", stream.Len())
			}
		})
	}
}

type sidecarErrorReader struct{}

func (sidecarErrorReader) Read([]byte) (int, error) {
	return 0, errors.New("private-value")
}

func TestSidecarRespectsCancellationAndClientTimeout(t *testing.T) {
	calls := 0
	client := &http.Client{Timeout: 25 * time.Millisecond, Transport: feedRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		calls++
		<-req.Context().Done()
		return nil, req.Context().Err()
	})}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := fetchSidecarDigest(ctx, client, sidecarTestFeed, "auto"); !errors.Is(err, context.Canceled) || calls != 0 {
		t.Fatalf("canceled request: %v, calls = %d", err, calls)
	}
	ctx, cancel = context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	if _, err := fetchSidecarDigest(ctx, client, sidecarTestFeed, "auto"); !errors.Is(err, context.DeadlineExceeded) || calls != 1 || ctx.Err() != nil {
		t.Fatalf("client timeout: %v, calls = %d", err, calls)
	}
}

func TestSidecarRefusesFeedClientCertificate(t *testing.T) {
	client := &http.Client{Transport: &http.Transport{
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{{}}},
		DialContext: func(context.Context, string, string) (net.Conn, error) {
			t.Error("sidecar attempted to dial with feed client credentials")
			return nil, errors.New("unexpected dial")
		},
	}}
	if _, err := fetchSidecarDigest(t.Context(), client, sidecarTestFeed, sidecarTestURL); err == nil {
		t.Fatal("sidecar accepted client credentials")
	}
}
