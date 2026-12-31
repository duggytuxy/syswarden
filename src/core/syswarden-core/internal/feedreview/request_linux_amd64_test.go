package feedreview

import (
	"context"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestAcquisitionRequestBindsPublicObjectAndCurrentCache(t *testing.T) {
	const endpoint = "https://feed.example.org/lists/v5.txt"
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	a, source := acquisitionFixture()
	pin := ReviewedEndpoint{source, fingerprint([]byte(endpoint))}
	for _, validators := range []string{"both", "date", "tag", "empty", "expired"} {
		candidate := a
		if validators == "tag" {
			candidate.Cache.LastModified = ""
		}
		if validators == "date" {
			candidate.Cache.ETag = ""
		}
		if validators == "empty" {
			candidate.Cache = FeedCache{}
		}
		now := acquisitionNow
		if validators == "expired" {
			now = a.Cache.Proof.ExpiresAt
		}
		plan := acquisitionPlan(t, candidate, source, now)
		r, err := plan.Request(ctx, pin, endpoint, now)
		want := http.Header{"Accept-Encoding": {"identity"}}
		if validators == "both" || validators == "tag" {
			want.Set("If-None-Match", a.Cache.ETag)
		}
		if validators == "both" || validators == "date" {
			want.Set("If-Modified-Since", a.Cache.LastModified)
		}
		if err != nil || r.Context() != ctx || r.Method != http.MethodGet || r.URL.String() != endpoint || r.Body != nil || !reflect.DeepEqual(r.Header, want) {
			t.Fatal(validators, err)
		}
	}
	plan := acquisitionPlan(t, a, source, acquisitionNow)
	reject := func(c context.Context, p FetchAttempt, binding ReviewedEndpoint, raw string, now int64) {
		t.Helper()
		if r, err := p.Request(c, binding, raw, now); err != ErrUnavailable || r != nil {
			t.Fatal("unreviewed request")
		}
	}
	reject(ctx, FetchAttempt{}, pin, endpoint, acquisitionNow)
	reject(t.Context(), plan, pin, endpoint, acquisitionNow)
	reject(ctx, plan, pin, endpoint, acquisitionNow-1)
	reject(ctx, plan, pin, endpoint, a.Cache.Proof.ExpiresAt)
	reject(ctx, plan, pin, endpoint+"x", acquisitionNow)
	other := pin
	other.Source.RepresentationSHA256 = reviewRef("other").SHA256
	reject(ctx, plan, other, endpoint, acquisitionNow)
	for _, raw := range []string{"http://feed.example.org/list", "https://user@feed.example.org/list", "https://feed.example.org:443/list", "https://192.0.2.1/list", "https://feed..example.org/data", "https://feed.example.org", "https://-feed.example.org/data", endpoint + "?", endpoint + "#x", endpoint + "/../other", endpoint + "//other", endpoint + "%41", endpoint + strings.Repeat("x", 2048)} {
		reject(ctx, plan, ReviewedEndpoint{source, fingerprint([]byte(raw))}, raw, acquisitionNow)
	}
	stopped, stop := context.WithCancel(ctx)
	stop()
	reject(stopped, plan, pin, endpoint, acquisitionNow)
	a.Cache.Bytes[0] ^= 1
	reject(ctx, plan, pin, endpoint, acquisitionNow)
}
