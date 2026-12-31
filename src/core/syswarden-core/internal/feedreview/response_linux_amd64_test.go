package feedreview

import (
	"bufio"
	"context"
	"encoding/json"
	"net/http"
	"net/netip"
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

func TestFeedAcquireValidatesReceivedAndReusedNetworks(t *testing.T) {
	for _, tc := range []struct {
		name, family, body, limit string
		valid                     bool
	}{
		{"IPv4", "ipv4", "1.1.1.1\n8.8.8.0/24\n", "257", true},
		{"IPv6", "ipv6", "2400:1::/64\n2400:2::1\n", "18446744073709551617", true},
		{"IPv4 expansion", "ipv4", "1.1.1.1\n8.8.8.0/24\n", "256", false},
		{"IPv6 expansion", "ipv6", "2400:1::/64\n2400:2::1\n", "18446744073709551616", false},
		{"overlap", "ipv4", "8.8.8.0/24\n8.8.8.1\n", "257", false},
		{"mixed", "ipv6", "1.1.1.1\n2400:1::1\n", "2", false},
		{"unsafe", "ipv4", "1.1.1.1\n10.0.0.1\n", "2", false},
		{"truncated", "ipv4", "1.1.1.1\n8.8.8.8", "2", false},
		{"excess", "ipv4", "1.1.1.1\n8.8.8.8\n9.9.9.9\n", "3", false},
	} {
		for _, status := range []string{"200 OK", "304 Not Modified"} {
			t.Run(tc.name+"/"+status, func(t *testing.T) {
				l, owner := leaseFixture()
				policy := NetworkAcquisitionPolicy{Source: owner.Source, Family: tc.family, Entries: FeedEntryRange{2, 2}, MaxAddresses: tc.limit}
				original := l.caches[owner.Source].clone()
				body, want := tc.body, "changed"
				if status == "304 Not Modified" {
					body, want = "", "reused"
					original.Bytes = []byte(tc.body)
					original.Proof.SHA256 = fingerprint(original.Bytes)
					l.caches[owner.Source] = original.clone()
				}
				calls := 0
				fetch := func(ctx context.Context, s FeedSource, c Conditions) (FetchResponse, VerifiedFeed) {
					calls++
					if c.IfNoneMatch != original.ETag {
						t.Fatal("missing reserved validator")
					}
					raw := "HTTP/1.1 " + status + "\r\n\r\n" + body
					resp, err := http.ReadResponse(bufio.NewReader(strings.NewReader(raw)), nil)
					if err != nil {
						t.Fatal(err)
					}
					// Even an exact digest cannot approve unsafe network entries.
					return ReadAcquisitionResponse(ctx, s, resp), VerifiedFeed{s, fingerprint([]byte(tc.body)), acquisitionNow, acquisitionNow + 600}
				}
				got, err := policy.AcquireOnce(t.Context(), l, owner, fixedClock, fetch)
				after := l.caches[owner.Source]
				if err != nil || calls != 1 {
					t.Fatal("attempt count or ledger error", calls, err)
				}
				if tc.valid {
					if got != want || string(after.Bytes) != tc.body || want == "reused" && !after.same(original) {
						t.Fatal("valid network response lost data or renewed cached evidence", got)
					}
					return
				}
				if want == "reused" {
					original.ETag, original.LastModified = "", ""
				}
				if got != "retry" || !after.same(original) {
					t.Fatal("invalid feed replaced the saved cache", got)
				}
				if _, err := policy.AcquireOnce(t.Context(), l, owner, fixedClock, fetch); err != ErrCoolingDown || calls != 1 {
					t.Fatal("invalid network response permitted an immediate retry")
				}
			})
		}
	}
	l, owner := leaseFixture()
	bad := owner.Source
	bad.RepresentationSHA256 = reviewRef("other").SHA256
	for _, p := range []NetworkAcquisitionPolicy{
		{Source: bad, Family: "ipv4", Entries: FeedEntryRange{1, 1}, MaxAddresses: "1"},
		{Source: owner.Source, Family: "any", Entries: FeedEntryRange{1, 1}, MaxAddresses: "1"},
		{Source: owner.Source, Family: "ipv4", Entries: FeedEntryRange{}, MaxAddresses: "1"},
		{Source: owner.Source, Family: "ipv6", Entries: FeedEntryRange{1, 1}, MaxAddresses: ""},
		{Source: owner.Source, Family: "ipv4", Entries: FeedEntryRange{2, 2}, MaxAddresses: "1"},
	} {
		if _, err := p.AcquireOnce(t.Context(), l, owner, fixedClock, func(context.Context, FeedSource, Conditions) (FetchResponse, VerifiedFeed) {
			t.Fatal("invalid policy issued a request")
			return FetchResponse{}, VerifiedFeed{}
		}); err != ErrUnavailable || l.writes != 0 {
			t.Fatal("invalid policy altered the reservation")
		}
	}
}

func TestFeedAcquirePreservesPublisherExclusions(t *testing.T) {
	for _, tc := range []struct {
		family, body, protected string
		conflict                bool
	}{
		{"ipv4", "8.8.8.0/24\n", "8.8.8.1/32", true},
		{"ipv4", "8.8.8.8\n", "8.8.8.0/24", true},
		{"ipv6", "2400:1::/64\n", "2400:1::1/128", true},
		{"ipv6", "2400:1::1\n", "2400:1::/64", true},
		{"ipv4", "8.8.8.0/24\n", "8.8.9.0/24", false},
		{"ipv6", "2400:1::/64\n", "2400:2::/64", false},
	} {
		for _, status := range []int{http.StatusOK, http.StatusNotModified} {
			l, lease := leaseFixture()
			s := lease.Source
			local := []netip.Prefix{netip.MustParsePrefix("0.0.0.0/32"), netip.MustParsePrefix(tc.protected)}
			pin, err := ProtectedNetworksSHA256(local)
			if err != nil {
				t.Fatal(err)
			}
			p := NetworkAcquisitionPolicy{Source: s, Family: tc.family, Entries: FeedEntryRange{1, 1},
				MaxAddresses: "256", ProtectedSHA256: pin, Protected: local}
			if tc.family == "ipv6" {
				p.MaxAddresses = "18446744073709551616"
			}
			// A stored policy must retain the pin, but resolving the
			// private network list is a separate local operation.
			raw, err := json.Marshal(p)
			var stored NetworkAcquisitionPolicy
			if err != nil || json.Unmarshal(raw, &stored) != nil || stored.ProtectedSHA256 != pin ||
				stored.Protected != nil || strings.Contains(string(raw), tc.protected) {
				t.Fatal("stored policy dropped a pin or disclosed local networks")
			}
			before := l.caches[s].clone()
			body, want := []byte(tc.body), "changed"
			if status == http.StatusNotModified {
				before.Bytes, before.Proof.SHA256 = body, fingerprint(body)
				l.caches[s] = before.clone()
				body, want = nil, "reused"
			}
			calls := 0
			fetch := func(context.Context, FeedSource, Conditions) (FetchResponse, VerifiedFeed) {
				calls++
				// The transport cannot replace the pinned list used for this attempt.
				local[1] = netip.MustParsePrefix("192.0.2.1/32")
				return FetchResponse{Source: s, Status: status, Bytes: body},
					VerifiedFeed{s, fingerprint(body), acquisitionNow, acquisitionNow + 600}
			}
			got, err := p.AcquireOnce(t.Context(), l, lease, fixedClock, fetch)
			if err != nil || calls != 1 {
				t.Fatal("unexpected transport count or acquisition error", err)
			}
			if tc.conflict {
				if status == http.StatusNotModified {
					before.ETag, before.LastModified = "", ""
				}
				if got != "retry" || !l.caches[s].same(before) || l.checkpoint.Gate.RetryAt <= acquisitionNow {
					t.Fatal("local intersection changed trusted bytes or avoided backoff")
				}
			} else if got != want || string(l.caches[s].Bytes) != tc.body {
				t.Fatal("disjoint feed rejected", got)
			}
			writes := l.writes
			unpinned := p
			unpinned.ProtectedSHA256 = ""
			for _, bad := range []NetworkAcquisitionPolicy{p, stored, unpinned} {
				if _, err := bad.AcquireOnce(t.Context(), l, lease, fixedClock, fetch); err != ErrUnavailable || calls != 1 || l.writes != writes {
					t.Fatal("invalid exclusion binding reached reservation or transport")
				}
			}
		}
	}
}

func TestFeedAcquireBoundsCanonicalEntryChanges(t *testing.T) {
	const (
		old4 = "1.1.1.1\n8.8.8.8\n"
		new4 = "1.1.1.1\n9.9.9.9\n"
		old6 = "2400:1::/64\n"
		new6 = "2400:1::/65\n"
	)
	for _, tc := range []struct {
		name, prior, body, want string
		limit                   int
	}{
		{"initial additions", "", old4, "review_required", 1},
		{"initial at limit", "", old4, "changed", 2},
		{"equal totals", old4, new4, "review_required", 1},
		{"equal totals at limit", old4, new4, "changed", 2},
		{"numeric order", "8.8.8.8\n11.1.1.1\n", "11.1.1.1\n", "changed", 1},
		{"expired baseline", old4, new4, "review_required", 1},
		{"tail removal", old4 + "9.9.9.9\n", "1.1.1.1\n", "review_required", 1},
		{"prefix width", old6, new6, "review_required", 1},
		{"prefix at limit", old6, new6, "changed", 2},
		{"IPv6 replacement", old6, "2400:2::/64\n", "review_required", 1},
		{"same bytes", old4, old4, "unchanged", 1},
		{"conditional", old4, "", "reused", 1},
		{"invalid proof", old4, new4, "retry", 1},
		{"last retry", old4, new4, "suspended", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l, lease := leaseFixture()
			s := lease.Source
			policy := NetworkAcquisitionPolicy{Source: s, Family: "ipv4", Entries: FeedEntryRange{1, 3}, MaxAddresses: "256", MaxEntryChanges: tc.limit}
			if tc.prior == old6 {
				policy.Family, policy.MaxAddresses = "ipv6", "18446744073709551616"
			}
			before := l.caches[s].clone()
			before.Bytes = []byte(tc.prior)
			before.Proof.SHA256 = fingerprint(before.Bytes)
			if tc.prior == "" {
				before = FeedCache{}
			}
			if tc.name == "expired baseline" {
				before.Proof.ExpiresAt = acquisitionNow
			}
			if tc.name == "last retry" {
				l.checkpoint.Gate.Failures, l.checkpoint.Gate.RetryAt = acquisitionMaxFailures-1, acquisitionNow
			}
			l.caches[s] = before.clone()
			calls := 0
			fetch := func(_ context.Context, source FeedSource, conditions Conditions) (FetchResponse, VerifiedFeed) {
				calls++
				if (conditions == (Conditions{})) != (tc.prior == "" || tc.name == "expired baseline") {
					t.Fatal("conditions did not reflect the original observation")
				}
				if tc.body == "" {
					return FetchResponse{Source: source, Status: http.StatusNotModified}, VerifiedFeed{}
				}
				body := []byte(tc.body)
				proof := VerifiedFeed{source, fingerprint(body), acquisitionNow, acquisitionNow + 900}
				if tc.name == "invalid proof" {
					proof.SHA256 = before.Proof.SHA256
				}
				return FetchResponse{Source: source, Status: http.StatusOK, Bytes: body, ETag: `"next"`}, proof
			}
			got, err := policy.AcquireOnce(t.Context(), l, lease, fixedClock, fetch)
			after := l.caches[s]
			if err != nil || calls != 1 || got != tc.want || !l.checkpoint.quiescent() {
				t.Fatal("unexpected acquisition", got, calls, err)
			}
			switch got {
			case "changed":
				if string(after.Bytes) != tc.body || after.Proof.ObservedAt != acquisitionNow {
					t.Fatal("lost verified changes")
				}
			case "reused", "unchanged":
				if after.Proof != before.Proof || string(after.Bytes) != tc.prior {
					t.Fatal("renewed an unchanged observation")
				}
			default:
				gate := l.checkpoint.Gate
				if !after.same(before) || gate.RetryAt <= acquisitionNow || gate.Suspended != (got == "suspended") {
					t.Fatal("excess changes replaced the prior cache or lost backoff")
				}
				next := lease
				next.Epoch++
				next.PublisherSHA256 = reviewRef("replacement").SHA256
				if err := HandoffPublisher(t.Context(), l, l.checkpoint, next, fixedClock); err != nil || l.checkpoint.Gate != gate {
					t.Fatal("replacement lost the cooldown", err)
				}
				want := ErrCoolingDown
				if gate.Suspended {
					want = ErrSuspended
				}
				if _, err := policy.AcquireOnce(t.Context(), l, next, fixedClock, fetch); err != want || calls != 1 {
					t.Fatal("replacement issued another request", err)
				}
			}
		})
	}
	for _, fault := range []string{"lost", "corrupt", "malformed", "negative", "excess"} {
		l, lease := leaseFixture()
		s := lease.Source
		policy := NetworkAcquisitionPolicy{Source: s, Family: "ipv4", Entries: FeedEntryRange{1, 2}, MaxAddresses: "2", MaxEntryChanges: 1}
		cache := l.caches[s].clone()
		cache.Bytes, cache.Proof.SHA256 = []byte(old4), fingerprint([]byte(old4))
		switch fault {
		case "lost":
			cache.Bytes = nil
		case "corrupt":
			cache.Bytes = []byte(new4)
		case "malformed":
			cache.Bytes = []byte("9.9.9.9\n1.1.1.1\n")
			cache.Proof.SHA256 = fingerprint(cache.Bytes)
		case "negative":
			policy.MaxEntryChanges = -1
		case "excess":
			policy.MaxEntryChanges = 2*maxFeedNetworks + 1
		}
		l.caches[s] = cache
		_, err := policy.AcquireOnce(t.Context(), l, lease, fixedClock, func(context.Context, FeedSource, Conditions) (FetchResponse, VerifiedFeed) {
			t.Fatal("invalid baseline or policy released a request")
			return FetchResponse{}, VerifiedFeed{}
		})
		if err != ErrUnavailable || l.writes != 0 {
			t.Fatal("invalid baseline or policy altered the reservation", fault)
		}
	}
}

func TestFeedAcquireBoundsChangedAddressesAcrossSplitsAndReplacements(t *testing.T) {
	const (
		whole = "8.8.8.0/24\n"
		split = "8.8.8.0/25\n8.8.8.128/25\n"
		gap   = "8.8.8.0/25\n8.8.8.128/26\n8.8.8.255\n"
		old6  = "2400:1::/64\n"
		new6  = "2400:2::/64\n"
	)
	for _, tc := range []struct {
		name, prior, body, limit, want string
	}{
		{"initial", "", whole, "255", "review_required"},
		{"initial at limit", "", whole, "256", "changed"},
		{"split", whole, split, "0", "changed"},
		{"join", split, whole, "0", "changed"},
		{"entry ceiling still applies", whole, split, "0", "review_required"},
		{"small removal", whole, gap, "62", "review_required"},
		{"small addition", gap, whole, "63", "changed"},
		{"moved host", "8.8.8.8\n", "8.8.8.9\n", "1", "review_required"},
		{"disjoint IPv6", old6, new6, "36893488147419103231", "review_required"},
		{"IPv6 at limit", old6, new6, "36893488147419103232", "changed"},
		{"IPv6 narrower", old6, "2400:1::/65\n", "9223372036854775808", "changed"},
		{"same bytes", whole, whole, "0", "unchanged"},
		{"conditional", whole, "", "0", "reused"},
		{"invalid proof", whole, gap, "0", "retry"},
		{"corrupt baseline", whole, split, "0", ""},
		{"lost baseline", whole, split, "0", ""},
		{"invalid decimal", whole, split, "00", ""},
		{"negative", whole, split, "-1", ""},
		{"outside IPv4", whole, split, "4294967297", ""},
		{"outside IPv6", old6, new6, "340282366920938463463374607431768211457", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ledger, lease := leaseFixture()
			source := lease.Source
			policy := NetworkAcquisitionPolicy{Source: source, Family: "ipv4", Entries: FeedEntryRange{1, 3},
				MaxAddresses: "256", MaxAddressChanges: tc.limit}
			if tc.prior == old6 {
				policy.Family, policy.MaxAddresses = "ipv6", "18446744073709551616"
			}
			if tc.name == "entry ceiling still applies" {
				policy.MaxEntryChanges = 2
			}
			before := ledger.caches[source].clone()
			before.Bytes = []byte(tc.prior)
			before.Proof.SHA256 = fingerprint(before.Bytes)
			switch tc.name {
			case "corrupt baseline":
				before.Bytes[0] ^= 1
			case "lost baseline":
				before.Bytes = nil
			}
			if tc.prior == "" {
				before = FeedCache{}
			}
			ledger.caches[source] = before.clone()
			requests := 0
			fetch := func(_ context.Context, s FeedSource, _ Conditions) (FetchResponse, VerifiedFeed) {
				requests++
				if tc.body == "" {
					return FetchResponse{Source: s, Status: http.StatusNotModified}, VerifiedFeed{}
				}
				body := []byte(tc.body)
				proof := VerifiedFeed{s, fingerprint(body), acquisitionNow, acquisitionNow + 900}
				if tc.name == "invalid proof" {
					proof.SHA256 = before.Proof.SHA256
				}
				return FetchResponse{Source: s, Status: http.StatusOK, Bytes: body}, proof
			}
			got, err := policy.AcquireOnce(t.Context(), ledger, lease, fixedClock, fetch)
			after := ledger.caches[source]
			if tc.want == "" {
				if err != ErrUnavailable || got != "" || ledger.writes != 0 || requests != 0 {
					t.Fatal("invalid review inputs released a request")
				}
				return
			}
			if err != nil || got != tc.want || requests != 1 || !ledger.checkpoint.quiescent() {
				t.Fatal("unexpected address coverage outcome", got, err)
			}
			if got == "changed" {
				if string(after.Bytes) != tc.body || after.Proof.ObservedAt != acquisitionNow {
					t.Fatal("lost verified changes")
				}
			} else if got == "unchanged" {
				if after.Proof != before.Proof || string(after.Bytes) != tc.prior {
					t.Fatal("renewed unchanged bytes")
				}
			} else if !before.same(after) {
				t.Fatal("changed the original cache without an accepted replacement")
			}
			if got == "review_required" {
				if _, err := policy.AcquireOnce(t.Context(), ledger, lease, fixedClock, fetch); err != ErrCoolingDown || requests != 1 {
					t.Fatal("excess changes failed to preserve backoff")
				}
			}
		})
	}
}

func TestFeedAcquireRejectsConflictingStrongETag(t *testing.T) {
	for _, tc := range []struct {
		name, previous, tag, body, outcome string
	}{
		{"changed bytes", `"old"`, `"old"`, "new", "suspended"},
		{"lost bytes", `"old"`, `"old"`, "new", "suspended"},
		{"expired", `"old"`, `"old"`, "new", "suspended"},
		{"same bytes", `"old"`, `"old"`, "old", "unchanged"},
		{"changed tag", `"old"`, `"new"`, "new", "changed"},
		{"weak tag", `W/"old"`, `W/"old"`, "new", "changed"},
		{"invalid proof", `"old"`, `"old"`, "new", "retry"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l, lease := leaseFixture()
			s := lease.Source
			prior := l.caches[s].clone()
			prior.ETag = tc.previous
			if tc.name == "lost bytes" {
				prior.Bytes = nil
			}
			if tc.name == "expired" {
				prior.Proof.ExpiresAt = acquisitionNow
			}
			l.caches[s] = prior.clone()
			calls := 0
			fetch := func(_ context.Context, source FeedSource, _ Conditions) (FetchResponse, VerifiedFeed) {
				calls++
				body := []byte(tc.body)
				proof := VerifiedFeed{source, fingerprint(body), acquisitionNow, acquisitionNow + 900}
				if tc.name == "invalid proof" {
					proof.SHA256 = prior.Proof.SHA256
				}
				return FetchResponse{Source: source, Status: http.StatusOK, ETag: tc.tag, Bytes: body}, proof
			}
			got, err := AcquireOnce(t.Context(), l, lease, fixedClock, fetch)
			if err != nil || got != tc.outcome || calls != 1 || !l.checkpoint.quiescent() {
				t.Fatal("unexpected response decision", got, err)
			}
			if got != "suspended" {
				return
			}
			gate := l.checkpoint.Gate
			if !prior.same(l.caches[s]) || !gate.Suspended || gate.RetryAt != 0 || gate.Failures != 1 {
				t.Fatal("conflicting tag changed the cache or received a retry deadline")
			}
			next := lease
			next.Epoch++
			next.PublisherSHA256 = reviewRef("replacement").SHA256
			if err := HandoffPublisher(t.Context(), l, l.checkpoint, next, fixedClock); err != nil || l.checkpoint.Gate != gate {
				t.Fatal("handoff lost the suspension", err)
			}
			if _, err := AcquireOnce(t.Context(), l, next, fixedClock, fetch); err != ErrSuspended || calls != 1 {
				t.Fatal("successor repeated the conflicting request", err)
			}
		})
	}
}

func TestFeedAcquireRetainsRejectedStrongETag(t *testing.T) {
	const oldTag = `"old"`
	for _, status := range []int{http.StatusPreconditionFailed, http.StatusNotModified} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			l, lease := leaseFixture()
			source := lease.Source
			original := l.caches[source].clone()
			original.ETag = oldTag
			l.caches[source] = original.clone()
			at, requests := acquisitionNow, 0
			clock := func() int64 { return at }
			attempt := func(code int, tag, body, want string) {
				t.Helper()
				calls := requests
				got, err := AcquireOnce(t.Context(), l, lease, clock, func(_ context.Context, s FeedSource, conditions Conditions) (FetchResponse, VerifiedFeed) {
					expected := Conditions{}
					if requests == 0 {
						expected = Conditions{original.ETag, original.LastModified}
					}
					requests++
					if conditions != expected || s != source {
						t.Fatal("sent a rejected condition or changed scope")
					}
					reply := FetchResponse{Source: s, Status: code, ETag: tag, Bytes: []byte(body)}
					return reply, VerifiedFeed{s, fingerprint(reply.Bytes), at, at + 900}
				})
				if err != nil || got != want || requests != calls+1 || !l.checkpoint.quiescent() {
					t.Fatal("unexpected response decision", got, err)
				}
				at = max(at, l.checkpoint.Gate.RetryAt)
			}
			attempt(status, `"disputed"`, "", "retry")
			retained := l.caches[source].clone()
			if retained.ETag != "" || retained.LastModified != "" || retained.Proof != original.Proof ||
				retained.RejectedETagSHA256 != original.strongTagPin(oldTag) || !approvalPin(retained.RejectedETagSHA256) {
				t.Fatal("rejected condition did not leave an isolated comparison pin")
			}
			lease.Epoch++
			lease.PublisherSHA256 = reviewRef("replacement").SHA256
			if err := HandoffPublisher(t.Context(), l, l.checkpoint, lease, clock); err != nil {
				t.Fatal(err)
			}
			attempt(status, `"disputed"`, "", "retry")
			for _, tag := range []string{"", `W/"old"`, oldTag} {
				attempt(http.StatusOK, tag, "old", "unchanged")
				if !retained.same(l.caches[source]) {
					t.Fatal("unchanged body restored a rejected condition")
				}
			}
			attempt(http.StatusOK, oldTag, "new", "suspended")
			if !retained.same(l.caches[source]) || !l.checkpoint.Gate.Suspended || l.checkpoint.Gate.RetryAt != 0 {
				t.Fatal("reused strong tag changed the accepted bytes or permitted retry")
			}
		})
	}
}

func TestFeedAcquireValidatesComparisonPin(t *testing.T) {
	a, s := acquisitionFixture()
	a.Cache.ETag = `"first"`
	p := acquisitionPlan(t, a, s, acquisitionNow)
	rejected, _ := p.Finish(acquisitionNow, FetchResponse{Source: s, Status: 412}, VerifiedFeed{})
	cache := rejected.Cache
	at := rejected.Gate.RetryAt
	for _, edit := range []func(*FeedCache){
		func(c *FeedCache) { c.ETag = `"first"` },
		func(c *FeedCache) { c.LastModified = acquisitionDate(acquisitionNow) },
		func(c *FeedCache) { c.RejectedETagSHA256 = "invalid" },
		func(c *FeedCache) { c.RejectedETagSHA256 = strings.Repeat("0", 64) },
		func(c *FeedCache) { *c = FeedCache{RejectedETagSHA256: c.RejectedETagSHA256} },
		func(c *FeedCache) { c.Proof.Source.RepresentationSHA256 = reviewRef("other").SHA256 },
	} {
		x := rejected
		edit(&x.Cache)
		if _, err := x.Plan(s, at); err != ErrUnavailable {
			t.Fatal("accepted incomplete or conflicting comparison evidence")
		}
	}
	reserved := acquisitionPlan(t, rejected, s, at)
	for _, replacement := range []string{"", reviewRef("other pin").SHA256} {
		changed := rejected
		changed.Cache.RejectedETagSHA256 = replacement
		if cache.same(changed.Cache) || acquisitionPlan(t, changed, s, at).reservedCacheDigest() == reserved.reservedCacheDigest() {
			t.Fatal("reservation or readback ignored the comparison pin")
		}
	}
	for _, body := range []string{"old", "new"} {
		response := FetchResponse{Source: s, Status: http.StatusOK, Bytes: []byte(body), ETag: `"next"`}
		proof := VerifiedFeed{s, fingerprint(response.Bytes), at, at + 900}
		result, outcome := reserved.Finish(at, response, proof)
		want := "changed"
		if body == "old" {
			want = "unchanged"
		}
		if outcome != want || result.Cache.RejectedETagSHA256 != "" ||
			acquisitionPlan(t, result, s, at).Conditions() != (Conditions{IfNoneMatch: response.ETag}) {
			t.Fatal("verified replacement lost its own validators")
		}
	}
}

func TestFeedAcquireRecoversRejectedStrongETag(t *testing.T) {
	for _, status := range []int{http.StatusPreconditionFailed, http.StatusNotModified} {
		l, lease := leaseFixture()
		source := lease.Source
		cache := l.caches[source].clone()
		cache.ETag = `"old"`
		l.caches[source] = cache
		_, _, record, next := interruptTransfer(t, l, lease)
		record.Status, record.RetryAfter = status, nil
		if err := RecoverInterruptedAcquisition(t.Context(), l, record, next, fixedClock); err != nil {
			t.Fatal("could not resume the original reservation", err)
		}
		after := l.caches[source]
		if after.RejectedETagSHA256 != cache.strongTagPin(cache.ETag) || after.ETag != "" || after.LastModified != "" {
			t.Fatal("recovery lost comparison evidence or restored rejected headers")
		}
		at := l.checkpoint.Gate.RetryAt
		plan := acquisitionPlan(t, Acquisition{Gate: l.checkpoint.Gate, Cache: after}, source, at)
		reply := FetchResponse{Source: source, Status: http.StatusOK, ETag: cache.ETag, Bytes: []byte("new")}
		got, outcome := plan.Finish(at, reply, VerifiedFeed{source, fingerprint(reply.Bytes), at, at + 900})
		if plan.Conditions() != (Conditions{}) || outcome != "suspended" || !got.Cache.same(after) {
			t.Fatal("recovered acquisition discarded a conflict")
		}
	}
}

func TestFeedAcquireRefusesOlderSameBodyProof(t *testing.T) {
	for _, scenario := range []string{"active", "rejected", "lost", "corrupt", "expired"} {
		t.Run(scenario, func(t *testing.T) {
			l, lease := leaseFixture()
			s := lease.Source
			before := l.caches[s].clone()
			const original = `"original"`
			before.ETag = original
			switch scenario {
			case "rejected":
				before.RejectedETagSHA256 = before.strongTagPin(original)
				before.ETag, before.LastModified = "", ""
			case "lost":
				before.Bytes = nil
			case "corrupt":
				before.Bytes = []byte("damaged")
			case "expired":
				before.Proof.ExpiresAt = acquisitionNow
			}
			l.caches[s] = before.clone()
			at, calls := acquisitionNow, 0
			clock := func() int64 { return at }
			fetch := func(_ context.Context, source FeedSource, conditions Conditions) (FetchResponse, VerifiedFeed) {
				calls++
				want := Conditions{}
				if scenario == "active" {
					want = Conditions{original, before.LastModified}
				}
				if source != s || conditions != want {
					t.Fatal("sent stale conditions or lost the selected source")
				}
				body := []byte("old")
				tag, observed := `"stale"`, before.Proof.ObservedAt-1
				if calls == 2 {
					// The conflicting strong tag must still refer to the
					// original digest across a publisher handoff.
					body, tag, observed = []byte("replacement"), original, at
				}
				return FetchResponse{Source: s, Status: http.StatusOK, ETag: tag,
						LastModified: acquisitionDate(observed), Bytes: body},
					VerifiedFeed{s, fingerprint(body), observed, at + 600}
			}
			got, err := AcquireOnce(t.Context(), l, lease, clock, fetch)
			gate := l.checkpoint.Gate
			if err != nil || got != "retry" || calls != 1 || gate.Failures != 1 || gate.RetryAt <= at ||
				!l.checkpoint.quiescent() || !before.same(l.caches[s]) {
				t.Fatal("older observation altered the cache or skipped backoff", got, err)
			}
			lease.Epoch++
			lease.PublisherSHA256 = reviewRef("replacement").SHA256
			if err := HandoffPublisher(t.Context(), l, l.checkpoint, lease, clock); err != nil || l.checkpoint.Gate != gate {
				t.Fatal("lost the original cooldown", err)
			}
			at = gate.RetryAt - 1
			if _, err := AcquireOnce(t.Context(), l, lease, clock, fetch); err != ErrCoolingDown || calls != 1 {
				t.Fatal("successor issued an early request", err)
			}
			at++
			got, err = AcquireOnce(t.Context(), l, lease, clock, fetch)
			if err != nil || got != "suspended" || calls != 2 || !l.checkpoint.Gate.Suspended ||
				l.checkpoint.Gate.RetryAt != 0 || !before.same(l.caches[s]) {
				t.Fatal("older proof displaced the strong tag comparison", got, err)
			}
		})
	}
}

func TestPublisherLimitsAdditionsAndWithdrawalsSeparately(t *testing.T) {
	const whole = "8.8.8.0/24\n"
	const half = "8.8.8.0/25\n"
	const split = half + "8.8.8.128/25\n"
	const mixed = half + "8.8.9.0/26\n"
	const v6 = "2400:1::/64\n"
	for _, tc := range []struct{ name, prior, next, added, removed, total, want string }{
		{"approved", whole, mixed, "64", "128", "192", "changed"},
		{"too many additions", whole, mixed, "63", "128", "192", "review_required"},
		{"too many withdrawals", whole, mixed, "64", "127", "192", "review_required"},
		{"total still applies", whole, mixed, "64", "128", "191", "review_required"},
		{"split", whole, split, "0", "0", "", "changed"},
		{"allow growth", half, whole, "", "0", "", "changed"},
		{"forbid withdrawal", whole, half, "", "0", "", "review_required"},
		{"allow shrinkage", whole, half, "0", "", "", "changed"},
		{"first body", "", whole, "255", "0", "", "review_required"},
		{"no baseline", "", whole, "256", "0", "", "changed"},
		{"large IPv6 move", v6, "2400:2::/64\n", "18446744073709551616", "18446744073709551615", "", "review_required"},
		{"noncanonical", whole, mixed, "01", "", "", ""},
		{"negative", whole, mixed, "", "-1", "", ""},
		{"damaged baseline", whole, half, "", "128", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			policy := NetworkAcquisitionPolicy{Family: "ipv4", Entries: FeedEntryRange{1, 3}, MaxAddresses: "256", MaxAddedAddresses: tc.added, MaxRemovedAddresses: tc.removed, MaxAddressChanges: tc.total}
			if tc.prior == v6 {
				policy.Family, policy.MaxAddresses = "ipv6", "18446744073709551616"
			}
			checkReplacement(t, policy, tc.prior, tc.next, tc.want, tc.name == "damaged baseline")
		})
	}
}

func TestPublisherRetainsRequiredAddressShare(t *testing.T) {
	const whole = "8.8.8.0/24\n"
	const half = "8.8.8.0/25\n"
	const replacement = half + "8.8.9.0/24\n"
	const third = "8.8.8.1\n8.8.8.2\n8.8.8.3\n"
	const v6 = "2400:1::/64\n"
	for _, tc := range []struct {
		name, prior, next string
		minimum           int
		maxRemoved, want  string
	}{
		{"equal", whole, replacement, 5000, "128", "changed"},
		{"more total but less retained", whole, replacement, 5001, "128", "review_required"},
		{"absolute limit", whole, replacement, 5000, "127", "review_required"},
		{"split", whole, half + "8.8.8.128/25\n", 10000, "", "changed"},
		{"merge", half, whole, 10000, "", "changed"},
		{"first delivery", "", whole, 10000, "", "changed"},
		{"disabled", whole, "8.8.9.0/24\n", 0, "", "changed"},
		{"one third retained", third, "8.8.8.1\n", 3333, "", "changed"},
		{"no rounding up", third, "8.8.8.1\n", 3334, "", "review_required"},
		{"IPv6 exact", v6, "2400:1::/65\n", 5000, "", "changed"},
		{"IPv6 one more point", v6, "2400:1::/65\n", 5001, "", "review_required"},
		{"negative", whole, half, -1, "", ""},
		{"above full", whole, half, 10001, "", ""},
		{"damaged baseline", whole, half, 100, "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			policy := NetworkAcquisitionPolicy{Family: "ipv4", Entries: FeedEntryRange{1, 3}, MaxAddresses: "512", MinRetainedBasisPoints: tc.minimum, MaxRemovedAddresses: tc.maxRemoved}
			if tc.prior == v6 {
				policy.Family, policy.MaxAddresses = "ipv6", "18446744073709551616"
			}
			checkReplacement(t, policy, tc.prior, tc.next, tc.want, tc.name == "damaged baseline")
		})
	}
}

func checkReplacement(t *testing.T, policy NetworkAcquisitionPolicy, prior, next, want string, damaged bool) {
	t.Helper()
	l, lease := leaseFixture()
	source := lease.Source
	policy.Source = source
	before := l.caches[source].clone()
	before.Bytes = []byte(prior)
	before.Proof.SHA256 = fingerprint(before.Bytes)
	if prior == "" {
		before = FeedCache{}
	}
	if damaged {
		before.Bytes[0] ^= 1
	}
	l.caches[source] = before.clone()
	requests := 0
	fetch := func(_ context.Context, s FeedSource, _ Conditions) (FetchResponse, VerifiedFeed) {
		requests++
		body := []byte(next)
		return FetchResponse{Source: s, Status: http.StatusOK, Bytes: body}, VerifiedFeed{s, fingerprint(body), acquisitionNow, acquisitionNow + 900}
	}
	got, err := policy.AcquireOnce(t.Context(), l, lease, fixedClock, fetch)
	if want == "" {
		if err != ErrUnavailable || got != "" || l.writes != 0 || requests != 0 {
			t.Fatal("invalid limit or baseline released a request")
		}
		return
	}
	if err != nil || got != want || requests != 1 || !l.checkpoint.quiescent() {
		t.Fatal("wrong review decision", got, err)
	}
	if got == "changed" {
		if string(l.caches[source].Bytes) != next {
			t.Fatal("approved snapshot missing")
		}
	} else if !before.same(l.caches[source]) || l.checkpoint.Gate.RetryAt <= acquisitionNow {
		t.Fatal("review hold lost previous snapshot or backoff")
	}
}
