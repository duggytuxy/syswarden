package feedreview

import (
	"context"
	"errors"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
)

// This test ledger shares one revision and gate across two source caches.
// It simulates a durable store across separate AcquireOnce calls.
type testLedger struct {
	mu                                 sync.Mutex
	checkpoint                         OriginCheckpoint
	caches                             map[FeedSource]FeedCache
	failRead, failWrite, reads, writes int
	corruptRead                        int
}

func (l *testLedger) Read(s FeedSource) (OriginCheckpoint, FeedCache, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.reads++
	if l.reads == l.corruptRead {
		l.caches[s].Bytes[0] ^= 1
	}
	return l.checkpoint, l.caches[s], l.reads != l.failRead
}

func (l *testLedger) Swap(s FeedSource, old, next OriginCheckpoint, c FeedCache) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.writes++
	if l.writes == l.failWrite || l.checkpoint != old {
		return false
	}
	l.checkpoint = next
	l.caches[s] = c
	return true
}

func leaseFixture() (*testLedger, PublisherLease) {
	a, s := acquisitionFixture()
	lease := PublisherLease{s, reviewRef("publisher").SHA256, 3, acquisitionNow - 60, acquisitionNow + 3600}
	return &testLedger{
		checkpoint: OriginCheckpoint{Gate: a.Gate, PublisherSHA256: lease.PublisherSHA256, Epoch: lease.Epoch, Revision: 8},
		caches:     map[FeedSource]FeedCache{s: a.Cache},
	}, lease
}

func fixedClock() int64 { return acquisitionNow }

func TestFeedAcquireUnattributedLimitSurvivesHandoff(t *testing.T) {
	for _, status := range []int{http.StatusTooManyRequests, http.StatusServiceUnavailable} {
		for _, cause := range []string{"unknown", "origin", "credentials", "same scope"} {
			t.Run(http.StatusText(status)+"/"+cause, func(t *testing.T) {
				l, owner := leaseFixture()
				prior := l.caches[owner.Source].clone()
				requests := 0
				fetch := func(_ context.Context, s FeedSource, _ Conditions) (FetchResponse, VerifiedFeed) {
					requests++
					switch cause {
					case "unknown":
						s = FeedSource{}
					case "origin":
						s.Scope.OriginSHA256 = reviewRef("another origin").SHA256
					case "credentials":
						s.Scope.CredentialScopeSHA256 = reviewRef("another scope").SHA256
					case "same scope":
						s.SourceSHA256 = reviewRef("another source").SHA256
					}
					return FetchResponse{Source: s, Failed: true, Status: status, RetryAfter: []string{"180"}}, VerifiedFeed{}
				}
				outcome, err := AcquireOnce(t.Context(), l, owner, fixedClock, fetch)
				gate := l.checkpoint.Gate
				if err != nil || requests != 1 || gate.Scope != owner.Source.Scope || gate.Failures != 1 ||
					!prior.same(l.caches[owner.Source]) || !l.checkpoint.quiescent() {
					t.Fatal("rate limit changed the cache or lost the origin")
				}
				if cause == "same scope" {
					if gate.Suspended || gate.RetryAt != acquisitionNow+180 || outcome != "retry" {
						t.Fatal("shared scope lost its server delay")
					}
					return
				}
				if !gate.Suspended || gate.RetryAt != 0 || outcome != "suspended" {
					t.Fatal("unattributed limit acquired an automatic deadline")
				}
				next := owner
				next.PublisherSHA256 = reviewRef("replacement").SHA256
				next.Epoch++
				next.Source.SourceSHA256 = reviewRef("alternate").SHA256
				if err := HandoffPublisher(t.Context(), l, l.checkpoint, next, fixedClock); err != nil || l.checkpoint.Gate != gate {
					t.Fatal("handoff lost the suspension")
				}
				later := func() int64 { return acquisitionNow + 600 }
				if _, err := AcquireOnce(t.Context(), l, next, later, fetch); !errors.Is(err, ErrSuspended) || requests != 1 {
					t.Fatal("replacement retried with unresolved rate limit")
				}
			})
		}
	}
}

func TestFeedAcquireOneRequestAcrossSources(t *testing.T) {
	ledger, owner := leaseFixture()
	other := owner
	other.Source.SourceSHA256 = reviewRef("alternate").SHA256
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch requests.Add(1) {
		case 1:
			if r.Header.Get("If-None-Match") != "W/\"first\"" {
				t.Error("missing condition")
			}
			w.Header().Set("Retry-After", "120")
			w.WriteHeader(http.StatusTooManyRequests)
		case 2:
			if r.Header.Get("If-None-Match") != "" {
				t.Error("condition leaked across sources")
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("alternate bytes"))
		default:
			t.Error("unplanned request")
		}
	}))
	defer server.Close()
	client := server.Client()
	started, release := make(chan struct{}), make(chan struct{})
	fetch := func(ctx context.Context, s FeedSource, c Conditions) (FetchResponse, VerifiedFeed) {
		if s == owner.Source {
			select {
			case <-started:
				t.Error("duplicate request")
				return FetchResponse{Failed: true}, VerifiedFeed{}
			default:
				close(started)
			}
			<-release
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, server.URL, nil)
		if err != nil {
			t.Error(err)
			return FetchResponse{Failed: true}, VerifiedFeed{}
		}
		if c.IfNoneMatch != "" {
			req.Header.Set("If-None-Match", c.IfNoneMatch)
		}
		res, err := client.Do(req)
		if err != nil {
			t.Error(err)
			return FetchResponse{Failed: true}, VerifiedFeed{}
		}
		defer res.Body.Close()
		data, err := io.ReadAll(io.LimitReader(res.Body, 64))
		return FetchResponse{Source: s, Status: res.StatusCode, Bytes: data, Failed: err != nil, RetryAfter: res.Header.Values("Retry-After")},
			VerifiedFeed{Source: s, SHA256: reviewRef("alternate bytes").SHA256, ObservedAt: acquisitionNow + 120, ExpiresAt: acquisitionNow + 300}
	}
	done := make(chan bool, 1)
	go func() {
		result, err := AcquireOnce(t.Context(), ledger, owner, fixedClock, fetch)
		done <- err == nil && result == "retry"
	}()
	select {
	case <-started:
	case <-done:
		t.Fatal("first attempt refused")
	}
	for _, contender := range []PublisherLease{owner, other} {
		if result, err := AcquireOnce(t.Context(), ledger, contender, fixedClock, fetch); err == nil || result != "" {
			t.Error("concurrent plan accepted")
		}
	}
	close(release)
	if !<-done || requests.Load() != 1 {
		t.Fatal("first cooldown missing")
	}
	other.PublisherSHA256 = reviewRef("replacement").SHA256
	other.Epoch++
	if err := HandoffPublisher(t.Context(), ledger, ledger.checkpoint, other, fixedClock); err != nil {
		t.Fatal("publisher handoff failed", err)
	}
	if _, err := AcquireOnce(t.Context(), ledger, owner, func() int64 { return acquisitionNow + 120 }, fetch); err == nil {
		t.Fatal("former publisher retained access")
	}
	if _, err := AcquireOnce(t.Context(), ledger, other, func() int64 { return acquisitionNow + 119 }, fetch); !errors.Is(err, ErrCoolingDown) || requests.Load() != 1 {
		t.Fatal("replacement bypassed cooldown")
	}
	result, err := AcquireOnce(t.Context(), ledger, other, func() int64 { return acquisitionNow + 120 }, fetch)
	if err != nil || result != "changed" || requests.Load() != 2 || string(ledger.caches[owner.Source].Bytes) != "old" || string(ledger.caches[other.Source].Bytes) != "alternate bytes" {
		t.Fatal("independent retry failed")
	}
}

func TestFeedAcquireInterruptedAndUncertain(t *testing.T) {
	for _, fault := range []string{"read", "reserve", "readback", "commit", "receipt", "epoch", "overflow", "expired", "rollback", "cancel", "mutated-receipt", "mutated-reservation"} {
		t.Run(fault, func(t *testing.T) {
			l, p := leaseFixture()
			now := acquisitionNow
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			want := 0
			switch fault {
			case "read":
				l.failRead = 1
			case "reserve":
				l.failWrite = 1
			case "readback":
				l.failRead = 2
			case "commit":
				l.failWrite = 2
				want = 1
			case "receipt":
				l.failRead = 3
				want = 1
			case "mutated-reservation":
				l.corruptRead = 2
			case "mutated-receipt":
				l.corruptRead = 3
				want = 1
			case "overflow":
				l.checkpoint.Revision = math.MaxUint64 - 1
			case "expired":
				p.ExpiresAt = now
			default:
				want = 1
			}
			calls := 0
			result, err := AcquireOnce(ctx, l, p, func() int64 { return now }, func(_ context.Context, s FeedSource, _ Conditions) (FetchResponse, VerifiedFeed) {
				calls++
				switch fault {
				case "epoch":
					l.checkpoint.Epoch++
				case "rollback":
					now--
				case "cancel":
					cancel()
				}
				return FetchResponse{Source: s, Status: 304}, VerifiedFeed{}
			})
			if err == nil || result != "" || calls != want {
				t.Fatal("unverified result or unexpected transport count")
			}
			if fault == "commit" || fault == "readback" || fault == "rollback" {
				if l.checkpoint.Pending != p.Source {
					t.Fatal("lost intent")
				}
				if _, err := AcquireOnce(t.Context(), l, p, fixedClock, func(context.Context, FeedSource, Conditions) (FetchResponse, VerifiedFeed) {
					t.Fatal("retried uncertain request")
					return FetchResponse{}, VerifiedFeed{}
				}); err == nil {
					t.Fatal("pending request accepted after restart")
				}
			}
			if fault == "cancel" && l.checkpoint.Gate.RetryAt <= acquisitionNow {
				t.Fatal("cancelled attempt bypassed backoff")
			}
		})
	}
}

func TestFeedAcquireByteCustodyAndExpiry(t *testing.T) {
	for _, fault := range []string{"transport-buffer", "cache-buffer", "receipt-expiry", "commit-expiry", "reservation-expiry", "reservation-clock", "receipt-clock"} {
		t.Run(fault, func(t *testing.T) {
			l, p := leaseFixture()
			old := l.caches[p.Source]
			body := []byte("new")
			until := acquisitionNow + 2
			fetched := false
			clock := func() int64 {
				if (fault == "reservation-clock" && l.writes == 1) || (fault == "receipt-clock" && l.writes == 2) {
					l.caches[p.Source].Bytes[0] = 'x'
				}
				if fault == "transport-buffer" && fetched {
					body[0] = 'x'
				}
				if fault == "receipt-expiry" && l.writes == 2 {
					return until
				}
				if fault == "commit-expiry" && l.writes == 2 {
					return p.ExpiresAt
				}
				if fault == "reservation-expiry" && l.writes == 1 {
					return old.Proof.ExpiresAt
				}
				return acquisitionNow
			}
			got, err := AcquireOnce(t.Context(), l, p, clock, func(_ context.Context, s FeedSource, c Conditions) (FetchResponse, VerifiedFeed) {
				if fault == "reservation-clock" {
					t.Fatal("changed reservation reached transport")
				}
				if fault == "reservation-expiry" && c != (Conditions{}) {
					t.Fatal("stale validator released")
				}
				if fault == "cache-buffer" {
					old.Bytes[0] = 'x'
					return FetchResponse{Source: s, Status: 304}, VerifiedFeed{}
				}
				fetched = true
				return FetchResponse{Source: s, Status: 200, Bytes: body}, VerifiedFeed{Source: s, SHA256: reviewRef("new").SHA256, ObservedAt: acquisitionNow, ExpiresAt: until}
			})
			switch fault {
			case "transport-buffer":
				if err != nil || got != "changed" || string(l.caches[p.Source].Bytes) != "new" {
					t.Fatal("transport retained mutable authority")
				}
			case "cache-buffer":
				if err != nil || got != "reused" || string(l.caches[p.Source].Bytes) != "old" {
					t.Fatal("cache retained mutable authority")
				}
			default:
				if err == nil || got != "" {
					t.Fatal("late or rolled-back result returned")
				}
			}
		})
	}
}

// All contenders observe the same starting revision. Only one reservation
// may survive the compare-and-swap, even if a winner has already completed.
func TestFeedAcquireSimultaneousPlans(t *testing.T) {
	l, p := leaseFixture()
	const workers = 16
	var ready, finished sync.WaitGroup
	ready.Add(workers)
	finished.Add(workers)
	var requests, successes atomic.Int32
	for range workers {
		go func() {
			defer finished.Done()
			var once sync.Once
			clock := func() int64 {
				once.Do(func() { ready.Done(); ready.Wait() })
				return acquisitionNow
			}
			status, err := AcquireOnce(t.Context(), l, p, clock, func(_ context.Context, s FeedSource, c Conditions) (FetchResponse, VerifiedFeed) {
				requests.Add(1)
				return FetchResponse{Source: s, Status: http.StatusNotModified, ETag: c.IfNoneMatch}, VerifiedFeed{}
			})
			if err == nil && status == "reused" {
				successes.Add(1)
			} else if !errors.Is(err, ErrUnavailable) || status != "" {
				t.Error("wrong contender result")
			}
		}()
	}
	finished.Wait()
	if requests.Load() != 1 || successes.Load() != 1 || l.checkpoint.Revision != 10 || l.checkpoint.Pending != (FeedSource{}) {
		t.Fatal("multiple requests escaped the shared reservation")
	}
}

func TestFeedAcquirePublisherHandoff(t *testing.T) {
	for _, fault := range []string{"suspended", "malformed gate", "pending", "lost revision", "same owner", "skipped epoch", "foreign scope", "overflow", "expired", "clock rollback", "changed cache", "write failure", "lost receipt"} {
		t.Run(fault, func(t *testing.T) {
			l, lease := leaseFixture()
			lease.PublisherSHA256 = reviewRef("next").SHA256
			lease.Epoch++
			calls := 0
			clock := func() int64 {
				calls++
				if fault == "clock rollback" && calls == 2 {
					return acquisitionNow - 1
				}
				return acquisitionNow
			}
			switch fault {
			case "malformed gate":
				l.checkpoint.Gate.RetryAt = acquisitionNow + 1
			case "suspended":
				l.checkpoint.Gate.Suspended = true
			case "pending":
				l.checkpoint.Pending = lease.Source
			case "same owner":
				lease.PublisherSHA256 = l.checkpoint.PublisherSHA256
			case "skipped epoch":
				lease.Epoch++
			case "foreign scope":
				lease.Source.Scope.OriginSHA256 = reviewRef("other").SHA256
			case "overflow":
				l.checkpoint.Revision = math.MaxUint64 - 2
			case "expired":
				lease.ExpiresAt = acquisitionNow
			case "changed cache":
				c := l.caches[lease.Source]
				c.Proof.Source.SourceSHA256 = reviewRef("foreign").SHA256
				l.caches[lease.Source] = c
			case "write failure":
				l.failWrite = 1
			case "lost receipt":
				l.failRead = 2
			}
			before := l.checkpoint
			cache := l.caches[lease.Source].clone()
			expected := before
			if fault == "lost revision" {
				expected.Revision--
			}
			err := HandoffPublisher(t.Context(), l, expected, lease, clock)
			if (err == nil) != (fault == "suspended") || !cache.same(l.caches[lease.Source]) {
				t.Fatal("wrong authority or changed cache", err)
			}
			want := before
			if fault == "suspended" || fault == "lost receipt" {
				want.Epoch++
				want.Revision++
				want.PublisherSHA256 = lease.PublisherSHA256
				if HandoffPublisher(t.Context(), l, expected, lease, fixedClock) == nil {
					t.Fatal("stale handoff replayed")
				}
			}
			if l.checkpoint != want {
				t.Fatal("unexpected checkpoint transition")
			}
		})
	}
}
