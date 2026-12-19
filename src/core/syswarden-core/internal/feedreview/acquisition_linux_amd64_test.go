package feedreview

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	v5 "syswarden-core/contracts/v5"
)

const acquisitionNow int64 = 1767268800

func acquisitionDate(at int64) string {
	return time.Unix(at, 0).UTC().Format(http.TimeFormat)
}

func acquisitionFixture() (Acquisition, FeedSource) {
	source := FeedSource{
		Scope:        OriginScope{OriginSHA256: reviewRef("origin").SHA256, CredentialScopeSHA256: reviewRef("scope").SHA256},
		SourceSHA256: reviewRef("feed").SHA256, RepresentationSHA256: reviewRef("representation").SHA256,
	}
	proof := VerifiedFeed{Source: source, SHA256: reviewRef("old").SHA256, ObservedAt: acquisitionNow - 60, ExpiresAt: acquisitionNow + 600}
	return Acquisition{
		Gate:  Cooldown{Scope: source.Scope, CheckedAt: acquisitionNow - 60},
		Cache: FeedCache{Proof: proof, Bytes: []byte("old"), ETag: `W/"first"`, LastModified: acquisitionDate(acquisitionNow - 100)},
	}, source
}

func acquisitionPlan(t *testing.T, a Acquisition, source FeedSource, at int64) FetchAttempt {
	t.Helper()
	p, err := a.Plan(source, at)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestFeedAcquisitionObservations(t *testing.T) {
	a, s := acquisitionFixture()
	first := Acquisition{Gate: Cooldown{Scope: s.Scope}}
	p := acquisitionPlan(t, first, s, acquisitionNow-60)
	if p.Conditions() != (Conditions{}) {
		t.Fatal("conditional first attempt")
	}
	body := FetchResponse{Source: s, Status: 200, Bytes: a.Cache.Bytes, ETag: a.Cache.ETag, LastModified: a.Cache.LastModified}
	next, result := p.Finish(acquisitionNow-60, body, a.Cache.Proof)
	if result != "changed" || next.Cache.Proof != a.Cache.Proof {
		t.Fatal("first verified object refused")
	}
	p = acquisitionPlan(t, next, s, acquisitionNow)
	if p.Conditions() != (Conditions{a.Cache.ETag, a.Cache.LastModified}) {
		t.Fatal("missing validators")
	}
	next, result = p.Finish(acquisitionNow, FetchResponse{Source: s, Status: 304, ETag: a.Cache.ETag}, VerifiedFeed{})
	if result != "reused" || next.Cache.Proof != a.Cache.Proof || !bytes.Equal(next.Cache.Bytes, a.Cache.Bytes) {
		t.Fatal("304 changed accepted data")
	}

	later := a.Cache.Proof
	later.ObservedAt, later.ExpiresAt = acquisitionNow, acquisitionNow+900
	body.ETag, body.LastModified = `"second"`, ""
	next, result = acquisitionPlan(t, next, s, acquisitionNow).Finish(acquisitionNow, body, later)
	if result != "unchanged" || next.Cache.Proof != a.Cache.Proof ||
		acquisitionPlan(t, next, s, acquisitionNow).Conditions() != (Conditions{IfNoneMatch: body.ETag}) {
		t.Fatal("same bytes advanced age or retained obsolete validators")
	}
	expired := acquisitionPlan(t, next, s, a.Cache.Proof.ExpiresAt)
	stale, result := expired.Finish(a.Cache.Proof.ExpiresAt, body, later)
	if expired.Conditions() != (Conditions{}) || result != "expired" || stale.Cache.Proof != a.Cache.Proof {
		t.Fatal("expired bytes regained freshness")
	}

	body.Bytes, body.ETag = []byte("new"), ""
	later.SHA256 = fingerprint(body.Bytes)
	next, result = acquisitionPlan(t, next, s, acquisitionNow).Finish(acquisitionNow, body, later)
	if result != "changed" || next.Cache.Proof != later || !bytes.Equal(next.Cache.Bytes, body.Bytes) ||
		acquisitionPlan(t, next, s, acquisitionNow).Conditions() != (Conditions{}) {
		t.Fatal("verified replacement lost or previous validators carried forward")
	}
}

func TestFeedAcquisitionRejectsUnboundState(t *testing.T) {
	a, s := acquisitionFixture()
	other := reviewRef("another").SHA256
	for _, edit := range []func(*FeedSource){
		func(s *FeedSource) { s.Scope.OriginSHA256 = other },
		func(s *FeedSource) { s.Scope.CredentialScopeSHA256 = other },
		func(s *FeedSource) { s.SourceSHA256 = other },
		func(s *FeedSource) { s.RepresentationSHA256 = other },
	} {
		changed := s
		edit(&changed)
		state := a
		state.Gate.Scope = changed.Scope
		if _, err := state.Plan(changed, acquisitionNow); !errors.Is(err, ErrUnavailable) {
			t.Fatal("validator crossed a source boundary")
		}
		reply := FetchResponse{Source: changed, Status: 304}
		if _, result := acquisitionPlan(t, a, s, acquisitionNow).Finish(acquisitionNow, reply, VerifiedFeed{}); result != "retry" {
			t.Fatal("foreign 304 accepted")
		}
	}
	for _, edit := range []func(*Acquisition){
		func(a *Acquisition) { a.Gate.Scope = OriginScope{} },
		func(a *Acquisition) { a.Gate.CheckedAt = acquisitionNow + 1 },
		func(a *Acquisition) { a.Gate.Failures = 1 },
		func(a *Acquisition) { a.Gate.RetryAt = acquisitionNow + 120 },
		func(a *Acquisition) { a.Cache.Proof.SHA256 = strings.Repeat("0", 64) },
		func(a *Acquisition) { a.Cache.Proof.ObservedAt = acquisitionNow + 1 },
		func(a *Acquisition) { a.Cache.Proof.ExpiresAt = acquisitionNow + 86400 },
		func(a *Acquisition) { a.Cache.ETag = `"first", "second"` },
		func(a *Acquisition) { a.Cache.LastModified = acquisitionDate(acquisitionNow + 1) },
	} {
		state := a
		edit(&state)
		if _, err := state.Plan(s, acquisitionNow); !errors.Is(err, ErrUnavailable) {
			t.Fatal("invalid checkpoint accepted")
		}
	}
}

func TestFeedAcquisitionConditionalRecovery(t *testing.T) {
	for _, test := range []struct {
		name string
		edit func(*Acquisition, *FetchResponse)
	}{
		{"empty", func(a *Acquisition, r *FetchResponse) { a.Cache = FeedCache{} }},
		{"missing", func(a *Acquisition, r *FetchResponse) { a.Cache.Bytes = nil }},
		{"corrupt", func(a *Acquisition, r *FetchResponse) { a.Cache.Bytes = []byte("bad") }},
		{"no validators", func(a *Acquisition, r *FetchResponse) { a.Cache.ETag, a.Cache.LastModified = "", "" }},
		{"different tag", func(a *Acquisition, r *FetchResponse) { r.ETag = `"other"` }},
		{"different date", func(a *Acquisition, r *FetchResponse) { r.LastModified = acquisitionDate(acquisitionNow - 1) }},
		{"body", func(a *Acquisition, r *FetchResponse) { r.Bytes = []byte("unexpected") }},
		{"rejected", func(a *Acquisition, r *FetchResponse) { r.Status = 412 }},
	} {
		t.Run(test.name, func(t *testing.T) {
			a, s := acquisitionFixture()
			r := FetchResponse{Source: s, Status: 304}
			test.edit(&a, &r)
			p := acquisitionPlan(t, a, s, acquisitionNow)
			if !a.Cache.matches(acquisitionNow) && p.Conditions() != (Conditions{}) {
				t.Fatal("invalid cache sent validators")
			}
			next, result := p.Finish(acquisitionNow, r, VerifiedFeed{})
			if result != "retry" || next.Cache.Proof != a.Cache.Proof || !bytes.Equal(next.Cache.Bytes, a.Cache.Bytes) ||
				acquisitionPlan(t, next, s, next.Gate.RetryAt).Conditions() != (Conditions{}) {
				t.Fatal("failed condition did not preserve data and require a full retry")
			}
		})
	}
	a, s := acquisitionFixture()
	a.Cache.ETag = ""
	p := acquisitionPlan(t, a, s, acquisitionNow)
	if p.Conditions() != (Conditions{IfModifiedSince: a.Cache.LastModified}) {
		t.Fatal("missing date condition")
	}
	r := FetchResponse{Source: s, Status: 304}
	if _, result := p.Finish(a.Cache.Proof.ExpiresAt, r, VerifiedFeed{}); result != "retry" {
		t.Fatal("expired in flight")
	}
	a.Cache.Bytes[0] ^= 1
	if _, result := p.Finish(acquisitionNow, r, VerifiedFeed{}); result != "retry" {
		t.Fatal("corrupt in flight")
	}
}

func TestFeedAcquisitionFailedReplacement(t *testing.T) {
	a, s := acquisitionFixture()
	p := acquisitionPlan(t, a, s, acquisitionNow)
	for _, test := range []struct {
		name string
		edit func(*FetchResponse, *VerifiedFeed)
	}{
		{"redirect", func(r *FetchResponse, v *VerifiedFeed) { r.Status = 302 }},
		{"partial", func(r *FetchResponse, v *VerifiedFeed) { r.Status = 206 }},
		{"failed read", func(r *FetchResponse, v *VerifiedFeed) { r.Failed = true }},
		{"missing proof", func(r *FetchResponse, v *VerifiedFeed) { *v = VerifiedFeed{} }},
		{"wrong source", func(r *FetchResponse, v *VerifiedFeed) { v.Source.SourceSHA256 = reviewRef("foreign").SHA256 }},
		{"wrong digest", func(r *FetchResponse, v *VerifiedFeed) { r.Bytes = []byte("bad") }},
		{"replayed time", func(r *FetchResponse, v *VerifiedFeed) { v.ObservedAt = a.Cache.Proof.ObservedAt }},
		{"oversize", func(r *FetchResponse, v *VerifiedFeed) {
			r.Bytes = make([]byte, v5.MaxFeedPartBytes+1)
			v.SHA256 = fingerprint(r.Bytes)
		}},
		{"empty", func(r *FetchResponse, v *VerifiedFeed) { r.Bytes = nil; v.SHA256 = fingerprint(nil) }},
		{"wildcard", func(r *FetchResponse, v *VerifiedFeed) { r.ETag = "*" }},
		{"oversize tag", func(r *FetchResponse, v *VerifiedFeed) { r.ETag = `"` + strings.Repeat("a", 255) + `"` }},
		{"injection", func(r *FetchResponse, v *VerifiedFeed) { r.ETag = "\"a\r\nb\"" }},
		{"bad date", func(r *FetchResponse, v *VerifiedFeed) { r.LastModified = "yesterday" }},
	} {
		t.Run(test.name, func(t *testing.T) {
			r := FetchResponse{Source: s, Status: 200, Bytes: []byte("new")}
			proof := VerifiedFeed{Source: s, SHA256: fingerprint(r.Bytes), ObservedAt: acquisitionNow, ExpiresAt: acquisitionNow + 600}
			test.edit(&r, &proof)
			next, result := p.Finish(acquisitionNow, r, proof)
			if result != "retry" || next.Cache.Proof != a.Cache.Proof || !bytes.Equal(next.Cache.Bytes, a.Cache.Bytes) {
				t.Fatal("unverified replacement")
			}
		})
	}
}

func TestFeedAcquisitionCooldown(t *testing.T) {
	a, s := acquisitionFixture()
	p := acquisitionPlan(t, a, s, acquisitionNow)
	for _, test := range []struct {
		name      string
		status    int
		fields    []string
		date      string
		delay     int64
		suspended bool
	}{
		{"seconds", 429, []string{" 120 "}, "", 120, false},
		{"date", 503, []string{acquisitionDate(acquisitionNow + 240)}, "", 240, false},
		{"fast clock", 429, []string{acquisitionDate(acquisitionNow - 1)}, acquisitionDate(acquisitionNow - 241), 240, false},
		{"slow clock", 503, []string{acquisitionDate(acquisitionNow + 240)}, acquisitionDate(acquisitionNow + 120), 240, false},
		{"extreme", 429, []string{"86401"}, "", 86401, true},
		{"overflow", 503, []string{strings.Repeat("9", 90)}, "", 0, true},
		{"oversize", 429, []string{strings.Repeat("0", 129)}, "", 0, true},
		{"ambiguous", 429, []string{"120", "240"}, "", 0, true},
		{"invalid clock", 503, []string{acquisitionDate(acquisitionNow + 120)}, "bad", 0, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			r := FetchResponse{Source: s, Status: test.status, RetryAfter: test.fields, Date: test.date, Failed: true}
			next, result := p.Finish(acquisitionNow, r, VerifiedFeed{})
			gate := next.Gate
			if (result == "suspended") != test.suspended || gate.Suspended != test.suspended ||
				(test.delay > 0 && gate.RetryAt != acquisitionNow+test.delay) || next.Cache.Proof != a.Cache.Proof {
				t.Fatal("incorrect rate limit", result, gate.RetryAt)
			}
			// Model a checkpoint handoff and a different source using the
			// same origin and credential scope. Count permitted plans only.
			raw, err := json.Marshal(gate)
			var restored Acquisition
			if err != nil || json.Unmarshal(raw, &restored.Gate) != nil {
				t.Fatal("checkpoint round trip failed")
			}
			other := s
			other.SourceSHA256 = reviewRef("another").SHA256
			if test.suspended {
				if _, err := restored.Plan(other, acquisitionNow+864000); !errors.Is(err, ErrSuspended) {
					t.Fatal("suspension expired automatically")
				}
				return
			}
			allowed := 0
			for at := acquisitionNow; at <= gate.RetryAt; at++ {
				_, err := restored.Plan(other, at)
				if err == nil {
					allowed++
				} else if !errors.Is(err, ErrCoolingDown) {
					t.Fatal(err)
				}
			}
			if allowed != 1 {
				t.Fatal("unexpected number of permitted plans", allowed)
			}
		})
	}
}

func TestFeedAcquisitionBackoff(t *testing.T) {
	a, s := acquisitionFixture()
	at := acquisitionNow
	for i, raw := range []string{"-1", "+300", "0", "not a date", acquisitionDate(acquisitionNow - 1), ""} {
		p := acquisitionPlan(t, a, s, at)
		r := FetchResponse{Source: s, Status: 429, RetryAfter: []string{raw}}
		if i == 5 {
			r = FetchResponse{Failed: true}
		}
		next, result := p.Finish(at, r, VerifiedFeed{})
		repeat, _ := p.Finish(at, r, VerifiedFeed{})
		base := int64(30) << i
		delay := next.Gate.RetryAt - at
		if next.Gate != repeat.Gate || delay < base || delay >= base*2 || (result == "suspended") != (i == 5) {
			t.Fatal("unexpected retry policy", i, result, delay)
		}
		a, at = next, next.Gate.RetryAt
	}
	if _, err := a.Plan(s, at); !errors.Is(err, ErrSuspended) {
		t.Fatal("unbounded failures")
	}
	a, s = acquisitionFixture()
	p := acquisitionPlan(t, a, s, acquisitionNow)
	if next, result := p.Finish(acquisitionNow-1, FetchResponse{}, VerifiedFeed{}); result != "suspended" || !next.Gate.Suspended {
		t.Fatal("clock rollback during attempt")
	}
	next, _ := p.Finish(acquisitionNow, FetchResponse{Failed: true}, VerifiedFeed{})
	repaired, result := acquisitionPlan(t, next, s, next.Gate.RetryAt).Finish(next.Gate.RetryAt, FetchResponse{Source: s, Status: 304}, VerifiedFeed{})
	if result != "reused" || repaired.Gate.Failures != 0 || repaired.Gate.RetryAt != 0 {
		t.Fatal("successful revalidation did not reset backoff")
	}
}
