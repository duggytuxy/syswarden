package feedreview

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	v5 "syswarden-core/contracts/v5"
)

const (
	acquisitionLastSecond  = 253402300799
	acquisitionMaxDelay    = 86400
	acquisitionMaxFailures = 6
)

var (
	ErrCoolingDown = errors.New("feed origin cooling down")
	ErrSuspended   = errors.New("feed acquisition suspended")
)

// OriginScope is shared across sources and publisher epochs. The credential
// pin names an independently assigned scope, never a secret or its hash.
type OriginScope struct {
	OriginSHA256, CredentialScopeSHA256 string
}

// FeedSource is the local selection. SourceSHA256 must cover the exact
// endpoint, constituents and validation policy.
type FeedSource struct {
	Scope                              OriginScope
	SourceSHA256, RepresentationSHA256 string
}

// VerifiedFeed comes from independent local validation. All times are whole
// UTC Unix seconds. A response cannot supply its own proof.
type VerifiedFeed struct {
	Source                FeedSource
	SHA256                string
	ObservedAt, ExpiresAt int64
}

func (v VerifiedFeed) valid(source FeedSource, at int64) bool {
	return v.Source == source && approvalPin(v.SHA256) &&
		v.ObservedAt > 0 && v.ObservedAt <= at && v.ExpiresAt > v.ObservedAt &&
		v.ExpiresAt <= acquisitionLastSecond && v.ExpiresAt-v.ObservedAt <= 86400
}

// FeedCache retains trusted metadata even when the local bytes are lost.
// All byte slices are borrowed immutable buffers.
type FeedCache struct {
	Proof              VerifiedFeed
	ETag, LastModified string
	Bytes              []byte
	// A rejected strong tag is comparison evidence only. Retain its
	// scoped digest separately from the available request conditions.
	RejectedETagSHA256 string `json:",omitempty"`
}

// Use only validated fields. Weak and absent validators make no claim
// about byte identity. Scope the pin to one source, representation and
// accepted body so a different feed cannot inherit the comparison.
func (c FeedCache) strongTagPin(tag string) string {
	if tag == "" || strings.HasPrefix(tag, "W/") {
		return ""
	}
	s := c.Proof.Source
	return fingerprint([]byte(strings.Join([]string{"syswarden.feed-rejected-etag.v1",
		s.Scope.OriginSHA256, s.Scope.CredentialScopeSHA256, s.SourceSHA256, s.RepresentationSHA256, c.Proof.SHA256, tag}, "\n")))
}

func (c FeedCache) matches(at int64) bool {
	return at < c.Proof.ExpiresAt && len(c.Bytes) > 0 &&
		len(c.Bytes) <= v5.MaxFeedPartBytes && fingerprint(c.Bytes) == c.Proof.SHA256
}

// Cooldown is the trusted checkpoint for one origin and credential scope.
// Only explicit enrollment starts with zero times and failures.
type Cooldown struct {
	Scope              OriginScope
	CheckedAt, RetryAt int64
	Failures           uint8
	Suspended          bool
}

type Acquisition struct {
	Gate  Cooldown
	Cache FeedCache
}

type Conditions struct {
	IfNoneMatch, IfModifiedSince string
}

// FetchAttempt is an offline plan. A coordinator would need to serialize
// the whole attempt and checkpoint its result before permitting another.
type FetchAttempt struct {
	prior      Acquisition
	source     FeedSource
	started    int64
	conditions Conditions
}

func (p FetchAttempt) Conditions() Conditions { return p.conditions }

// Accept a single bounded ASCII entity tag and canonical HTTP dates only.
// Never copy a wildcard, list or arbitrary upstream text into a request.
func validValidators(tag, modified string, at int64) bool {
	if tag != "" {
		if len(tag) > 256 {
			return false
		}
		tag = strings.TrimPrefix(tag, "W/")
		if len(tag) < 2 || tag[0] != '"' || tag[len(tag)-1] != '"' {
			return false
		}
		for i := 1; i < len(tag)-1; i++ {
			if tag[i] < '!' || tag[i] == '"' || tag[i] > '~' {
				return false
			}
		}
	}
	if modified == "" {
		return true
	}
	if len(modified) != len(http.TimeFormat) {
		return false
	}
	t, err := time.Parse(http.TimeFormat, modified)
	return err == nil && t.Format(http.TimeFormat) == modified && t.Unix() <= at
}

// Plan checks the shared cooldown before inspecting the selected object.
// Missing, damaged or expired bytes require an unconditional attempt.
func (a Acquisition) Plan(source FeedSource, at int64) (FetchAttempt, error) {
	g := a.Gate
	if !approvalPin(source.Scope.OriginSHA256) || !approvalPin(source.Scope.CredentialScopeSHA256) ||
		!approvalPin(source.SourceSHA256) || !approvalPin(source.RepresentationSHA256) ||
		source.Scope != g.Scope || at <= 0 || at > acquisitionLastSecond ||
		g.CheckedAt < 0 || g.CheckedAt > at {
		return FetchAttempt{}, ErrUnavailable
	}
	if g.Suspended {
		return FetchAttempt{}, ErrSuspended
	}
	if g.Failures >= acquisitionMaxFailures ||
		(g.Failures == 0 && g.RetryAt != 0) ||
		(g.Failures != 0 && (g.CheckedAt == 0 || g.RetryAt <= g.CheckedAt ||
			g.RetryAt-g.CheckedAt > acquisitionMaxDelay || g.RetryAt > acquisitionLastSecond)) {
		return FetchAttempt{}, ErrUnavailable
	}
	if at < g.RetryAt {
		return FetchAttempt{}, ErrCoolingDown
	}
	p := FetchAttempt{prior: a, source: source, started: at}
	c := a.Cache
	if c.Proof == (VerifiedFeed{}) && len(c.Bytes) == 0 && c.ETag == "" && c.LastModified == "" && c.RejectedETagSHA256 == "" {
		return p, nil
	}
	if !c.Proof.valid(source, at) || !validValidators(c.ETag, c.LastModified, at) {
		return FetchAttempt{}, ErrUnavailable
	}
	if c.RejectedETagSHA256 != "" && (!approvalPin(c.RejectedETagSHA256) || c.ETag != "" || c.LastModified != "") {
		return FetchAttempt{}, ErrUnavailable
	}
	if c.matches(at) {
		p.conditions = Conditions{c.ETag, c.LastModified}
	}
	return p, nil
}

// FetchResponse models one transport result. Failed includes timeout,
// cancellation, truncation and ambiguous response metadata. Preserve all
// Retry-After fields even if reading the response body failed.
type FetchResponse struct {
	Source                   FeedSource
	Status                   int
	Failed                   bool
	ETag, LastModified, Date string
	RetryAfter               []string
	RetryUncertain           bool  // incomplete retry metadata requires review
	RepresentationBytes      int64 // optional 304 length, zero when absent
	Bytes                    []byte
}

// Finish returns the next checkpoint and a review outcome. Only a changed,
// independently verified body can advance the observation. No outcome grants
// publication, activation or permission to extend source-owned claims.
func (p FetchAttempt) Finish(at int64, r FetchResponse, proof VerifiedFeed) (Acquisition, string) {
	a := p.prior
	if p.started == 0 || at < p.started || at > acquisitionLastSecond {
		a.Gate.Suspended = true
		return a, "suspended"
	}
	next := Acquisition{Gate: Cooldown{Scope: p.source.Scope, CheckedAt: at}, Cache: a.Cache}
	c := &next.Cache
	if r.Source == p.source && !r.Failed && validValidators(r.ETag, r.LastModified, at) {
		switch r.Status {
		case http.StatusNotModified:
			if p.conditions != (Conditions{}) && len(r.Bytes) == 0 && c.matches(at) &&
				(r.RepresentationBytes == 0 || r.RepresentationBytes == int64(len(c.Bytes))) &&
				(r.ETag == "" || r.ETag == c.ETag) &&
				(r.LastModified == "" || r.LastModified == c.LastModified) {
				return next, "reused"
			}
		case http.StatusOK:
			if proof.valid(p.source, at) && at < proof.ExpiresAt &&
				len(r.Bytes) > 0 && len(r.Bytes) <= v5.MaxFeedPartBytes && fingerprint(r.Bytes) == proof.SHA256 {
				// A repeated strong validator must still identify the same
				// bytes. Retain the prior proof even if its body was lost.
				tag := c.strongTagPin(r.ETag)
				if tag != "" && (r.ETag == c.ETag || tag == c.RejectedETagSHA256) && proof.SHA256 != c.Proof.SHA256 {
					a.Gate = a.Gate.failure(at, r)
					a.Gate.Suspended, a.Gate.RetryAt = true, 0
					return a, "suspended"
				}
				// Even when bytes match, an older proof cannot repair the
				// cache or change validators for a later observation.
				if proof.ObservedAt < c.Proof.ObservedAt {
					break
				}
				c.Bytes = r.Bytes
				// Neither a missing validator nor a repeat of the rejected
				// one on unchanged bytes can restore conditional requests.
				if c.RejectedETagSHA256 == "" || proof.SHA256 != c.Proof.SHA256 || tag != "" && tag != c.RejectedETagSHA256 {
					c.ETag, c.LastModified, c.RejectedETagSHA256 = r.ETag, r.LastModified, ""
				}
				if proof.SHA256 == c.Proof.SHA256 {
					if at >= c.Proof.ExpiresAt {
						return next, "expired"
					}
					return next, "unchanged"
				}
				if proof.ObservedAt > c.Proof.ObservedAt {
					c.Proof = proof
					return next, "changed"
				}
			}
		}
	}
	if r.Source == p.source && (r.Status == http.StatusPreconditionFailed || r.Status == http.StatusNotModified) {
		// Discard request conditions, preserving the prior comparison
		// across further refusals and interrupted unconditional retries.
		if pin := a.Cache.strongTagPin(a.Cache.ETag); pin != "" {
			a.Cache.RejectedETagSHA256 = pin
		}
		a.Cache.ETag, a.Cache.LastModified = "", ""
	}
	a.Gate = a.Gate.failure(at, r)
	if a.Gate.Suspended {
		return a, "suspended"
	}
	return a, "retry"
}

func (g Cooldown) failure(at int64, r FetchResponse) Cooldown {
	g.CheckedAt = at
	g.Failures++
	// Stable jitter for this scope and completion second. The caller must
	// checkpoint the deadline instead of resampling it after a restart.
	seed := sha256.Sum256([]byte(g.Scope.OriginSHA256 + g.Scope.CredentialScopeSHA256 + strconv.FormatInt(at, 10)))
	base := int64(30) << (g.Failures - 1)
	delay := base + int64(binary.BigEndian.Uint16(seed[:2]))%base
	if r.Status == http.StatusTooManyRequests || r.Status == http.StatusServiceUnavailable {
		// An adapter unable to attribute the rate limit cannot establish
		// when this origin may retry. Never import another scope's clock.
		if r.Source.Scope != g.Scope || r.RetryUncertain {
			g.Suspended, g.RetryAt = true, 0
			return g
		}
		server, suspend := retryDelay(r.RetryAfter, r.Date, at)
		g.Suspended = suspend
		delay = max(delay, server)
	}
	if g.Failures >= acquisitionMaxFailures || delay > acquisitionMaxDelay {
		g.Suspended = true
	}
	if delay > acquisitionLastSecond-at {
		g.Suspended, g.RetryAt = true, 0
	} else {
		g.RetryAt = at + delay
	}
	return g
}

// An ambiguous or unrepresentable delay requires review. Never shorten a
// valid server delay to the automatic retry budget.
func retryDelay(fields []string, date string, at int64) (int64, bool) {
	if len(fields) == 0 {
		return 0, false
	}
	if len(fields) != 1 || len(fields[0]) > 128 {
		return 0, true
	}
	raw := strings.Trim(fields[0], " \t")
	if raw != "" && strings.Trim(raw, "0123456789") == "" {
		seconds, err := strconv.ParseInt(raw, 10, 64)
		return seconds, err != nil
	}
	deadline, err := http.ParseTime(raw)
	if err != nil {
		// An adapter may have combined multiple fields into one string.
		// A single HTTP date can contain a comma, so parse it first.
		// Never shorten an ambiguous deadline to ordinary local backoff.
		if strings.ContainsAny(raw, ",\r\n\x00") {
			return 0, true
		}
		return 0, false
	}
	delay := deadline.Unix() - at
	// A fast local clock must not shorten a delay measured at the origin.
	if date != "" {
		if len(date) > 128 {
			return 0, true
		}
		server, err := http.ParseTime(date)
		if err != nil {
			return 0, true
		}
		delay = max(delay, deadline.Unix()-server.Unix())
	}
	return max(0, delay), false
}
