package barracuda

import (
	"errors"
	"io"
	"net/netip"
	"time"

	"syswarden-core/firewall"
	"syswarden-core/utils"
)

// Scope comes from an independent review of the receiving account and
// endpoint. Neither is inferred from the Firewall Logs payload.
type Scope struct {
	Account, Application, Endpoint string
}

// ReadScoped ties each row to the caller's independent account and
// endpoint context. A generic observation batch cannot be relabeled.
func ReadScoped(input io.Reader, scope Scope) (Batch, error) {
	if !token.MatchString(scope.Account) || !token.MatchString(scope.Application) || !token.MatchString(scope.Endpoint) {
		return Batch{}, errInput
	}
	b, err := Read(input)
	if err != nil {
		return Batch{}, err
	}
	for _, row := range b.rows {
		if row.application != scope.Application {
			return Batch{}, errInput
		}
	}
	b.scope = scope
	return b, nil
}

// Lock is an independent record to compare with the original payload.
// The caller must establish its provenance outside this offline comparison.
type Lock struct {
	Scope                              Scope
	Kind, LogID, PayloadSHA256, Attack string
	Client                             netip.Addr
	At, Until                          time.Time
}

// Match retains the absolute external deadline. It is not a grant.
type Match struct {
	client     netip.Addr
	start, end time.Time
}

// Correlate requires an exact record in one scoped batch. An address or
// a request ID alone is insufficient to identify a related IP lock.
func (b Batch) Correlate(lock Lock) (Match, error) {
	scope := b.scope
	if scope == (Scope{}) || lock.Scope != scope || lock.Kind != "client_ip" ||
		!token.MatchString(lock.LogID) || !lock.Until.After(lock.At) {
		return Match{}, errInput
	}
	id := logKey(scope.Application, lock.LogID)
	for _, row := range b.rows {
		if row.application == scope.Application && row.eventID == id && row.original == lock.PayloadSHA256 &&
			row.client == lock.Client && row.attack == lock.Attack && row.at.Equal(lock.At) &&
			row.lockReported && row.action == "DENY" {
			return Match{client: row.client, start: row.at, end: lock.Until.UTC()}, nil
		}
	}
	return Match{}, errors.New("no matching client IP lock observation")
}

// Coverage describes the effective policy for the selected path. Incomplete
// reads, unknown precedence or partial service coverage must leave Complete false.
type Coverage struct {
	Complete  bool
	Prefixes  []netip.Prefix
	Intervals []Interval
	Timed     []TimedEntry
}

type Interval struct{ First, Last netip.Addr }

// TimedEntry is one independently observed expiry and exactly one range.
// A single address is a full-length prefix or a one-address interval.
type TimedEntry struct {
	Prefix   netip.Prefix
	Interval Interval
	Until    time.Time
}

func contains(ip netip.Addr, p netip.Prefix, r Interval) (bool, error) {
	if p != (netip.Prefix{}) {
		if r != (Interval{}) || !p.IsValid() || p != p.Masked() || p.Addr().Is4In6() {
			return false, errInput
		}
		return p.Contains(ip), nil
	}
	if !r.First.IsValid() || !r.Last.IsValid() || r.First.Zone() != "" || r.Last.Zone() != "" ||
		r.First.Is4In6() || r.Last.Is4In6() || r.First.BitLen() != r.Last.BitLen() || r.First.Compare(r.Last) > 0 {
		return false, errInput
	}
	return r.First.Compare(ip) <= 0 && ip.Compare(r.Last) <= 0, nil
}

// Find the end of continuous coverage by entries which are active now.
// Require a fresh inventory after an expiry, even for an unrelated row.
// Never turn an expired snapshot into a claim that the address is absent.
func (c Coverage) covers(ip netip.Addr, now, limit time.Time) (bool, time.Time, error) {
	if !c.Complete {
		return false, time.Time{}, errInput
	}
	var until time.Time
	for _, p := range c.Prefixes {
		match, err := contains(ip, p, Interval{})
		if err != nil {
			return false, time.Time{}, err
		}
		if match {
			until = limit
		}
	}
	for _, r := range c.Intervals {
		match, err := contains(ip, netip.Prefix{}, r)
		if err != nil {
			return false, time.Time{}, err
		}
		if match {
			until = limit
		}
	}
	for _, e := range c.Timed {
		match, err := contains(ip, e.Prefix, e.Interval)
		if err != nil || !e.Until.After(now) {
			return false, time.Time{}, errInput
		}
		if match && e.Until.After(until) {
			until = e.Until.UTC()
		}
	}
	if until.IsZero() {
		return false, time.Time{}, nil
	}
	if until.Before(limit) {
		return true, until, nil
	}
	return true, limit, nil
}

// Preview describes the remaining window only. It cannot be submitted
// to the writer. Existing entries and their owners must stay intact.
type Preview struct {
	AlreadyCovered bool
	// RecheckAt is zero for a missing address. It never extends the lock.
	RecheckAt        time.Time
	Deadline         time.Time
	RemainingSeconds int64
}

// Review uses an absolute deadline, even when the local limit is shorter
// than the reported lock. Retries and replays cannot restart that limit.
func (m Match) Review(now time.Time, limitSeconds int, targets utils.FirewallTargetPolicy, coverage Coverage) (Preview, error) {
	if !m.client.IsValid() || now.Before(m.start) || limitSeconds < 1 || limitSeconds > int(firewall.MaximumBanTTL/time.Second) {
		return Preview{}, errInput
	}
	end := m.start.Add(time.Duration(limitSeconds) * time.Second)
	if m.end.Before(end) {
		end = m.end
	}
	remaining := end.Sub(now)
	if remaining < firewall.MinimumBanTTL {
		return Preview{}, errors.New("no whole second of the client lock remains")
	}
	if _, err := utils.CanonicalFirewallMutationTarget(m.client.String(), targets); err != nil {
		return Preview{}, errors.New("client address is protected or policy is unavailable")
	}
	covered, recheck, err := coverage.covers(m.client, now, end)
	if err != nil {
		return Preview{}, errors.New("firewall coverage is incomplete")
	}
	return Preview{AlreadyCovered: covered, RecheckAt: recheck, Deadline: end, RemainingSeconds: int64(remaining / time.Second)}, nil
}
