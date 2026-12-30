package barracuda

import (
	"bytes"
	"errors"
	"io"
	"net/netip"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	v5 "syswarden-core/contracts/v5"
	"syswarden-core/utils"
)

const sample = "swb1|2026-01-02 14:00:00.001 +0100|WF|shop|row-1|192.0.2.1|DENY|Locked|rule-7\n"

var fixture = Scope{"test-account", "shop", "storefront"}

func TestBoundedBarracudaExport(t *testing.T) {
	more := strings.Replace(sample, "row-1", "row-2", 1)
	other := strings.Replace(sample, "shop", "staff", 1)
	ipv6 := strings.NewReplacer("192.0.2.1", "2001:db8::1", "DENY|Locked", "LOG|NONE", "row-1", "row-3", "+0100", "Z").Replace(sample)
	b, err := Read(iotest.OneByteReader(strings.NewReader(sample + sample + more + other + ipv6)))
	want := Summary{"syswarden.barracuda-observation.v1", 4, 1, 3, 3, 1}
	if err != nil || b.Summary() != want {
		t.Fatalf("summary=%+v err=%v", b.Summary(), err)
	}
	check := func(r io.Reader) {
		t.Helper()
		got, err := Read(r)
		if err == nil || len(got.rows) > 0 || strings.Contains(err.Error(), "row-1") {
			t.Fatal("invalid input returned evidence or leaked payload")
		}
	}
	check(io.MultiReader(strings.NewReader(sample), iotest.ErrReader(io.ErrUnexpectedEOF)))
	for _, bad := range []string{"", "\n", strings.TrimSpace(sample), sample + "\n", strings.Repeat(sample, maxRows+1), strings.Repeat("X", maxBatchBytes) + "\n",
		sample + strings.Replace(sample, "DENY", "WARNING", 1),
		strings.Replace(sample, "WF", "TR", 1), strings.Replace(sample, "+0100", "-00:00", 1), strings.Replace(sample, "+0100", "+24:00", 1),
		strings.Replace(sample, "Locked", "Locked|LOCKED", 1), strings.Replace(sample, "shop", "shop\x00", 1),
		strings.Replace(sample, "DENY", "ALLOW", 1), strings.Replace(sample, "row-1", "", 1),
		strings.Replace(sample, "192.0.2.1", "::ffff:192.0.2.1", 1), strings.Replace(sample, "192.0.2.1", "fe80::1%test", 1),
		strings.Replace(sample, "192.0.2.1", "192.0.2.0/24", 1)} {
		check(strings.NewReader(bad))
	}
}

func TestBarracudaEventRetainsObservationAuthority(t *testing.T) {
	b, err := ReadScoped(strings.NewReader(sample), fixture)
	if err != nil {
		t.Fatal(err)
	}
	r := b.rows[0]
	event := r.envelope("receiver", "collector", r.at.Add(time.Second))
	if err := event.Validate(); err != nil {
		t.Fatal(err)
	}
	if event.ObservationCode.Value != "barracuda.deny.lock_reported" || event.Layer.Value != "L7" ||
		event.Provenance.OriginalSHA256.Value != digest([]byte(strings.TrimSuffix(sample, "\n"))) ||
		event.ObservedAt.Value != "2026-01-02T13:00:00.001Z" || event.ClockQuality != "unknown" ||
		event.ActionRef.State != v5.Unavailable || event.ControlRef.State != v5.Unavailable || event.PolicyRef.State != v5.Unavailable {
		t.Fatal("event identity, time or authority changed")
	}
	if event.EventID == r.envelope("receiver", "other", r.at).EventID {
		t.Fatal("event escaped source scope")
	}
}

func TestBarracudaSegmentRequiresExactReplay(t *testing.T) {
	start := v5.JournalCursor{JournalID: "evidence", Identity: v5.NodeIdentity{ClusterID: "lab", NodeID: "receiver", Epoch: "first"}, NextSequence: 1, PreviousSHA256: strings.Repeat("0", 64)}
	input := sample + sample + strings.Replace(sample, "row-1", "row-2", 1)
	b, err := ReadScoped(strings.NewReader(input), fixture)
	if err != nil {
		t.Fatal(err)
	}
	pinned := digest([]byte(input))
	if b.ExportSHA256() != pinned {
		t.Fatal("export framing lost")
	}
	now := b.rows[0].at
	data, end, err := b.Segment(start, now)
	if err != nil || end.NextSequence != 3 {
		t.Fatalf("segment: %v", err)
	}
	if err = b.VerifySegment(data, start, end, now, pinned); err != nil {
		t.Fatal(err)
	}
	oneDelivery, err := ReadScoped(strings.NewReader(strings.TrimPrefix(input, sample)), fixture)
	if err != nil || oneDelivery.VerifySegment(data, start, end, now, pinned) == nil {
		t.Fatal("missing redelivery did not change the export binding")
	}
	prefix := b
	prefix.rows = b.rows[:1]
	short, early, err := prefix.Segment(start, now)
	if err != nil {
		t.Fatal(err)
	}
	if b.VerifySegment(short, start, end, now, pinned) == nil || b.VerifySegment(short, start, early, now, pinned) == nil ||
		b.VerifySegment(data[:len(data)-1], start, end, now, pinned) == nil || b.VerifySegment(data, start, end, now.Add(time.Nanosecond), pinned) == nil {
		t.Fatal("incomplete or re-timed segment accepted")
	}
	damaged := bytes.Clone(data)
	damaged[len(data)/2] ^= 1
	if b.VerifySegment(damaged, start, end, now, pinned) == nil {
		t.Fatal("corrupt frame accepted")
	}
	other := fixture
	other.Account = "second"
	sibling, err := ReadScoped(strings.NewReader(input), other)
	if err != nil || sibling.VerifySegment(data, start, end, now, pinned) == nil {
		t.Fatal("different account accepted")
	}
}

func TestBarracudaCorrelationRequiresIndependentScope(t *testing.T) {
	b, err := ReadScoped(strings.NewReader(sample), fixture)
	if err != nil {
		t.Fatal(err)
	}
	r := b.rows[0]
	lock := Lock{Scope: fixture, Kind: "client_ip", LogID: "row-1", PayloadSHA256: r.original, Attack: r.attack, Client: r.client, At: r.at, Until: r.at.Add(time.Hour)}
	if _, err := b.Correlate(lock); err != nil {
		t.Fatal(err)
	}
	for _, change := range []func(*Lock){
		func(l *Lock) { l.Scope.Account = "different" }, func(l *Lock) { l.Scope.Endpoint = "different" }, func(l *Lock) { l.Scope.Application = "different" },
		func(l *Lock) { l.Kind = "fingerprint" }, func(l *Lock) { l.LogID = "row-2" }, func(l *Lock) { l.Attack = "other" },
		func(l *Lock) { l.At = l.At.Add(time.Nanosecond) }, func(l *Lock) { l.PayloadSHA256 = "" }, func(l *Lock) { l.Client = l.Client.Next() },
		func(l *Lock) { l.Until = l.At },
	} {
		changed := lock
		change(&changed)
		if _, err := b.Correlate(changed); err == nil {
			t.Fatal("unrelated lock accepted")
		}
	}
	if _, err := ReadScoped(strings.NewReader(sample+strings.Replace(sample, "shop", "other", 1)), fixture); err == nil {
		t.Fatal("mixed scopes")
	}
	plain, err := Read(strings.NewReader(sample))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := plain.Correlate(lock); err == nil {
		t.Fatal("no independent account binding")
	}
	for _, pair := range []string{"DENY|None", "LOG|Locked", "WARNING|Locked"} {
		noLock, err := ReadScoped(strings.NewReader(strings.Replace(sample, "DENY|Locked", pair, 1)), fixture)
		if err != nil {
			t.Fatal(err)
		}
		lock.PayloadSHA256 = noLock.rows[0].original
		if _, err := noLock.Correlate(lock); err == nil {
			t.Fatal("unexpected IP lock")
		}
	}
}

func TestBarracudaPreviewHonorsCoverageAndOriginalDeadline(t *testing.T) {
	// Synthetic public unicast values stay entirely inside the pure target policy.
	ip := netip.AddrFrom4([4]byte{23, 42, 18, 77})
	start := time.Date(2026, 1, 2, 13, 0, 0, 0, time.UTC)
	m := Match{client: ip, start: start, end: start.Add(time.Hour)}
	policy := utils.FirewallTargetPolicy{IsWhitelisted: func(string) (bool, error) { return false, nil }}
	clear := Coverage{Complete: true}
	now := start.Add(2 * time.Minute)
	p, err := m.Review(now, 3600, policy, clear)
	if err != nil || p.AlreadyCovered || p.RemainingSeconds != 3480 || !p.Deadline.Equal(m.end) {
		t.Fatal("incorrect initial deadline")
	}
	for _, c := range []Coverage{
		{Complete: true, Prefixes: []netip.Prefix{netip.PrefixFrom(ip, 32)}},
		{Complete: true, Prefixes: []netip.Prefix{netip.PrefixFrom(ip, 24).Masked()}},
		{Complete: true, Intervals: []Interval{{ip.Prev(), ip.Next()}}},
	} {
		got, err := m.Review(now.Add(5*time.Minute), 1800, policy, c)
		if err != nil || !got.AlreadyCovered || got.RemainingSeconds != 1380 || !got.Deadline.Equal(start.Add(30*time.Minute)) {
			t.Fatal("duplicate or moving deadline")
		}
	}
	for _, c := range []Coverage{{}, {Complete: true, Intervals: []Interval{{ip.Next(), ip}}}, {Complete: true, Prefixes: []netip.Prefix{netip.PrefixFrom(ip, 26)}}} {
		if _, err := m.Review(now, 3600, policy, c); err == nil {
			t.Fatal("ambiguous coverage")
		}
	}
	for _, at := range []time.Time{start.Add(-time.Second), m.end.Add(-time.Millisecond), m.end} {
		if _, err := m.Review(at, 3600, policy, clear); err == nil {
			t.Fatal("invalid lifetime")
		}
	}
	for _, p := range []utils.FirewallTargetPolicy{{}, {LocalAddresses: []netip.Addr{ip}, IsWhitelisted: policy.IsWhitelisted},
		{IsWhitelisted: func(string) (bool, error) { return true, nil }}, {IsWhitelisted: func(string) (bool, error) { return false, errors.New("unavailable") }},
		{ProtectedPrefixes: []netip.Prefix{netip.PrefixFrom(ip, 32)}, IsWhitelisted: policy.IsWhitelisted}} {
		if _, err := m.Review(now, 3600, p, clear); err == nil {
			t.Fatal("unverified or excluded client")
		}
	}
}

func TestScopedIPv6LockPreview(t *testing.T) {
	// No network contact. Exercise both ends of a synthetic IPv6 interval.
	client := netip.AddrFrom16([16]byte{0x26, 0x04, 0x25, 0x78, 0x21, 0x17, 0x22, 0x01, 0, 0, 0, 0, 0, 0, 0, 19})
	raw := strings.Replace(sample, "192.0.2.1", client.String(), 1)
	b, err := ReadScoped(strings.NewReader(raw), fixture)
	if err != nil {
		t.Fatal(err)
	}
	start := b.rows[0].at
	lock := Lock{Scope: fixture, Kind: "client_ip", LogID: "row-1", PayloadSHA256: b.rows[0].original, Attack: "rule-7", Client: client, At: start, Until: start.Add(90 * time.Second)}
	m, err := b.Correlate(lock)
	if err != nil {
		t.Fatal(err)
	}
	policy := utils.FirewallTargetPolicy{IsWhitelisted: func(string) (bool, error) { return false, nil }}
	for _, interval := range []Interval{{client.Prev(), client}, {client, client.Next()}} {
		current := Coverage{Complete: true, Intervals: []Interval{interval}}
		got, err := m.Review(start.Add(2*time.Second), 300, policy, current)
		if err != nil || !got.AlreadyCovered || got.RemainingSeconds != 88 || !got.Deadline.Equal(lock.Until) {
			t.Fatal("expected earlier external expiry", err)
		}
	}
}
