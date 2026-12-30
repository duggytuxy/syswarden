package response

import (
	"bytes"
	"crypto/ed25519"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	v5 "syswarden-core/contracts/v5"
	"syswarden-core/incident"
	"syswarden-core/internal/barracuda"
	"syswarden-core/utils"
)

type barracudaFixture struct {
	pair                        barracuda.Pair
	wire                        string
	data, checkpoint, signature []byte
	pins                        barracuda.Recovery
	review                      BarracudaReview
	now                         time.Time
}

func makeBarracudaFixture(t *testing.T, onlyRepeated bool) barracudaFixture {
	t.Helper()
	// No network traffic. Use a synthetic unicast target for the local policy.
	ip := netip.AddrFrom4([4]byte{23, 42, 18, 77})
	row := "swb1|2026-01-02 13:00:00.001 +0000|WF|shop|row-1|" + ip.String() + "|DENY|Locked|rule-7"
	newRow := strings.NewReplacer("row-1", "row-2", "13:00:00", "13:00:02").Replace(row)
	extra := newRow + `\n`
	if onlyRepeated {
		extra = ""
	}
	wire := `{"schema":"syswarden.barracuda-exports.v1","account":"receiver","application":"shop","endpoint":"store","first_received_at":"2026-01-02T13:00:01Z","first":"` + row + `\n","next_received_at":"2026-01-02T13:00:04Z","next":"` + row + `\n` + extra + `"}` + "\n"
	pair, err := barracuda.ReadPair(strings.NewReader(wire))
	if err != nil {
		t.Fatal(err)
	}
	id := playbookFixture(Block, 1).Identity
	zero := strings.Repeat("0", 64)
	begin := v5.JournalCursor{JournalID: "evidence", Identity: id, NextSequence: 1, PreviousSHA256: zero}
	data, end, err := pair.Segment(begin)
	if err != nil {
		t.Fatal(err)
	}
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	pos := func(c v5.JournalCursor) v5.JournalPosition {
		return v5.JournalPosition{NextSequence: strconv.FormatUint(c.NextSequence, 10), PreviousSHA256: c.PreviousSHA256}
	}
	cp := v5.JournalCheckpoint{Schema: v5.JournalCheckpointSchema, CheckpointID: "export-pair", Sequence: "1", KeyID: "archive",
		JournalID: begin.JournalID, Identity: id, PreviousCheckpointSHA256: zero, Start: pos(begin), End: pos(end),
		SegmentBytes: strconv.Itoa(len(data)), RecordedAt: "2026-01-02T13:00:05Z", ClockQuality: "unknown"}
	doc, err := v5.EncodeJournalCheckpoint(cp)
	if err != nil {
		t.Fatal(err)
	}
	msg, err := v5.JournalCheckpointSigningMessage(cp)
	if err != nil {
		t.Fatal(err)
	}
	sig := ed25519.Sign(priv, msg)
	scope := barracuda.Scope{Account: "receiver", Application: "shop", Endpoint: "store"}
	pins := barracuda.Recovery{Scope: scope, InputSHA256: fingerprint([]byte(wire)), Context: v5.JournalCheckpointContext{
		Anchor:    v5.JournalCheckpointAnchor{Cursor: begin, NextSequence: 1, PreviousSHA256: zero},
		Authority: v5.JournalCheckpointAuthority{JournalID: begin.JournalID, Identity: id, KeyID: cp.KeyID, PublicKey: pub, FirstSequence: 1, LastSequence: 1}},
		Expected: v5.JournalCheckpointAnchor{Cursor: end, NextSequence: 2, PreviousSHA256: fingerprint(doc)}}
	h, err := pair.Recover(data, doc, sig, pins)
	if err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 1, 2, 13, 0, 0, 1000000, time.UTC)
	lock := barracuda.Lock{Scope: scope, Kind: "client_ip", LogID: "row-1", PayloadSHA256: fingerprint([]byte(row)), Attack: "rule-7", Client: ip, At: at, Until: at.Add(time.Hour)}
	scan, err := v5.ReadEventJournalSegment(data, v5.JournalReadContext{Start: begin, MaxBytes: v5.MaxJournalScanBytes, MaxFrames: 2}, end)
	if err != nil || len(scan.Records) != pair.Comparison().NewRecords+1 {
		t.Fatal("unexpected frame count", err)
	}
	ref, err := v5.IncidentRecordReferenceFromJSON(v5.ResolvedIncidentRecord{Schema: v5.EventSchema, Identity: id, Data: scan.Records[0].Payload})
	if err != nil {
		t.Fatal(err)
	}
	review := BarracudaReview{History: h, Lock: lock, Event: ref, MaxTTLSeconds: 1800, Coverage: barracuda.Coverage{Complete: true},
		Targets: utils.FirewallTargetPolicy{IsWhitelisted: func(string) (bool, error) { return false, nil }}}
	return barracudaFixture{pair: pair, wire: wire, data: data, checkpoint: doc, signature: sig, pins: pins, review: review, now: at.Add(time.Minute)}
}

func TestBarracudaCheckpointRestoresFirstReceipt(t *testing.T) {
	for _, repeat := range []bool{false, true} {
		f := makeBarracudaFixture(t, repeat)
		reopened, err := barracuda.ReadPair(strings.NewReader(f.wire))
		if err != nil {
			t.Fatal(err)
		}
		h, err := reopened.Recover(f.data, f.checkpoint, f.signature, f.pins)
		if err != nil {
			t.Fatal(err)
		}
		obs, err := h.Correlate(f.review.Lock)
		if err != nil || obs.Ref != f.review.Event || obs.ReceivedAt.Format(time.RFC3339Nano) != "2026-01-02T13:00:01Z" {
			t.Fatal("first receipt changed")
		}
		verifyRefusal := func(b barracuda.Pair, data, doc, sig []byte, pins barracuda.Recovery) {
			t.Helper()
			empty, err := b.Recover(data, doc, sig, pins)
			if err == nil {
				t.Fatal("accepted incomplete recovery")
			}
			if _, err := empty.Correlate(f.review.Lock); err == nil {
				t.Fatal("returned partial recovery")
			}
		}
		verifyRefusal(f.pair, f.data[:len(f.data)-1], f.checkpoint, f.signature, f.pins)
		sig := bytes.Clone(f.signature)
		sig[0] ^= 1
		verifyRefusal(f.pair, f.data, f.checkpoint, sig, f.pins)
		for _, change := range []func(*barracuda.Recovery){
			func(p *barracuda.Recovery) { p.Scope.Account = "different" },
			func(p *barracuda.Recovery) { p.Expected.NextSequence++ },
			func(p *barracuda.Recovery) { p.Context.Anchor.NextSequence++ },
			func(p *barracuda.Recovery) { p.InputSHA256 = fingerprint(f.data) },
		} {
			pins := f.pins
			change(&pins)
			verifyRefusal(f.pair, f.data, f.checkpoint, f.signature, pins)
		}
		// With no new event in the second delivery, changing its receipt
		// time cannot be detected from the journal frames alone.
		changed := strings.Replace(f.wire, "13:00:04Z", "13:00:06Z", 1)
		later, err := barracuda.ReadPair(strings.NewReader(changed))
		if err != nil {
			t.Fatal(err)
		}
		verifyRefusal(later, f.data, f.checkpoint, f.signature, f.pins)
		pins := f.pins
		pins.InputSHA256 = fingerprint([]byte(changed))
		verifyRefusal(later, f.data, f.checkpoint, f.signature, pins)
	}
}

func TestBarracudaIncidentMatchesOneSelectedLock(t *testing.T) {
	f := makeBarracudaFixture(t, false)
	r := f.review
	link, err := incident.ReviewBarracudaLock(r.History, r.Event, r.Lock)
	id, errID := incident.EvaluationIncidentID(f.pins.Expected.Cursor.Identity, r.Event)
	if err != nil || errID != nil || link.IncidentID != id {
		t.Fatal("incident identity changed")
	}
	lock := r.Lock
	lock.Until = lock.Until.Add(-time.Minute)
	changed, err := incident.ReviewBarracudaLock(r.History, r.Event, lock)
	if err != nil || changed.IncidentID != id || changed.RevisionSHA256 == link.RevisionSHA256 {
		t.Fatal("changed lock deadline not distinguished")
	}
	later := lock
	later.LogID = "row-2"
	later.At = later.At.Add(2 * time.Second)
	later.PayloadSHA256 = fingerprint([]byte("swb1|2026-01-02 13:00:02.001 +0000|WF|shop|row-2|" + lock.Client.String() + "|DENY|Locked|rule-7"))
	next, err := r.History.Correlate(later)
	if err != nil || next.Ref == r.Event || next.ReceivedAt.Format(time.RFC3339Nano) != "2026-01-02T13:00:04Z" {
		t.Fatal("lost subsequent record")
	}
	if _, err := incident.ReviewBarracudaLock(r.History, r.Event, later); err == nil {
		t.Fatal("IP reuse joined separate events")
	}
	for _, change := range []func(*barracuda.Lock){
		func(l *barracuda.Lock) { l.Kind = "fingerprint" },
		func(l *barracuda.Lock) { l.Scope.Endpoint = "new-endpoint" },
		func(l *barracuda.Lock) { l.Until = link.Record.RecordedAt },
	} {
		other := r.Lock
		change(&other)
		if _, err := incident.ReviewBarracudaLock(r.History, r.Event, other); err == nil {
			t.Fatal("accepted a different lock")
		}
	}
}

func TestBarracudaSignedBlockIsOnlyAPreview(t *testing.T) {
	f := makeBarracudaFixture(t, false)
	r := f.review
	link, err := incident.ReviewBarracudaLock(r.History, r.Event, r.Lock)
	if err != nil {
		t.Fatal(err)
	}
	p := playbookFixture(Block, f.now.Unix()-10)
	p.IncidentID, p.IncidentSHA256 = link.IncidentID, link.RevisionSHA256
	p.Scope.OwnerID = "barracuda"
	p.Address = r.Lock.Client.String()
	p.EffectExpiresAt = r.Lock.At.Unix() + int64(r.MaxTTLSeconds)
	p.Scope.TargetSHA256, err = p.TargetDigest()
	if err != nil {
		t.Fatal(err)
	}
	doc, sig, trust := signPlanFixture(t, p)
	got, err := r.PreviewBlock(doc, sig, trust, f.now)
	if err != nil || got.Plan != p || got.PlanSHA256 != trust.PlanSHA256 || got.Approval == "" || got.Rollback == "" {
		t.Fatal("missing bounded preview", err)
	}
	for _, change := range []func(*BarracudaReview){
		func(q *BarracudaReview) { q.MaxTTLSeconds-- },
		func(q *BarracudaReview) { q.Lock.Until = q.Lock.Until.Add(time.Minute) },
		func(q *BarracudaReview) { q.History = barracuda.History{} },
		func(q *BarracudaReview) { q.Event.RecordID = "other" },
		func(q *BarracudaReview) { q.Coverage.Complete = false },
		func(q *BarracudaReview) { q.Coverage.Prefixes = []netip.Prefix{netip.PrefixFrom(q.Lock.Client, 32)} },
		func(q *BarracudaReview) { q.Targets.LocalAddresses = []netip.Addr{q.Lock.Client} },
	} {
		q := r
		change(&q)
		if bad, e := q.PreviewBlock(doc, sig, trust, f.now); e == nil || bad != (Preview{}) {
			t.Fatal("invalid context yielded a block")
		}
	}
	for _, change := range []func(*Plan){
		func(q *Plan) { q.Scope.OwnerID = "another" },
		func(q *Plan) { q.Identity.Epoch = "later" },
		func(q *Plan) { q.IncidentSHA256 = fingerprint([]byte("other")) },
		func(q *Plan) { q.EffectExpiresAt++ },
		func(q *Plan) { q.Address = r.Lock.Client.Next().String() },
		func(q *Plan) { q.IssuedAt = link.Record.RecordedAt.Unix() - 1 },
	} {
		proposal := p
		change(&proposal)
		proposal.Scope.TargetSHA256, err = proposal.TargetDigest()
		if err != nil {
			t.Fatal(err)
		}
		body, signature, policy := signPlanFixture(t, proposal)
		if _, e := r.PreviewBlock(body, signature, policy, f.now); e == nil {
			t.Fatal("accepted a different signed proposal")
		}
	}
	if _, err := r.PreviewBlock(doc, sig, trust, time.Unix(p.ExpiresAt, 0)); err == nil {
		t.Fatal("expired proposal")
	}
	sig[0] ^= 1
	if _, err := r.PreviewBlock(doc, sig, trust, f.now); err == nil {
		t.Fatal("changed approval accepted")
	}
}
