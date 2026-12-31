package response

import (
	"bytes"
	"io"
	"net/netip"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	v5 "syswarden-core/contracts/v5"
	"syswarden-core/incident"
	"syswarden-core/internal/barracuda"
)

func archived(f barracudaFixture) barracuda.ArchivedWindow {
	return barracuda.ArchivedWindow{Pair: strings.NewReader(f.wire), Segment: bytes.NewReader(f.data),
		Checkpoint: bytes.NewReader(f.checkpoint), Signature: bytes.NewReader(f.signature), Pins: f.pins}
}

func retainedExports(t *testing.T) (barracudaFixture, barracudaFixture, []byte) {
	t.Helper()
	first := makeBarracudaFixture(t, true)
	wire := strings.NewReplacer("T13:00:01Z", "T13:00:06Z", "T13:00:04Z", "T13:00:09Z").Replace(first.wire)
	second := successorFixture(t, first, wire)
	counts, err := barracuda.ReadReplay(strings.NewReader(first.wire + wire))
	if err != nil {
		t.Fatal(err)
	}
	report, err := v5.EncodeBarracudaReplay(counts)
	if err != nil {
		t.Fatal(err)
	}
	return first, second, report
}

func TestBarracudaArchiveReopensEveryPinnedWindow(t *testing.T) {
	a, b, raw := retainedExports(t)
	start, end := a.pins.Context.Anchor, b.pins.Expected
	lock, ref := a.review.Lock, a.review.Event
	a.pair, a.review = barracuda.Pair{}, BarracudaReview{}
	b.pair, b.review = barracuda.Pair{}, BarracudaReview{}
	for _, part := range []string{"valid", "pair", "signature", "trailing", "segment", "late", "checkpoint", "authority", "order", "short", "pin", "count"} {
		t.Run(part, func(t *testing.T) {
			parts := []barracuda.ArchivedWindow{archived(a), archived(b)}
			report := bytes.Clone(raw)
			switch part {
			case "pair":
				parts[1].Pair = strings.NewReader(a.wire)
			case "signature":
				parts[1].Signature = bytes.NewReader(a.signature)
			case "trailing":
				parts[0].Signature = io.MultiReader(parts[0].Signature, strings.NewReader("\n"))
			case "segment":
				parts[1].Segment = bytes.NewReader(b.data[:len(b.data)-1])
			case "late":
				parts[1].Segment = io.MultiReader(parts[1].Segment, iotest.ErrReader(io.ErrUnexpectedEOF))
			case "checkpoint":
				parts[1].Checkpoint = nil
			case "authority":
				parts[1].Pins.Context.Authority.PublicKey = a.pins.Context.Authority.PublicKey
			case "order":
				parts[0], parts[1] = parts[1], parts[0]
			case "short":
				parts = parts[:1]
			case "pin":
				parts[1].Pins.InputSHA256 = a.pins.InputSHA256
			case "count":
				report = report[1:]
			}
			index, err := barracuda.RecoverReplay(report, start, end, parts...)
			record, e := index.Correlate(lock)
			if part == "valid" {
				if err != nil || e != nil || record.Ref != ref || record.CheckpointSHA256 != a.pins.Expected.PreviousSHA256 {
					t.Fatal("lost original record", err, e)
				}
				for _, signer := range []barracuda.Recovery{a.pins, b.pins} {
					if _, err := index.FirstHistory(lock, signer.Context.Authority.PublicKey, a.now); err == nil {
						t.Fatal("journal signer supplied as plan authority")
					}
				}
			} else if err == nil || e == nil {
				t.Fatal("returned partial history")
			}
		})
	}
}

func TestReplayedBlockRequiresCurrentLockAndCoverage(t *testing.T) {
	a, b, raw := retainedExports(t)
	index, err := barracuda.RecoverReplay(raw, a.pins.Context.Anchor, b.pins.Expected, archived(a), archived(b))
	if err != nil {
		t.Fatal(err)
	}
	r := a.review
	link, err := incident.ReviewBarracudaLock(r.History, r.Event, r.Lock)
	if err != nil {
		t.Fatal(err)
	}
	p := playbookFixture(Block, a.now.Unix()-10)
	p.IncidentID, p.IncidentSHA256 = link.IncidentID, link.RevisionSHA256
	p.Scope.OwnerID = "barracuda"
	p.Address = r.Lock.Client.String()
	p.EffectExpiresAt = r.Lock.At.Unix() + int64(r.MaxTTLSeconds)
	p.Scope.TargetSHA256, err = p.TargetDigest()
	if err != nil {
		t.Fatal(err)
	}
	doc, sig, trust := signPlanFixture(t, p)
	if _, err := index.FirstHistory(r.Lock, trust.PublicKey, r.Lock.At.Add(7*time.Second)); err == nil {
		t.Fatal("future checkpoint admitted")
	}
	for _, change := range []string{"none", "unlock", "shortened", "expired", "clock", "ttl", "excluded", "covered", "incomplete", "revoked", "record", "signature", "journal", "lost"} {
		t.Run(change, func(t *testing.T) {
			signature := bytes.Clone(sig)
			calls := 0
			current := func() (BarracudaInspection, time.Time, error) {
				calls++
				at := a.now
				c := BarracudaInspection{Active: true, Lock: r.Lock, Event: r.Event, MaxTTLSeconds: r.MaxTTLSeconds, Targets: r.Targets, Coverage: r.Coverage, Trust: trust}
				if calls == 2 {
					at = at.Add(time.Second)
					switch change {
					case "unlock":
						c.Active = false
					case "shortened":
						c.Lock.Until = c.Lock.Until.Add(-time.Minute)
					case "expired":
						at = time.Unix(p.ExpiresAt, 0)
					case "clock":
						at = a.now.Add(-time.Nanosecond)
					case "ttl":
						c.MaxTTLSeconds++
					case "excluded":
						c.Targets.LocalAddresses = []netip.Addr{c.Lock.Client}
					case "covered":
						c.Coverage.Prefixes = []netip.Prefix{netip.PrefixFrom(c.Lock.Client, 32)}
					case "incomplete":
						c.Coverage.Complete = false
					case "revoked":
						c.Trust.Revoked = true
					case "record":
						c.Event.RecordID = "other"
					case "signature":
						signature[0] ^= 1
					case "journal":
						c.Trust.PublicKey = b.pins.Context.Authority.PublicKey
					case "lost":
						return BarracudaInspection{}, time.Time{}, ErrUntrustedPlan
					}
				}
				return c, at, nil
			}
			got, err := PreviewReplayedBlock(index, doc, signature, current)
			if calls != 2 {
				t.Fatal("missing fresh inspection", err)
			}
			if change == "none" {
				if err != nil || got.Plan != p || got.PlanSHA256 != trust.PlanSHA256 {
					t.Fatal("lost original deadline or proposal", err)
				}
			} else if err == nil || got != (Preview{}) {
				t.Fatal("invalid replay released a preview")
			}
		})
	}
}
