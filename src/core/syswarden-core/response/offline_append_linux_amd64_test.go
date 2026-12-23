//go:build linux && amd64

package response

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"slices"
	"testing"
	"time"
)

func offlineAppendInput(c recoveredAppendCase) (OfflineReview, OfflineAppendPins) {
	a := c.access
	return offlineIncidentInput(c.view, a.IncidentAccess), OfflineAppendPins{
		IncidentPins: a.IncidentPins, Proposed: a.Proposed,
		NextHeadSHA256: a.NextHeadSHA256, NextCapsuleSHA256: a.NextCapsuleSHA256,
	}
}

func TestOfflineReceivedAppendAfterRestart(t *testing.T) {
	for _, tc := range []struct {
		kind  string
		prior []Event
		event Event
	}{
		{Block, []Event{Applied, Verified}, Expired},
		{Block, []Event{Applied}, RollbackStarted},
		{Isolate, []Event{Applied, RollbackStarted}, Failed},
		{Isolate, []Event{Applied, RollbackStarted}, RolledBack},
		{Quarantine, []Event{Applied}, Verified},
	} {
		t.Run(tc.kind+"/"+string(tc.event), func(t *testing.T) {
			c := recoveredAppendFixture(t, tc.kind, tc.event, tc.prior...)
			v, pins := offlineAppendInput(c)
			if encoded, err := json.Marshal(pins); err != nil || string(encoded) != "{}" {
				t.Fatal("proposal escaped its private boundary")
			}
			r, prefix, next := c.received(t)
			for _, f := range []*os.File{prefix, next} {
				if _, err := f.Seek(5, io.SeekStart); err != nil {
					t.Fatal(err)
				}
			}
			start := time.Unix(c.next.at+10, 0)
			resolver := func() (OfflineAppendPins, time.Time, error) { return pins, start, nil }
			// Even two valid signatures cannot establish that the write happened.
			got, err := v.VerifyReceivedAppend(r.Directory, prefix, next, r.Basis, resolver)
			requireNoOfflineIncident(t, got, err)
			if _, err := Record(r.Directory, r.Selection.History, pins.Proposed); err != nil {
				t.Fatal(err)
			}
			r.Directory = privateDir(t, r.Directory.Name())
			r.Reader, r.Selection = nil, Selection{}
			calls := 0
			got, err = v.VerifyReceivedAppend(r.Directory, prefix, next, r.Basis, func() (OfflineAppendPins, time.Time, error) {
				calls++
				return pins, start.Add(time.Duration(calls-1) * time.Second), nil
			})
			if err != nil || calls != 2 || got.History != c.next.State() || !got.Evidence.Authentic || got.Evidence.Complete || got.Evidence.SignedAt != c.next.at {
				t.Fatal("missing or incorrect successor assessment", calls, err)
			}
			independent := v
			independent.HeadSHA256, independent.CapsuleSHA256 = pins.NextHeadSHA256, pins.NextCapsuleSHA256
			want, err := independent.VerifyReceivedIncident(r.Directory, next, r.Basis, func() (IncidentPins, time.Time, error) {
				return pins.IncidentPins, start.Add(time.Second), nil
			})
			if err != nil || got.History != want.History || got.Evidence != want.Evidence || !slices.Equal(got.Explanation, want.Explanation) {
				t.Fatal("disputed and independently verified successor disagree", err)
			}
			for _, f := range []*os.File{prefix, next} {
				if pos, err := f.Seek(0, io.SeekCurrent); err != nil || pos != 5 {
					t.Fatal("changed the transfer cursor", err)
				}
			}
		})
	}
}

func TestOfflineReceivedAppendRefusesAmbiguousHistory(t *testing.T) {
	for _, change := range []string{"same file", "missing successor", "reversed", "proposal", "wrong head", "capsule pin", "damaged", "commitments", "late prefix", "extra observation", "torn history", "hidden gap"} {
		t.Run(change, func(t *testing.T) {
			c := recoveredAppendFixture(t, Quarantine, Applied)
			v, pins := offlineAppendInput(c)
			r, prefix, next := c.received(t)
			if _, err := Record(r.Directory, r.Selection.History, pins.Proposed); err != nil {
				t.Fatal(err)
			}
			root, err := os.OpenRoot(r.Directory.Name())
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = root.Close() }()
			name := slot(c.next.plan)
			read := func() []byte {
				data, err := root.ReadFile(name)
				if err != nil {
					t.Fatal(err)
				}
				return data
			}
			switch change {
			case "same file":
				next = prefix
			case "missing successor":
				next = nil
			case "reversed":
				prefix, next = next, prefix
			case "proposal":
				pins.Proposed.EvidenceSHA256 = fingerprint([]byte("alternate"))
			case "wrong head":
				pins.NextHeadSHA256 = v.HeadSHA256
			case "capsule pin":
				pins.NextCapsuleSHA256 = v.CapsuleSHA256
			case "damaged", "commitments":
				raw := bytes.Clone(c.raw)
				if change == "damaged" {
					raw[len(raw)-1] ^= 1
				} else {
					raw = c.sign(t, c.next, c.next.at, false)
				}
				pins.NextCapsuleSHA256 = fingerprint(raw)
				next = receivedFixture(t, raw)
			case "late prefix":
				raw := c.sign(t, r.Selection.History, c.next.at+1, true)
				v.CapsuleSHA256 = fingerprint(raw)
				prefix = receivedFixture(t, raw)
			case "extra observation":
				if _, err := Record(r.Directory, c.next, observe(c.next, Verified)); err != nil {
					t.Fatal(err)
				}
			case "torn history":
				data := read()
				if err := root.WriteFile(name, data[:len(data)-1], 0600); err != nil {
					t.Fatal(err)
				}
			case "hidden gap":
				r.Basis.RequiredNativeSources = r.Basis.RequiredNativeSources[:1]
			}
			before := read()
			got, err := v.VerifyReceivedAppend(r.Directory, prefix, next, r.Basis, func() (OfflineAppendPins, time.Time, error) {
				return pins, time.Unix(c.next.at+10, 0), nil
			})
			requireNoOfflineIncident(t, got, err)
			if !bytes.Equal(before, read()) {
				t.Fatal("comparison changed disputed history")
			}
		})
	}
}

func TestOfflineReceivedAppendRechecksBothFiles(t *testing.T) {
	for _, change := range []string{"prefix", "successor", "head", "proposal", "trust expired", "approval withdrawn", "journal", "history"} {
		t.Run(change, func(t *testing.T) {
			c := recoveredAppendFixture(t, Isolate, Applied)
			v, pins := offlineAppendInput(c)
			r, prefix, next := c.received(t)
			if _, err := Record(r.Directory, r.Selection.History, pins.Proposed); err != nil {
				t.Fatal(err)
			}
			calls := 0
			got, err := v.VerifyReceivedAppend(r.Directory, prefix, next, r.Basis, func() (OfflineAppendPins, time.Time, error) {
				calls++
				at := time.Unix(c.next.at+10, 0)
				if calls == 2 {
					switch change {
					case "prefix", "successor":
						file := prefix
						if change == "successor" {
							file = next
						}
						if err := file.Chmod(0400); err != nil {
							t.Fatal(err)
						}
					case "head":
						pins.NextHeadSHA256 = v.HeadSHA256
					case "proposal":
						pins.Proposed.At++
					case "trust expired":
						at = time.Unix(v.Trust.Snapshot.FreshUntil, 0)
					case "approval withdrawn":
						return OfflineAppendPins{}, at, ErrApproval
					case "journal":
						replaceWithCopy(t, r.Basis.Directory, r.Basis.Name+".checkpoint")
					case "history":
						replaceWithCopy(t, r.Directory, slot(c.next.plan))
					}
				}
				return pins, at, nil
			})
			if calls != 2 {
				t.Fatal("missed final authorization", calls)
			}
			requireNoOfflineIncident(t, got, err)
		})
	}
}
