//go:build linux && amd64

package integrity

import (
	"bytes"
	"errors"
	"slices"
	"testing"
	"time"
)

func TestIntegrityReviewInputsRemainStable(t *testing.T) {
	for _, step := range []string{"propose", "approve"} {
		for _, change := range []string{"selection", "operator key", "document", "signature"} {
			if step == "propose" && (change == "document" || change == "signature") {
				continue
			}
			t.Run(step+"/"+change, func(t *testing.T) {
				f := newApproval(t, 12)
				var document, signature []byte
				if step == "approve" {
					document, signature = f.proposal(t)
				}
				source := f.auth
				source.Scope.Paths = slices.Clone(source.Scope.Paths)
				source.PublicKey = bytes.Clone(source.PublicKey)
				doc, sig := bytes.Clone(document), bytes.Clone(signature)
				ctx := &moveOnCheck{Context: t.Context(), move: func() {
					switch change {
					case "selection":
						source.Scope.Paths[0] = "changed.conf"
					case "operator key":
						source.PublicKey[0] ^= 1
					case "document":
						doc[0] ^= 1
					case "signature":
						sig[0] ^= 1
					}
				}}
				copySession := f.session
				if step == "propose" {
					if proposal, err := f.session.Propose(ctx, f.dir, source); proposal != nil || !errors.Is(err, ErrApproval) {
						t.Fatal("released a proposal after changed authority", err)
					}
					f.observations(t, "baseline_rejected")
				} else {
					if head, err := f.session.Approve(ctx, f.dir, doc, sig, source); head != (Head{}) || !errors.Is(err, ErrApproval) {
						t.Fatal("accepted changed review inputs", err)
					}
					f.observations(t, "baseline_proposed", "baseline_rejected")
					if got, err := copySession.Approve(t.Context(), f.dir, document, signature, f.auth); !errors.Is(err, ErrPending) || got != (Head{}) {
						t.Fatal("restoring the original inputs revived approval", err)
					}
				}
				if got, _, err := copySession.Current(); err != nil || got != f.before {
					t.Fatal("refusal changed the protected head", err)
				}
				fresh, proof := f.proposal(t)
				if bytes.Equal(fresh, document) {
					t.Fatal("reused a challenge")
				}
				if _, err := f.session.Approve(t.Context(), f.dir, fresh, proof, f.auth); err != nil {
					t.Fatal("fresh review failed", err)
				}
			})
		}
	}
}

func TestActiveScanUsesClockAfterDrain(t *testing.T) {
	for _, mode := range []string{"scheduled", "dirty", "overflow", "rollback", "full interval"} {
		t.Run(mode, func(t *testing.T) {
			f := newMonitorFixture(t, 16)
			first := f.scan(t, nil)
			hints := Hints{Dirty: mode != "scheduled", Overflow: mode == "overflow" || mode == "rollback"}
			f.hints(t, hints, nil)
			captureWrite(t, f.files, "monitored.conf", []byte("drift during scheduled interval"))
			entered := first.NextScan.Add(-time.Second)
			start := first.NextScan.Add(time.Nanosecond)
			switch mode {
			case "rollback":
				start = entered.Add(-time.Nanosecond)
			case "full interval":
				start = entered.Add(ScanInterval)
			}
			f.now = entered
			f.m.state.now = func() time.Time {
				at := f.now
				f.now = start
				return at
			}
			poll := f.m.Poll
			if mode == "scheduled" {
				poll = f.m.Reconcile
			}
			out, err := poll(t.Context(), first.Head, nil)
			if !out.Stale || out.Hints != hints || out.Head != first.Head {
				t.Fatal("drain hid a late start or a loss signal", err)
			}
			events := []string{"baseline_proposed", "baseline_approved", "fim_stale", "fim_match", "fim_stale"}
			if hints.Overflow {
				events = append(events, "fim_overflow")
			}
			if mode == "rollback" || mode == "full interval" {
				if !errors.Is(err, ErrStale) || out.Scanned || out.Complete || out.PrivateFiles() != nil || !out.NextScan.IsZero() {
					t.Fatal("released coverage after a clock reversal or an exhausted work budget", err)
				}
				if mode == "rollback" {
					if _, err := f.m.Poll(t.Context(), first.Head, nil); !errors.Is(err, ErrMonitor) {
						t.Fatal("clock reversal left a usable monitor")
					}
				} else {
					f.hints(t, Hints{}, nil)
					if retry := f.scan(t, nil); !retry.Stale || !slices.Equal(retry.Changes, []Change{{Content: true}}) {
						t.Fatal("lost drift or renewed coverage after an exhausted drain")
					}
					f.observations(t, append(events, "fim_incomplete", "fim_stale", "fim_drift")...)
					return
				}
				f.observations(t, append(events, "fim_incomplete")...)
				return
			}
			if err != nil || !out.Complete || out.Started != start || out.NextScan != start.Add(ScanInterval) ||
				!slices.Equal(out.Changes, []Change{{Content: true}}) {
				t.Fatal("active scan reused the entry time or missed drift", err)
			}
			f.observations(t, append(events, "fim_drift")...)
		})
	}
}

func TestMonitorDrainBoundary(t *testing.T) {
	for _, mode := range []string{"due", "overdue", "elapsed", "clock reversed", "idle rollback"} {
		t.Run(mode, func(t *testing.T) {
			f := newMonitorFixture(t, 16)
			first := f.scan(t, nil)
			f.hints(t, Hints{}, nil)
			captureWrite(t, f.files, "monitored.conf", []byte("lost notification"))
			f.now = first.NextScan.Add(-time.Second)
			if mode == "elapsed" {
				f.m.state.due.raw = first.NextScan.Add(-500 * time.Millisecond)
			}
			f.m.state.watch = locationDrain{run: func() {
				switch mode {
				case "due":
					f.now = first.NextScan
				case "overdue":
					f.now = first.NextScan.Add(time.Nanosecond)
				case "elapsed":
					f.now = first.NextScan.Add(-200 * time.Millisecond)
				case "clock reversed":
					f.now = f.now.Add(-time.Nanosecond)
				case "idle rollback":
					f.now = f.now.Add(500 * time.Millisecond)
				}
			}}
			out, err := f.m.Poll(t.Context(), first.Head, nil)
			if mode == "idle rollback" {
				if err != nil || out.Scanned || out.Cursor != first.Cursor {
					t.Fatal("unexpected early scan", err)
				}
				f.hints(t, Hints{}, nil)
				f.now = f.now.Add(-time.Nanosecond)
				out, err = f.m.Poll(t.Context(), first.Head, nil)
			}
			if mode == "clock reversed" || mode == "idle rollback" {
				if !errors.Is(err, ErrStale) || !out.Stale || out.Complete || !out.NextScan.IsZero() || out.PrivateFiles() != nil {
					t.Fatal("drain concealed a clock reversal", err)
				}
				if _, err := f.m.Reconcile(t.Context(), first.Head, nil); !errors.Is(err, ErrMonitor) {
					t.Fatal("monitor survived a clock reversal", err)
				}
				f.observations(t, "baseline_proposed", "baseline_approved", "fim_stale", "fim_match", "fim_stale", "fim_incomplete")
				return
			}
			if err != nil || !out.Complete || out.Stale != (mode != "due") || !slices.Equal(out.Changes, []Change{{Content: true}}) ||
				out.Started != f.now || out.NextScan != f.now.Add(ScanInterval) || out.Head != first.Head {
				t.Fatal("drain hid the deadline or unreported drift", err)
			}
			events := []string{"baseline_proposed", "baseline_approved", "fim_stale", "fim_match"}
			if mode != "due" {
				events = append(events, "fim_stale")
			}
			f.observations(t, append(events, "fim_drift")...)
		})
	}
}
