package integrity

import (
	"errors"
	"slices"
	"testing"
	"time"
)

func TestMonitorDrainsChangesDuringCapture(t *testing.T) {
	for _, change := range []string{"write", "replacement", "pressure", "unrelated"} {
		t.Run(change, func(t *testing.T) {
			f := newMonitorFixture(t, 24)
			first := f.scan(t, nil)
			if first.ScanOnly {
				t.Fatal("no live queue")
			}
			f.now = f.now.Add(time.Second)
			ctx := &moveOnCheck{Context: t.Context(), move: func() {
				const file = "monitored.conf"
				switch change {
				case "replacement":
					captureWrite(t, f.files, "other", []byte("synthetic-original"))
					if err := f.files.Rename("other", file); err != nil {
						t.Fatal(err)
					}
				case "unrelated":
					captureWrite(t, f.files, "other", []byte("unrelated"))
				case "pressure":
					captureWrite(t, f.files, "other", []byte("noise"))
					for range 300 {
						if f.files.Rename("other", "noise") != nil || f.files.Rename("noise", "other") != nil {
							t.Fatal("could not exercise the bounded drain")
						}
					}
					fallthrough
				default:
					captureWrite(t, f.files, file, []byte("drift during scan"))
				}
			}}
			out, err := f.m.Reconcile(ctx, first.Head, nil)
			if change == "unrelated" {
				if err != nil || !out.Complete || out.Hints != (Hints{}) || len(out.Changes) != 0 {
					t.Fatal("unrelated hint invalidated the scan", err)
				}
				return
			}
			lost := change != "write"
			if !errors.Is(err, ErrCaptureChanged) || out.Complete || !out.Scanned || !out.NextScan.IsZero() ||
				out.PrivateFiles() != nil || out.Changes != nil || out.ObservationSHA256 != "" ||
				out.Hints != (Hints{Dirty: true, Invalidated: lost, Overflow: change == "pressure"}) || out.ScanOnly != lost {
				t.Fatal("released a comparison despite a selected change or loss", err)
			}
			retry := f.scan(t, nil)
			replaced := change == "replacement"
			if retry.ScanOnly || retry.Stale || retry.Hints != (Hints{}) ||
				!slices.Equal(retry.Changes, []Change{{Replaced: replaced, Content: !replaced}}) {
				t.Fatal("retry lost the original change or reused old notifications")
			}
			events := []string{"baseline_proposed", "baseline_approved", "fim_stale", "fim_match"}
			if change == "pressure" {
				events = append(events, "fim_overflow")
			}
			if lost {
				events = append(events, "fim_invalidated", "fim_scan_only")
			}
			f.observations(t, append(events, "fim_incomplete", "fim_drift")...)
		})
	}
}

type interruptedWatch struct {
	calls     int
	failClose bool
}

func (w *interruptedWatch) drain() (Hints, error) {
	w.calls++
	if w.calls == 1 {
		return Hints{Dirty: true}, nil
	}
	return Hints{}, errNotifications
}

func (w *interruptedWatch) close() error {
	if w.failClose {
		return errNotifications
	}
	return nil
}

func TestMonitorPostCaptureReadFailure(t *testing.T) {
	for _, failClose := range []bool{false, true} {
		f := newMonitorFixture(t, 16)
		first := f.scan(t, nil)
		if err := f.m.state.dropWatch(); err != nil {
			t.Fatal(err)
		}
		watch := &interruptedWatch{failClose: failClose}
		f.m.state.watch = watch
		got, err := f.m.Poll(t.Context(), first.Head, nil)
		if !errors.Is(err, errNotifications) || watch.calls != 2 || !got.ScanOnly || !got.Hints.Invalidated ||
			got.PrivateFiles() != nil || got.Complete || !got.NextScan.IsZero() {
			t.Fatal("watch read failure released an observation", err)
		}
		f.observations(t, "baseline_proposed", "baseline_approved", "fim_stale", "fim_match",
			"fim_invalidated", "fim_scan_only", "fim_incomplete")
		if failClose {
			if _, err := f.m.Poll(t.Context(), first.Head, nil); !errors.Is(err, ErrMonitor) {
				t.Fatal("monitor survived a failed watch close", err)
			}
		} else if retry := f.scan(t, nil); retry.ScanOnly || len(retry.Changes) != 0 {
			t.Fatal("monitor did not replace the failed watch")
		}
	}
}
