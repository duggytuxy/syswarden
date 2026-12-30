//go:build linux && amd64

package response

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"testing"

	"golang.org/x/sys/unix"
)

func TestResponsePersistenceFailures(t *testing.T) {
	for _, kind := range []string{Block, Isolate, Quarantine} {
		q := attempt(t, kind)
		steps := []Event{started, Applied}
		if kind != Quarantine {
			steps = append(steps, RollbackStarted, RolledBack)
		}
		for _, event := range steps {
			for _, fault := range []string{"no space", "short write", "write error", "file sync", "directory sync", "directory mode"} {
				t.Run(kind+"/"+string(event)+"/"+fault, func(t *testing.T) {
					checkPersistenceFailure(t, q, event, fault)
				})
			}
		}
	}
}

func TestResponseAcknowledgementRequiresStableSync(t *testing.T) {
	for _, event := range []Event{started, Applied, RollbackStarted, RolledBack} {
		for _, change := range []string{"file", "directory"} {
			t.Run(string(event)+"/"+change, func(t *testing.T) {
				d := privateDir(t, "")
				q := attempt(t, Isolate)
				previous, proposal := prepareAppend(t, d, q, event)
				next, _, err := advance(previous, proposal)
				if err != nil {
					t.Fatal(err)
				}
				syncs := 0
				ops := logPersistence{write: unix.Write, sync: func(fd int) error {
					syncs++
					if err := unix.Fsync(fd); err != nil {
						return err
					}
					if change == "file" && syncs == 1 || change == "directory" && syncs == 2 {
						// Simulate a restore that leaves the same bytes and
						// ownership but a different modification timestamp.
						if err := unix.Futimes(fd, []unix.Timeval{{Sec: 1}, {Sec: 1}}); err != nil {
							t.Fatal(err)
						}
					}
					return nil
				}}
				got, err := ops.access(d, previous, &proposal, nil)
				if syncs != 2 || got != (Receipt{}) || !errors.Is(err, ErrCommitUncertain) || !errors.Is(err, ErrHistory) {
					t.Fatal("changed persistence inputs yielded an acknowledgement", err)
				}
				review, err := RecoverReviewed(privateDir(t, d.Name()), q, next.ApprovalDigest(), next.Head(), proposal.At)
				next.reviewOnly = true
				if err != nil || review != next {
					t.Fatal("separate historical comparison lost the complete record", err)
				}
			})
		}
	}
}

func prepareAppend(t *testing.T, d *os.File, q Request, event Event) (Receipt, Observation) {
	t.Helper()
	now := q.Inspection.ObservedAt
	if event == started {
		base, err := q.authorize(now)
		if err != nil {
			t.Fatal(err)
		}
		return base, Observation{
			ApprovalUntil: base.deadline, Event: started, At: now, PlanSHA256: q.Inspection.PlanSHA256,
			EvidenceSHA256: base.ApprovalDigest(), StateSHA256: q.Inspection.StateSHA256,
			OwnershipSHA256: q.Inspection.OwnershipSHA256, AccessPreserved: true,
		}
	}
	r, err := Begin(d, q, now)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range []Event{Applied, RollbackStarted, RolledBack} {
		if step == event {
			return r, observe(r, event)
		}
		r, err = Record(d, r, observe(r, step))
		if err != nil {
			t.Fatal(err)
		}
	}
	t.Fatal("unexpected proposal")
	return Receipt{}, Observation{}
}

// Inject one fault into the actual locked append. Preserve the observed
// bytes and inspect them again through independently reopened handles.
func checkPersistenceFailure(t *testing.T, q Request, event Event, fault string) {
	t.Helper()
	d := privateDir(t, "")
	previous, proposal := prepareAppend(t, d, q, event)
	root, err := os.OpenRoot(d.Name())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	name := slot(previous.plan)
	var prefix []byte
	if event != started {
		prefix, err = root.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
	}
	raw, err := json.Marshal(proposal)
	if err != nil {
		t.Fatal(err)
	}
	head := fingerprint(append([]byte("syswarden.response-record.v1\x00"), raw...))
	frame := append(raw, '\n')
	writes, syncs := 0, 0
	ops := logPersistence{
		write: func(fd int, data []byte) (int, error) {
			writes++
			if writes != 1 || syncs != 0 || !bytes.Equal(data, frame) {
				t.Fatal("unexpected write or proposal")
			}
			switch fault {
			case "no space":
				return 0, unix.ENOSPC
			case "short write":
				return unix.Write(fd, data[:len(data)-1])
			}
			n, err := unix.Write(fd, data)
			if fault == "write error" && err == nil {
				return n, unix.EIO
			}
			return n, err
		},
		sync: func(fd int) error {
			syncs++
			var st unix.Stat_t
			if unix.Fstat(fd, &st) != nil || writes != 1 ||
				syncs == 1 && !trusted(st, unix.S_IFREG|0600) ||
				syncs == 2 && !trusted(st, unix.S_IFDIR|0700) {
				t.Fatal("unexpected sync order")
			}
			if fault == "file sync" && syncs == 1 || fault == "directory sync" && syncs == 2 {
				return unix.EIO
			}
			if fault == "directory mode" && syncs == 2 {
				if err := d.Chmod(0500); err != nil { // #nosec G302 -- [0500] This mode removes directory write during the second sync to verify that persistence reports an uncertain commit.
					t.Fatal(err)
				}
			}
			return unix.Fsync(fd)
		},
	}
	got, err := ops.access(d, previous, &proposal, nil)
	if got != (Receipt{}) || !errors.Is(err, ErrHistory) || !errors.Is(err, ErrCommitUncertain) {
		t.Fatal("persistence failure returned a receipt or lost uncertainty", err)
	}
	wantSyncs, retained, cause := 0, len(frame), error(unix.EIO)
	switch fault {
	case "no space":
		retained, cause = 0, unix.ENOSPC
	case "short write":
		retained, cause = len(frame)-1, io.ErrShortWrite
	case "file sync":
		wantSyncs = 1
	case "directory sync":
		wantSyncs = 2
	case "directory mode":
		wantSyncs, cause = 2, ErrHistory
		if err := d.Chmod(0700); err != nil { // #nosec G302 -- [0700] This mode restores the private directory mode for reopening the history and checking the retained write.
			t.Fatal(err)
		}
	}
	if writes != 1 || syncs != wantSyncs || !errors.Is(err, cause) {
		t.Fatal("unexpected persistence boundary", writes, syncs, err)
	}
	fresh := privateDir(t, d.Name())
	if event == started {
		duplicate, err := Begin(fresh, q, proposal.At)
		if duplicate != (Receipt{}) || !errors.Is(err, ErrHistory) || errors.Is(err, ErrCommitUncertain) {
			t.Fatal("occupied slot confused with a second attempted write", err)
		}
	} else {
		state, err := InspectAcknowledgement(fresh, previous, proposal, proposal.At)
		switch retained {
		case 0:
			if state != PreviousOnly || err != nil {
				t.Fatal("lost the original prefix", err)
			}
		case len(frame):
			if state != ProposedPresent || err != nil {
				t.Fatal("complete proposal missing", err)
			}
		default:
			if state != "" || !errors.Is(err, ErrHistory) || errors.Is(err, ErrCommitUncertain) {
				t.Fatal("partial suffix yielded a diagnosis or write error", err)
			}
		}
	}
	review, err := RecoverReviewed(fresh, q, previous.ApprovalDigest(), head, proposal.At)
	if retained == len(frame) {
		if err != nil || !review.reviewOnly || review.Head() != head || review.phase != event {
			t.Fatal("lost review of complete historical bytes", err)
		}
	} else if !errors.Is(err, ErrHistory) || review != (Receipt{}) {
		t.Fatal("reviewed incomplete bytes", err)
	}
	if data, err := root.ReadFile(name); err != nil || !bytes.Equal(data, append(prefix, frame[:retained]...)) {
		t.Fatal("evidence changed during diagnosis", err)
	}
}
