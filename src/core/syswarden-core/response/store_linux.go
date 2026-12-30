package response

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"runtime"
	"strings"

	"golang.org/x/sys/unix"
)

const maxHistory = 16 << 10

// One private file per node, epoch and action. Changing the attempt ID
// does not create another slot for the same action.
func slot(p Plan) string {
	id := p.Identity
	return "response-" + fingerprint([]byte(strings.Join([]string{id.ClusterID, id.NodeID, id.Epoch, p.ActionID}, "\x00")))
}

// Begin writes the reviewed intent exactly once. Provision and protect the
// directory independently. The caller serializes critical operations across
// nodes and supplies current grants, time, preconditions and exclusive custody.
func Begin(directory *os.File, request Request, now int64) (Receipt, error) {
	base, err := request.authorize(now)
	if err != nil {
		return Receipt{}, err
	}
	if !base.plan.separateSafeguards() {
		return Receipt{}, ErrApproval
	}
	first := base.intent(now)
	return accessLog(directory, base, &first, nil)
}

// An independent outcome review starts from exactly the same approved
// intent as the writer, without trusting the first record in the log.
func (base Receipt) intent(now int64) Observation {
	return Observation{ApprovalUntil: base.deadline, Event: started, At: now, PlanSHA256: base.planHash, StateSHA256: base.plan.BeforeSHA256,
		EvidenceSHA256: base.approvalHash, OwnershipSHA256: base.plan.OwnershipSHA256, AccessPreserved: true}
}

// Record binds a new observation to the exact previously acknowledged head.
// A lost acknowledgement must be reconciled, never retried as a host action.
func Record(directory *os.File, previous Receipt, o Observation) (Receipt, error) {
	if previous.head == "" || previous.reviewOnly || o.Event == started {
		return Receipt{}, ErrTransition
	}
	return accessLog(directory, previous, &o, nil)
}

// Recover checks the entire committed history against independent protected
// anchors. The bytes on disk cannot select their own expected head or plan.
func Recover(directory *os.File, plan Plan, approvalHash, expectedHead string) (Receipt, error) {
	data, err := EncodePlan(plan)
	if err != nil || !nonzeroPin(approvalHash) || !nonzeroPin(expectedHead) {
		return Receipt{}, ErrHistory
	}
	return accessLog(directory, Receipt{plan: plan, planHash: fingerprint(data), approvalHash: approvalHash, head: expectedHead}, nil, nil)
}

func trusted(st unix.Stat_t, mode uint32) bool {
	return st.Mode == mode && int(st.Uid) == os.Geteuid() && int(st.Gid) == os.Getegid()
}

// watchHistory samples an authorized directory and its exact transaction
// name without opening the entry. Hold an immutable lease throughout. These
// samples can detect a change across callbacks, but cannot authenticate the
// content or replace locked replay against an independent head.
func watchHistory(directory *os.File, p Plan) func() bool {
	if directory == nil || p.Identity.Validate() != nil || !validPlanIDs(p.ActionID) {
		return nil
	}
	name := slot(p)
	type stamp struct{ dir, file unix.Stat_t }
	read := func() (stamp, bool) {
		conn, err := directory.SyscallConn()
		if err != nil {
			return stamp{}, false
		}
		var s stamp
		ok := false
		err = conn.Control(func(fd uintptr) {
			var after unix.Stat_t
			ok = unix.Fstat(int(fd), &s.dir) == nil && trusted(s.dir, unix.S_IFDIR|0700) && s.dir.Nlink > 0 &&
				unix.Fstatat(int(fd), name, &s.file, unix.AT_SYMLINK_NOFOLLOW) == nil &&
				trusted(s.file, unix.S_IFREG|0600) && s.file.Nlink == 1 && s.file.Size > 0 && s.file.Size <= maxHistory &&
				unix.Fstat(int(fd), &after) == nil
			// A read can change access time on either object.
			s.dir.Atim, s.file.Atim, after.Atim = unix.Timespec{}, unix.Timespec{}, unix.Timespec{}
			ok = ok && s.dir == after
		})
		return s, err == nil && ok
	}
	before, ok := read()
	if !ok {
		return nil
	}
	return func() bool {
		after, ok := read()
		return ok && after == before
	}
}

// A read may update access time. A successful sync may also settle
// delayed allocation without changing the file's logical contents.
func persistenceStamp(st unix.Stat_t) unix.Stat_t {
	st.Atim, st.Blocks = unix.Timespec{}, 0
	return st
}

func currentFile(dir int, fd int, name string) (unix.Stat_t, error) {
	var st, named unix.Stat_t
	if unix.Fstat(fd, &st) != nil || !trusted(st, unix.S_IFREG|0600) || st.Nlink != 1 ||
		st.Size < 0 || st.Size > maxHistory || unix.Fstatat(dir, name, &named, unix.AT_SYMLINK_NOFOLLOW) != nil {
		return unix.Stat_t{}, ErrHistory
	}
	st = persistenceStamp(st)
	if st != persistenceStamp(named) {
		return unix.Stat_t{}, ErrHistory
	}
	return st, nil
}

// The two persistence operations are local to one call. This keeps failure
// injection isolated from other transactions, including concurrent readers.
type logPersistence struct {
	write func(int, []byte) (int, error)
	sync  func(int) error
}

func accessLog(directory *os.File, expected Receipt, add *Observation, probe *appendProbe) (Receipt, error) {
	return logPersistence{write: unix.Write, sync: unix.Fsync}.access(directory, expected, add, probe)
}

func (p logPersistence) access(directory *os.File, expected Receipt, add *Observation, probe *appendProbe) (result Receipt, err error) {
	if directory == nil || add != nil && probe != nil {
		return Receipt{}, ErrHistory
	}
	create := add != nil && add.Event == started
	// Run after both closes. A failed close can invalidate an otherwise
	// successful acknowledgement. Even an empty new slot needs review.
	attempted := false
	defer func() {
		if attempted && err != nil {
			result = Receipt{}
			if !errors.Is(err, ErrHistory) {
				err = errors.Join(ErrHistory, err)
			}
			err = errors.Join(ErrCommitUncertain, err)
		}
	}()
	// Open an independent file description so concurrent calls using the same
	// directory handle cannot inadvertently share the advisory lock.
	d, err := unix.Openat(int(directory.Fd()), ".", unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_RDONLY|unix.O_NOFOLLOW, 0)
	runtime.KeepAlive(directory)
	if err != nil {
		return Receipt{}, errors.Join(ErrHistory, err)
	}
	defer func() {
		if e := unix.Close(d); e != nil {
			result, err = Receipt{}, errors.Join(err, ErrHistory, e)
		}
	}()
	var ds unix.Stat_t
	if unix.Fstat(d, &ds) != nil || !trusted(ds, unix.S_IFDIR|0700) || ds.Nlink == 0 ||
		unix.Flock(d, unix.LOCK_EX|unix.LOCK_NB) != nil {
		return Receipt{}, ErrHistory
	}
	flags := unix.O_CLOEXEC | unix.O_NOFOLLOW | unix.O_NONBLOCK | unix.O_NOCTTY
	if add == nil {
		flags |= unix.O_RDONLY
	} else {
		flags |= unix.O_RDWR | unix.O_APPEND
	}
	if create {
		flags |= unix.O_CREAT | unix.O_EXCL
	}
	name := slot(expected.plan)
	// Refuse existing special files before opening them, then bind the descriptor.
	if !create {
		var st unix.Stat_t
		if unix.Fstatat(d, name, &st, unix.AT_SYMLINK_NOFOLLOW) != nil || !trusted(st, unix.S_IFREG|0600) || st.Nlink != 1 {
			return Receipt{}, ErrHistory
		}
	}
	fd, err := unix.Openat(d, name, flags, 0600)
	if err != nil {
		return Receipt{}, errors.Join(ErrHistory, err)
	}
	attempted = create
	defer func() {
		if e := unix.Close(fd); e != nil {
			result, err = Receipt{}, errors.Join(err, ErrHistory, e)
		}
	}()
	st, err := currentFile(d, fd, name)
	if err != nil {
		return Receipt{}, err
	}
	// Creating the slot changes the directory. From here on only the
	// append itself may change the file and no names should change.
	if unix.Fstat(d, &ds) != nil || !trusted(ds, unix.S_IFDIR|0700) || ds.Nlink == 0 {
		return Receipt{}, ErrHistory
	}
	ds = persistenceStamp(ds)
	stable := func() bool {
		last, err := currentFile(d, fd, name)
		var dir unix.Stat_t
		if err != nil || last != st || unix.Fstat(d, &dir) != nil {
			return false
		}
		return persistenceStamp(dir) == ds
	}
	data := make([]byte, st.Size)
	if n, e := unix.Pread(fd, data, 0); e != nil || n != len(data) {
		return Receipt{}, ErrHistory
	}
	r, err := replay(expected, data, probe)
	if err != nil {
		return Receipt{}, err
	}
	if add != nil {
		next, frame, e := advance(r, *add)
		if e != nil {
			return Receipt{}, e
		}
		if len(data)+len(frame) > maxHistory || !stable() {
			return Receipt{}, ErrHistory
		}
		attempted = true
		if n, e := p.write(fd, frame); e != nil || n != len(frame) {
			if n != len(frame) {
				e = errors.Join(io.ErrShortWrite, e)
			}
			return Receipt{}, e
		}
		// A later rewrite of identical bytes need not have reached disk.
		// Bind the acknowledgement to the version presented to fsync.
		st, err = currentFile(d, fd, name)
		if err != nil || st.Size != int64(len(data)+len(frame)) {
			return Receipt{}, ErrHistory
		}
		if e := p.sync(fd); e != nil {
			return Receipt{}, e
		}
		if e := p.sync(d); e != nil {
			return Receipt{}, e
		}
		data = append(data, frame...)
		r = next
	}
	check := make([]byte, len(data)+1)
	n, e := unix.Pread(fd, check, 0)
	if e != nil || n != len(data) || !bytes.Equal(check[:n], data) || !stable() {
		return Receipt{}, errors.Join(ErrHistory, e)
	}
	return r, nil
}

func advance(r Receipt, o Observation) (Receipt, []byte, error) {
	if len(o.Event) > 32 || !nonzeroPin(o.OwnershipSHA256) {
		return Receipt{}, nil, ErrTransition
	}
	next, err := r.step(o)
	if err != nil {
		return Receipt{}, nil, err
	}
	data, err := json.Marshal(o)
	if err != nil {
		return Receipt{}, nil, err
	}
	next.head = fingerprint(append([]byte("syswarden.response-record.v1\x00"), data...))
	return next, append(data, '\n'), nil
}

func replay(expected Receipt, data []byte, probe *appendProbe) (Receipt, error) {
	r := Receipt{plan: expected.plan, planHash: expected.planHash, approvalHash: expected.approvalHash}
	for len(data) > 0 {
		line, rest, found := bytes.Cut(data, []byte{'\n'})
		var o Observation
		if !found || len(line) > 2048 || json.Unmarshal(line, &o) != nil {
			return Receipt{}, ErrHistory
		}
		next, canonical, err := advance(r, o)
		if err != nil || !bytes.Equal(canonical, data[:len(line)+1]) {
			return Receipt{}, ErrHistory
		}
		r = next
		data = rest
		if probe != nil && r.head == expected.head {
			break
		}
	}
	if r.head != expected.head {
		return Receipt{}, ErrHistory
	}
	// Diagnose only the suffix after the protected prefix. Validate the
	// proposal against that replay even if the writer left no new bytes.
	if probe != nil {
		_, frame, err := advance(r, probe.proposed)
		if err != nil {
			return Receipt{}, err
		}
		switch {
		case len(data) == 0:
			probe.state = PreviousOnly
		case bytes.Equal(data, frame):
			probe.state = ProposedPresent
		default:
			return Receipt{}, ErrHistory
		}
	}
	return r, nil
}
