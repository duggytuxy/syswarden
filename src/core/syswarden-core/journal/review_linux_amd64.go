package journal

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
	contracts "syswarden-core/contracts/v5"
)

// ReviewSchema identifies one sealed, historical read request.
const ReviewSchema = "syswarden.journal-review.v1"

// CompareSchema authorizes a match result only, never receipt delivery.
const CompareSchema = "syswarden.journal-compare.v1"

// ReviewGrant carries one short-lived historical read. The launcher must resolve both anchors, the authority and the directory
// independently of the segment. Seals protect transport, not issuer identity.
type ReviewGrant struct {
	Schema        string
	Device, Inode uint64
	Segment       string
	From, Until   int64
	Trust         contracts.JournalExportContext
}

func reviewInput(file *os.File, directory bool) (syscall.Stat_t, bool) {
	var zero syscall.Stat_t
	info, err := file.Stat()
	if err != nil {
		return zero, false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || int64(st.Uid) != int64(os.Geteuid()) {
		return zero, false
	}
	flags, err := unix.FcntlInt(file.Fd(), unix.F_GETFL, 0)
	if err != nil || flags&(unix.O_ACCMODE|unix.O_PATH|unix.O_APPEND) != unix.O_RDONLY {
		return zero, false
	}
	stamp := *st
	stamp.Atim = syscall.Timespec{}
	if directory {
		return stamp, stamp.Mode == unix.S_IFDIR|0700 && stamp.Nlink > 0
	}
	pos, err := file.Seek(0, io.SeekCurrent)
	if err != nil || pos != 0 || stamp.Mode != unix.S_IFREG|0400 || stamp.Nlink != 0 || stamp.Size < 1 || stamp.Size > 8192 {
		return zero, false
	}
	seals, err := unix.FcntlInt(file.Fd(), unix.F_GET_SEALS, 0)
	return stamp, err == nil && seals&authorityLaunchSeals == authorityLaunchSeals
}

// Require a dedicated, empty, anonymous pipe for one bounded receipt. No
// named FIFO, terminal, service log or journal file is an output target.
func reviewPipe(file *os.File) (syscall.Stat_t, bool) {
	var zero syscall.Stat_t
	info, err := file.Stat()
	if err != nil {
		return zero, false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st.Mode&unix.S_IFMT != unix.S_IFIFO || int64(st.Uid) != int64(os.Geteuid()) {
		return zero, false
	}
	flags, err := unix.FcntlInt(file.Fd(), unix.F_GETFL, 0)
	if err != nil || flags&unix.O_ACCMODE != unix.O_WRONLY {
		return zero, false
	}
	raw, err := file.SyscallConn()
	if err != nil {
		return zero, false
	}
	valid := false
	err = raw.Control(func(fd uintptr) {
		var fs unix.Statfs_t
		if unix.Fstatfs(int(fd), &fs) != nil || fs.Type != unix.PIPEFS_MAGIC {
			return
		}
		queued, qerr := unix.IoctlGetInt(int(fd), unix.TIOCINQ)
		valid = qerr == nil && queued == 0
	})
	return *st, err == nil && valid
}

// ReviewPublication opens one historical checkpoint under the journal lock.
// The caller owns all descriptors and is responsible for a private recipient.
// A receipt is not a live verdict or permission to advance continuity.
func ReviewPublication(directory, grant, output *os.File, now func() time.Time) bool {
	return reviewHistorical(directory, grant, output, nil, now)
}

// ComparePublication checks the complete sealed receipt against a fresh
// authenticated read, without emitting a replacement or moving any cursor.
// The caller supplies an independent comparison grant and owns all handles.
func ComparePublication(directory, grant, receipt *os.File, now func() time.Time) bool {
	return reviewHistorical(directory, grant, nil, receipt, now)
}

func reviewHistorical(directory, grant, output, candidate *os.File, now func() time.Time) bool {
	if directory == nil || grant == nil || (output == nil) == (candidate == nil) ||
		now == nil || os.Getuid() != os.Geteuid() || os.Getgid() != os.Getegid() {
		return false
	}
	dir, ok := reviewInput(directory, true)
	if !ok {
		return false
	}
	auth, ok := reviewInput(grant, false)
	if !ok {
		return false
	}
	schema := ReviewSchema
	check := func() (syscall.Stat_t, bool) { return reviewPipe(output) }
	if candidate != nil {
		schema = CompareSchema
		check = func() (syscall.Stat_t, bool) { return reviewInput(candidate, false) }
	}
	channel, ok := check()
	if !ok || (candidate != nil && channel.Size > contracts.MaxJournalExportBytes) {
		return false
	}
	data := make([]byte, auth.Size+1)
	n, err := grant.ReadAt(data, 0)
	if err != io.EOF || int64(n) != auth.Size {
		return false
	}
	var g ReviewGrant
	if json.Unmarshal(data[:n], &g) != nil || g.Schema != schema ||
		g.Device != dir.Dev || g.Inode != dir.Ino || g.From <= 0 || g.Until <= g.From || g.Until-g.From > 60 {
		return false
	}
	raw, err := json.Marshal(g)
	if err != nil || !bytes.Equal(raw, data[:n]) {
		return false
	}
	sample := time.Now()
	start := now().UTC()
	if start.Unix() < g.From || start.Unix() >= g.Until {
		return false
	}
	identity, err := ObservePublication(directory, g.Segment)
	if err != nil {
		return false
	}
	// Keep cooperating writers out until handoff, including the final clock,
	// grant and destination checks. Only the reader owns the directory lock.
	limits := Limits{MaxBytes: g.Trust.MaxBytes, MaxFrames: g.Trust.MaxFrames}
	reader, err := acquire(directory, g.Segment, g.Trust.Source.Anchor.Cursor, limits, false)
	if err != nil {
		return false
	}
	// Close is idempotent. A refusal must release the lease too.
	defer func() { _ = reader.Close() }()
	publication, err := reader.exportPublication(g.Trust)
	if err != nil {
		return false
	}
	receipt := publication.receipt
	if len(receipt) == 0 || len(receipt) > contracts.MaxJournalExportBytes {
		return false
	}
	if candidate != nil {
		// exportPublication has already authenticated both anchors and
		// produced the canonical bytes. Never parse candidate fields as trust.
		data := make([]byte, len(receipt)+1)
		n, err := candidate.ReadAt(data, 0)
		if err != io.EOF || n != len(receipt) || !bytes.Equal(data[:n], receipt) {
			return false
		}
	}
	finish := time.Now()
	end := now().UTC()
	if end.Before(start) || end.Unix() >= g.Until {
		return false
	}
	if after, ok := reviewInput(directory, true); !ok || after != dir {
		return false
	}
	if after, ok := reviewInput(grant, false); !ok || after != auth {
		return false
	}
	if after, ok := check(); !ok || after != channel {
		return false
	}
	// Finish both closes before releasing any bytes. An output stall must
	// never hold the cooperating writer lock.
	if !identity.Matches(directory, g.Segment) || reader.Close() != nil ||
		time.Since(sample) >= time.Unix(g.Until, 0).Sub(start) ||
		time.Since(finish) >= time.Unix(g.Until, 0).Sub(end) {
		return false
	}
	if candidate != nil {
		return true
	}
	n, err = output.Write(receipt)
	return err == nil && n == len(receipt)
}
