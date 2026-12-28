package investigation

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"io"
	"math"
	"os"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// TriageGrant is the canonical, independently supplied page authorization.
// It does not authenticate its own issuer.
type TriageGrant struct {
	Schema, Scope, Selection string
	Revision                 uint64
	SHA256                   string
}

type triageViewer struct {
	page, trust *os.File
	now         func() time.Time
}

// FullySealedTriageInput requires immutable bytes, size and execute mode.
func FullySealedTriageInput(seals int) bool {
	const required = unix.F_SEAL_WRITE | unix.F_SEAL_GROW | unix.F_SEAL_SHRINK | unix.F_SEAL_SEAL | unix.F_SEAL_EXEC
	return seals&required == required
}

// Inputs must be distinct stable private files beginning at offset zero.
// A caller-provided digest on the same input as the page is not authority.
func triageInspect(f *os.File, limit int64, sealed bool) (syscall.Stat_t, bool) {
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() < 1 || info.Size() > limit {
		return syscall.Stat_t{}, false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || (st.Uid != 0 && int64(st.Uid) != int64(os.Geteuid())) ||
		(st.Mode != unix.S_IFREG|0400 && st.Mode != unix.S_IFREG|0600) {
		return syscall.Stat_t{}, false
	}
	if sealed {
		seals, err := unix.FcntlInt(f.Fd(), unix.F_GET_SEALS, 0)
		if err != nil || st.Nlink != 0 || st.Mode != unix.S_IFREG|0400 || !FullySealedTriageInput(seals) {
			return syscall.Stat_t{}, false
		}
	} else if st.Nlink != 1 {
		return syscall.Stat_t{}, false
	}
	flags, err := unix.FcntlInt(f.Fd(), unix.F_GETFL, 0)
	if err != nil || flags&(unix.O_ACCMODE|unix.O_PATH|unix.O_APPEND) != unix.O_RDONLY {
		return syscall.Stat_t{}, false
	}
	pos, err := f.Seek(0, io.SeekCurrent)
	meta := *st
	meta.Atim = syscall.Timespec{}
	return meta, err == nil && pos == 0
}

func triageRead(f *os.File, size int64) []byte {
	b := make([]byte, size+1)
	n, err := f.ReadAt(b, 0)
	if err != io.EOF || int64(n) != size {
		return nil
	}
	return b[:n]
}

func triageEmptyPipe(out *os.File) bool {
	raw, err := out.SyscallConn()
	if err != nil {
		return false
	}
	valid := false
	err = raw.Control(func(fd uintptr) {
		var fs unix.Statfs_t
		flags, err := unix.FcntlInt(fd, unix.F_GETFL, 0)
		if err != nil || flags&unix.O_ACCMODE != unix.O_WRONLY || unix.Fstatfs(int(fd), &fs) != nil || fs.Type != unix.PIPEFS_MAGIC {
			return
		}
		queued, err := unix.IoctlGetInt(int(fd), unix.TIOCINQ)
		valid = err == nil && queued == 0
	})
	return err == nil && valid
}

// Only a terminal, a launcher-controlled pipe or a new private regular
// file may receive the report. Compare file metadata again at delivery.
func triageDestination(out *os.File, packaged bool) (syscall.Stat_t, bool) {
	info, err := out.Stat()
	if err != nil {
		return syscall.Stat_t{}, false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return syscall.Stat_t{}, false
	}
	if !info.Mode().IsRegular() {
		// Keep stable device and inode identity across the render. Pipe
		// traffic and terminal output may independently change timestamps.
		identity := syscall.Stat_t{Dev: st.Dev, Ino: st.Ino, Rdev: st.Rdev, Mode: st.Mode, Uid: st.Uid, Gid: st.Gid}
		if info.Mode()&os.ModeNamedPipe != 0 {
			return identity, !packaged || int64(st.Uid) == int64(os.Geteuid()) && triageEmptyPipe(out)
		}
		if info.Mode()&os.ModeCharDevice != 0 {
			fd := out.Fd()
			if fd > math.MaxInt32 {
				return syscall.Stat_t{}, false
			}
			_, err := unix.IoctlGetTermios(int(fd), unix.TCGETS)
			return identity, err == nil
		}
		return syscall.Stat_t{}, false
	}
	offset, err := out.Seek(0, io.SeekCurrent)
	return *st, err == nil && offset == 0 && st.Nlink == 1 && int64(st.Uid) == int64(os.Geteuid()) &&
		st.Mode == unix.S_IFREG|0600 && st.Size == 0
}

// RenderTriage checks the independent page grant and writes only the final
// authorized view. The packaged entry point requires sealed inputs for every
// mode. The standalone reader retains its existing private file protocol.
func RenderTriage(args []string, pageFile, grantFile, out *os.File, clock func() time.Time, requireSeals bool) bool {
	if pageFile == nil || grantFile == nil || out == nil || clock == nil {
		return false
	}
	v := triageViewer{pageFile, grantFile, clock}
	if len(args) == 0 || args[0] != "--trusted-fd=3" {
		return false
	}
	args = args[1:]
	schema := "syswarden.triage-grant.v1"
	pageLimit := int64(512 << 10)
	// This transport requires two anonymous, read-only, fully sealed files.
	// Never fall back to ordinary files if either descriptor lacks a seal.
	sealedBlock := len(args) == 1 && args[0] == "--sealed-block"
	sealed := requireSeals || sealedBlock
	if sealedBlock || len(args) == 1 && args[0] == "--block" {
		schema = "syswarden.block-page-grant.v1"
		pageLimit = MaxBlockPageBytes
		args = nil
	} else if len(args) == 1 && args[0] == "--integrity" {
		schema = "syswarden.integrity-page-grant.v1"
		pageLimit = MaxIntegrityPageBytes
		args = nil
	} else if len(args) > 0 && args[0] == "--coverage" {
		schema = "syswarden.triage-grant.v2"
		args = args[1:]
	}
	filters, err := ParseTriageFilter(args)
	if err != nil {
		return false
	}
	page, ok := triageInspect(v.page, pageLimit, sealed)
	if !ok {
		return false
	}
	trust, ok := triageInspect(v.trust, 1024, sealed)
	if !ok || page.Dev == trust.Dev && page.Ino == trust.Ino {
		return false
	}
	initial, ok := triageDestination(out, requireSeals)
	if !ok {
		return false
	}
	raw, authority := triageRead(v.page, page.Size), triageRead(v.trust, trust.Size)
	var g TriageGrant
	if raw == nil || json.Unmarshal(authority, &g) != nil || g.Schema != schema {
		return false
	}
	encoded, err := json.Marshal(g)
	if err != nil || !bytes.Equal(authority, encoded) {
		return false
	}
	hash, err := hex.DecodeString(g.SHA256)
	if err != nil || len(hash) != 32 || hex.EncodeToString(hash) != g.SHA256 {
		return false
	}
	sample := time.Now()
	start := v.now().UTC()
	var text string
	switch schema {
	case "syswarden.block-page-grant.v1":
		text, err = BlockPageText(raw, [32]byte(hash), g.Scope, g.Selection, g.Revision, start)
	case "syswarden.integrity-page-grant.v1":
		text, err = IntegrityPageText(raw, [32]byte(hash), g.Scope, g.Selection, g.Revision, start, false)
	case "syswarden.triage-grant.v2":
		text, err = filters.CoverageText(raw, [32]byte(hash), g.Scope, g.Selection, g.Revision, start)
	default:
		text, err = filters.Text(raw, [32]byte(hash), g.Scope, g.Selection, g.Revision, start)
	}
	if err != nil {
		return false
	}
	// Check expiry against the already authenticated canonical bytes before
	// handing the rendering to the caller. Never try to recall delivered bytes.
	var interval struct{ Until int64 }
	if json.Unmarshal(raw, &interval) != nil {
		return false
	}
	end := v.now().UTC()
	if end.Before(start) || end.Unix() >= interval.Until {
		return false
	}
	// Recheck all three descriptors after the final clock observation.
	if final, ok := triageInspect(v.page, pageLimit, sealed); !ok || final != page {
		return false
	}
	if final, ok := triageInspect(v.trust, 1024, sealed); !ok || final != trust {
		return false
	}
	if final, ok := triageDestination(out, requireSeals); !ok || final != initial {
		return false
	}
	if requireSeals {
		// Limit a pipe handoff to one atomic Linux PIPE_BUF write.
		if initial.Mode&unix.S_IFMT == unix.S_IFIFO && len(text) > 4096 ||
			time.Since(sample) >= time.Unix(interval.Until, 0).Sub(start) {
			return false
		}
	}
	n, err := out.WriteString(text)
	return err == nil && n == len(text)
}
