// Command syswarden-triage renders one private historical fleet or integrity page.
// The trusted local launcher supplies a separate grant on descriptor 3.
package main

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
	"syswarden-tui/pkg/investigation"
)

type grant struct {
	Schema, Scope, Selection string
	Revision                 uint64
	SHA256                   string
}

type viewer struct {
	page, trust *os.File
	now         func() time.Time
}

func main() {
	v := viewer{os.Stdin, os.NewFile(3, "grant"), time.Now}
	if !v.run(os.Args[1:], os.Stdout) {
		os.Exit(1)
	}
}

func fullySealed(seals int) bool {
	const required = unix.F_SEAL_WRITE | unix.F_SEAL_GROW | unix.F_SEAL_SHRINK | unix.F_SEAL_SEAL | unix.F_SEAL_EXEC
	return seals&required == required
}

// Inputs must be distinct stable private files beginning at offset zero.
// A caller-provided digest on the same input as the page is not authority.
func inspect(f *os.File, limit int64, sealed bool) (syscall.Stat_t, bool) {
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
		if err != nil || st.Nlink != 0 || st.Mode != unix.S_IFREG|0400 || !fullySealed(seals) {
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

func read(f *os.File, size int64) []byte {
	b := make([]byte, size+1)
	n, err := f.ReadAt(b, 0)
	if err != io.EOF || int64(n) != size {
		return nil
	}
	return b[:n]
}

// Only a terminal, a launcher-controlled pipe or a new private regular
// file may receive the report. Compare file metadata again at delivery.
func destination(out *os.File) (syscall.Stat_t, bool) {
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
			return identity, true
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

func (v viewer) run(args []string, out *os.File) bool {
	if len(args) == 0 || args[0] != "--trusted-fd=3" {
		return false
	}
	args = args[1:]
	schema := "syswarden.triage-grant.v1"
	pageLimit := int64(512 << 10)
	// This transport requires two anonymous, read-only, fully sealed files.
	// Never fall back to ordinary files if either descriptor lacks a seal.
	sealed := len(args) == 1 && args[0] == "--sealed-block"
	if sealed || len(args) == 1 && args[0] == "--block" {
		schema = "syswarden.block-page-grant.v1"
		pageLimit = investigation.MaxBlockPageBytes
		args = nil
	} else if len(args) == 1 && args[0] == "--integrity" {
		schema = "syswarden.integrity-page-grant.v1"
		pageLimit = investigation.MaxIntegrityPageBytes
		args = nil
	} else if len(args) > 0 && args[0] == "--coverage" {
		schema = "syswarden.triage-grant.v2"
		args = args[1:]
	}
	filters, err := investigation.ParseTriageFilter(args)
	if err != nil {
		return false
	}
	page, ok := inspect(v.page, pageLimit, sealed)
	if !ok {
		return false
	}
	trust, ok := inspect(v.trust, 1024, sealed)
	if !ok || page.Dev == trust.Dev && page.Ino == trust.Ino {
		return false
	}
	initial, ok := destination(out)
	if !ok {
		return false
	}
	raw, authority := read(v.page, page.Size), read(v.trust, trust.Size)
	var g grant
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
	start := v.now().UTC()
	var text string
	switch schema {
	case "syswarden.block-page-grant.v1":
		text, err = investigation.BlockPageText(raw, [32]byte(hash), g.Scope, g.Selection, g.Revision, start)
	case "syswarden.integrity-page-grant.v1":
		text, err = investigation.IntegrityPageText(raw, [32]byte(hash), g.Scope, g.Selection, g.Revision, start, false)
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
	if final, ok := inspect(v.page, pageLimit, sealed); !ok || final != page {
		return false
	}
	if final, ok := inspect(v.trust, 1024, sealed); !ok || final != trust {
		return false
	}
	if final, ok := destination(out); !ok || final != initial {
		return false
	}
	n, err := out.WriteString(text)
	return err == nil && n == len(text)
}
