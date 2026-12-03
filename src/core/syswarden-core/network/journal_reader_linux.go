//go:build linux

package network

import (
	"bufio"
	"context"
	"errors"
	"io"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
	"syswarden-core/config"
)

// On systemd, consume the original local journal directly. This avoids granting
// the restricted core authority to inspect a more privileged relay process.
// The existing executable/UID grants still apply to every original event.
func usesLocalSystemJournal() (bool, error) {
	access := config.TrustedLogAccess{AuthorityUID: 0}
	fd, _, err := access.OpenParent("/run/systemd/system/.syswarden-readonly-observation")
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, unix.Close(fd)
}

func trustedJournalRead(path string, maximum int64) ([]byte, error) {
	access := config.TrustedLogAccess{AuthorityUID: 0}
	parent, name, err := access.OpenParent(path)
	if err != nil {
		return nil, err
	}
	defer unix.Close(parent)
	fd, _, err := access.OpenFile(parent, name)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), path)
	defer file.Close()
	raw, err := io.ReadAll(io.LimitReader(file, maximum+1))
	if err != nil || int64(len(raw)) > maximum {
		return nil, errors.Join(errors.New("excessive trusted journal input"), err)
	}
	return raw, nil
}
func localJournalIDs() (machine, boot string, err error) {
	raw, err := trustedJournalRead("/etc/machine-id", 33)
	if err != nil {
		return "", "", err
	}
	machine = strings.TrimSuffix(string(raw), "\n")
	raw, err = os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return "", "", err
	}
	boot = strings.ReplaceAll(strings.TrimSuffix(string(raw), "\n"), "-", "")
	if !originalJournalID(machine) || !originalJournalID(boot) {
		return "", "", errors.New("invalid local journal machine or boot identity")
	}
	return machine, boot, nil
}

// The reader's fixed local roots must remain controlled by root. A writable,
// linked or foreign-owned journal cannot supply original-producer authority.
func validateLocalJournalRoots(machine string) error {
	if !originalJournalID(machine) {
		return errors.New("invalid local journal machine")
	}
	access := config.TrustedLogAccess{AuthorityUID: 0}
	files := 0
	for _, base := range []string{"/run/log/journal/", "/var/log/journal/"} {
		path := base + machine
		parent, _, err := access.OpenParent(path + "/.syswarden-readonly-observation")
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		fd, err := unix.Openat(parent, ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
		_ = unix.Close(parent)
		if err != nil {
			return err
		}
		directory := os.NewFile(uintptr(fd), path)
		entries, readErr := directory.ReadDir(4097)
		if readErr != nil && !errors.Is(readErr, io.EOF) {
			_ = directory.Close()
			return readErr
		}
		if len(entries) > 4096 {
			_ = directory.Close()
			return errors.New("local journal inventory exceeds its bound")
		}
		for _, entry := range entries {
			if !strings.HasSuffix(entry.Name(), ".journal") && !strings.HasSuffix(entry.Name(), ".journal~") {
				continue
			}
			file, _, err := access.OpenFile(fd, entry.Name())
			if err != nil {
				_ = directory.Close()
				return err
			}
			if err := unix.Close(file); err != nil {
				_ = directory.Close()
				return err
			}
			files++
		}
		if err := directory.Close(); err != nil {
			return err
		}
	}
	if files == 0 {
		return errors.New("no protected local journal is available")
	}
	return nil
}

func openLocalJournalTool() (*os.File, unix.Stat_t, error) {
	resolved, err := filepath.EvalSymlinks("/usr/bin/journalctl")
	if err != nil {
		return nil, unix.Stat_t{}, err
	}
	access := config.TrustedLogAccess{AuthorityUID: 0}
	parent, name, err := access.OpenParent(resolved)
	if err != nil {
		return nil, unix.Stat_t{}, err
	}
	defer unix.Close(parent)
	fd, _, err := access.OpenFile(parent, name)
	if err != nil {
		return nil, unix.Stat_t{}, err
	}
	file := os.NewFile(uintptr(fd), resolved)
	identity, err := relayExecutableIdentity(file)
	if err != nil {
		_ = file.Close()
		return nil, identity, err
	}
	return file, identity, nil
}

func captureJournalReaderProcess(pid int, tool *os.File, identity unix.Stat_t) (custody *udsRelayCustody, result error) {
	if pid <= 0 || pid > 1<<31-1 {
		return nil, errors.New("invalid native journal reader PID")
	}
	custody = &udsRelayCustody{pid: int32(pid), pidfd: -1, identity: identity}
	held := custody
	defer func() {
		if result != nil {
			result = errors.Join(result, held.Close())
			custody = nil
		}
	}()
	var err error
	custody.pidfd, err = unix.PidfdOpen(pid, 0)
	if err != nil {
		return custody, err
	}
	custody.process, err = os.OpenRoot("/proc/" + strconv.Itoa(pid))
	if err != nil {
		return custody, err
	}
	custody.processDirectory, err = custody.process.Open(".")
	if err != nil {
		return custody, err
	}
	var fs unix.Statfs_t
	if err := unix.Fstatfs(int(custody.processDirectory.Fd()), &fs); err != nil || fs.Type != unix.PROC_SUPER_MAGIC {
		return custody, errors.New("native journal child is not retained procfs")
	}
	custody.executable, err = custody.openExecutable()
	if err != nil {
		return custody, err
	}
	fd, err := unix.FcntlInt(tool.Fd(), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return custody, err
	}
	custody.installed = os.NewFile(uintptr(fd), tool.Name())
	return custody, custody.Revalidate()
}

// Native reader recreation must include fresh records emitted during its gap.
// Never seek before this server session, and never ask the reader for an
// unbounded historical replay. The independent two-clock decoder and retained
// cursor window still authorize or refuse every returned record.
func originalJournalResumeStart(started, now time.Time) time.Time {
	cutoff := now.Add(-maximumSyslogEventAge)
	if started.After(cutoff) {
		return started
	}
	return cutoff
}

func localJournalArguments(grants map[string]uint32, machine, boot string, since time.Time) []string {
	// The native local journal can split a selected non-root service into a
	// root-owned user journal. --system would silently exclude that authorized
	// source. Keep the default local namespace and all protected local journals;
	// exact executable/UID, machine/boot and custody checks still gate effects.
	args := []string{"--follow", "--no-tail", "--since=" + since.UTC().Format("2006-01-02 15:04:05.000000 UTC"), "--no-pager", "--quiet", "--all", "--output=json", "--output-fields=MESSAGE,_EXE,_UID,_PID,_MACHINE_ID,_TRANSPORT", "_MACHINE_ID=" + machine, "_BOOT_ID=" + boot}
	paths := make([]string, 0, len(grants))
	for path := range grants {
		paths = append(paths, path)
	}
	sort.Strings(paths)
	for _, path := range paths {
		args = append(args, "_EXE="+path)
	}
	return args
}

func readOriginalJournalFrames(ctx context.Context, source io.Reader, consume func([]byte) error) error {
	reader := bufio.NewReaderSize(source, 16<<10)
	var frame []byte
	oversized := false
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		chunk, err := reader.ReadSlice('\n')
		if !oversized {
			if len(frame)+len(chunk) > maxWAAPLogLineBytes+8192 {
				frame = nil
				oversized = true
			} else {
				frame = append(frame, chunk...)
			}
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if err != nil {
			return err
		} // Never accept a truncated EOF fragment.
		if !oversized {
			if err := consume(frame); err != nil {
				return err
			}
		}
		frame = nil
		oversized = false
	}
}

func (s *UDSServer) runOriginalJournal(window originalJournalWindow, started time.Time) error {
	if started.IsZero() || window == nil {
		return errors.New("original journal session boundary is absent")
	}
	machine, boot, err := localJournalIDs()
	if err != nil {
		return err
	}
	if err := validateLocalJournalRoots(machine); err != nil {
		return err
	}
	tool, identity, err := openLocalJournalTool()
	if err != nil {
		return err
	}
	defer tool.Close()
	command := exec.CommandContext(s.ctx, "/proc/self/fd/3", localJournalArguments(s.trustedSyslogProducers, machine, boot, originalJournalResumeStart(started, time.Now()))...) // #nosec G204 -- fixed pinned root-owned native tool, fixed options and validated original executable grants
	command.ExtraFiles = []*os.File{tool}
	command.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C", "SYSTEMD_COLORS=0"}
	command.Stderr = io.Discard
	command.WaitDelay = time.Second
	output, err := command.StdoutPipe()
	if err != nil {
		return err
	}
	if err := command.Start(); err != nil {
		_ = output.Close()
		return err
	}
	defer func() { _ = command.Process.Kill(); _ = output.Close(); _ = command.Wait() }()
	custody, err := captureJournalReaderProcess(command.Process.Pid, tool, identity)
	if err != nil {
		return err
	}
	defer custody.Close()
	guard := func() error {
		if err := s.ctx.Err(); err != nil {
			return err
		}
		currentMachine, currentBoot, err := localJournalIDs()
		if err != nil || currentMachine != machine || currentBoot != boot {
			return errors.Join(errors.New("local journal identity changed"), err)
		}
		return errors.Join(custody.Revalidate(), validateLocalJournalRoots(machine))
	}
	clock := func() (time.Time, time.Duration, error) {
		var value unix.Timespec
		if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &value); err != nil {
			return time.Time{}, 0, err
		}
		return time.Now(), time.Duration(value.Sec)*time.Second + time.Duration(value.Nsec), nil
	}
	return readOriginalJournalFrames(s.ctx, output, func(frame []byte) error {
		return s.consumeOriginalJournalFrame(frame, machine, boot, window, guard, clock)
	})
}
func (s *UDSServer) consumeOriginalJournalFrame(frame []byte, machine, boot string, window originalJournalWindow, guard func() error, clock func() (time.Time, time.Duration, error)) error {
	if guard == nil || clock == nil || window == nil {
		return errors.New("original journal custody dependencies are absent")
	}
	now, mono, err := clock()
	if err != nil {
		return err
	}
	event, err := decodeOriginalJournalEvent(frame, s.trustedSyslogProducers, machine, boot, now, mono)
	if err != nil {
		return nil
	}
	if err := guard(); err != nil {
		return err
	}
	// Recheck both freshness clocks after custody inspection and before effects.
	now, mono, err = clock()
	if err != nil {
		return err
	}
	if _, err := decodeOriginalJournalEvent(frame, s.trustedSyslogProducers, machine, boot, now, mono); err != nil {
		return nil
	}
	if window.accept(event.Cursor, now) {
		s.processLogLine(event.Message)
	}
	return nil
}

func (s *UDSServer) readOriginalJournalLoop() {
	defer s.wg.Done()
	window := originalJournalWindow{}
	started := time.Now()
	nextDiagnostic := time.Time{}
	for s.ctx.Err() == nil {
		err := s.runOriginalJournal(window, started)
		if s.ctx.Err() != nil {
			return
		}
		if err != nil && !time.Now().Before(nextDiagnostic) {
			log.Print("[UDS] Original local journal attribution unavailable; input is refused until protected native reader custody is restored.")
			nextDiagnostic = time.Now().Add(time.Minute)
		}
		timer := time.NewTimer(2 * time.Second)
		select {
		case <-s.ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}
