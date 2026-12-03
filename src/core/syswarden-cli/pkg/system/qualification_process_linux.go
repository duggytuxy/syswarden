//go:build linux

package system

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

type qualificationProcessCopy struct {
	read, write *os.File
	target      io.Writer
}

type qualificationProcessOutput struct {
	copies  []qualificationProcessCopy
	readers sync.WaitGroup
	done    chan struct{}
	errors  chan error
	writes  sync.Mutex
}

type qualificationProcessWriter struct {
	owner *qualificationProcessOutput
	write io.Writer
	bytes int
}

func (w *qualificationProcessWriter) Write(data []byte) (int, error) {
	w.owner.writes.Lock()
	defer w.owner.writes.Unlock()
	// Production queries already use qualificationBoundedBuffer. Keep the
	// existing bytes.Buffer fixture/caller boundary finite as well.
	if _, memory := w.write.(*bytes.Buffer); memory && w.bytes+len(data) > 16<<20 {
		return 0, errors.New("qualification memory output exceeds its bound")
	}
	written, err := w.write.Write(data)
	w.bytes += written
	return written, err
}

func prepareQualificationProcessOutput(command *exec.Cmd) (*qualificationProcessOutput, error) {
	output := &qualificationProcessOutput{done: make(chan struct{}), errors: make(chan error, 2)}
	for _, destination := range []*io.Writer{&command.Stdout, &command.Stderr} {
		switch target := (*destination).(type) {
		case nil, *os.File:
			// Files, terminals and file pipes remain directly attached. A copy
			// goroutine blocked writing to them could not be joined safely.
			continue
		case *qualificationBoundedBuffer, *bytes.Buffer, *io.PipeWriter:
			read, write, err := os.Pipe()
			if err != nil {
				output.close()
				return nil, err
			}
			output.copies = append(output.copies, qualificationProcessCopy{read, write, target})
			*destination = write
		default:
			output.close()
			return nil, errors.New("qualification output requires a file, bounded memory or internal payload pipe")
		}
	}
	return output, nil
}

func (output *qualificationProcessOutput) start() {
	for _, stream := range output.copies {
		_ = stream.write.Close()
		output.readers.Add(1)
		go func(stream qualificationProcessCopy) {
			defer output.readers.Done()
			_, err := io.Copy(&qualificationProcessWriter{owner: output, write: stream.target}, stream.read)
			if err != nil && !errors.Is(err, os.ErrClosed) {
				output.errors <- err
			}
		}(stream)
	}
	go func() { output.readers.Wait(); close(output.done) }()
}

func (output *qualificationProcessOutput) close() {
	for _, stream := range output.copies {
		_ = stream.read.Close()
		_ = stream.write.Close()
	}
}

func (output *qualificationProcessOutput) finish(prior error) error {
	if prior != nil {
		for _, stream := range output.copies {
			// RPM2CPIO owns this internal pipe producer. Unblock a write before
			// joining it; the bounded parser independently closes its reader.
			if pipe, ok := stream.target.(*io.PipeWriter); ok {
				_ = pipe.CloseWithError(prior)
			}
		}
	}
	output.close()
	<-output.done
	close(output.errors)
	for err := range output.errors {
		prior = errors.Join(prior, err)
	}
	return prior
}

func validateQualificationProcessInput(input io.Reader) error {
	switch value := input.(type) {
	case nil, *os.File:
		return nil
	case *io.SectionReader:
		underlying, offset, size := value.Outer()
		file, ok := underlying.(*os.File)
		if !ok || offset < 0 || size < 0 || size > maxPackageBytes {
			break
		}
		info, err := file.Stat()
		if err == nil && info.Mode().IsRegular() && offset <= info.Size() && size <= info.Size()-offset {
			return nil
		}
	}
	// WaitDelay cannot interrupt an arbitrary Reader blocked inside Read.
	return errors.New("qualification stdin requires a file or a finite regular-file section")
}

func qualificationLeaderExited(pid int) (bool, error) {
	for {
		var info unix.Siginfo
		err := unix.Waitid(unix.P_PID, pid, &info, unix.WEXITED|unix.WNOHANG|unix.WNOWAIT, nil)
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		return info.Signo != 0, err
	}
}

// A retained zombie leader keeps its group ID reserved, so kill(group, 0)
// cannot distinguish it from descendants. Inspect bounded procfs membership
// while the direct child is still unreaped, including closed-stdio descendants.
func qualificationGroupHasPeers(leader int) (bool, error) {
	proc, err := os.OpenRoot("/proc")
	if err != nil {
		return false, err
	}
	defer proc.Close()
	directory, err := proc.Open(".")
	if err != nil {
		return false, err
	}
	defer directory.Close()
	var filesystem unix.Statfs_t
	if err := unix.Fstatfs(int(directory.Fd()), &filesystem); err != nil || filesystem.Type != unix.PROC_SUPER_MAGIC {
		return false, errors.Join(errors.New("qualification process custody requires kernel procfs"), err)
	}
	entries, err := directory.ReadDir(65537)
	if err != nil && !errors.Is(err, io.EOF) || len(entries) > 65536 {
		return false, errors.New("qualification procfs inventory exceeds its bound")
	}
	for _, entry := range entries {
		pid, err := strconv.Atoi(entry.Name())
		if err != nil || pid <= 0 || pid == leader {
			continue
		}
		file, err := proc.OpenFile(entry.Name()+"/stat", os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ESRCH) {
			continue
		}
		if err != nil {
			return false, err
		}
		raw, readErr := io.ReadAll(io.LimitReader(file, 4097))
		closeErr := file.Close()
		if errors.Is(readErr, syscall.ESRCH) {
			continue
		}
		if readErr != nil || closeErr != nil || len(raw) > 4096 {
			return false, errors.Join(errors.New("qualification process metadata is unavailable"), readErr, closeErr)
		}
		end := strings.LastIndex(string(raw), ") ")
		if end < 0 || !strings.HasPrefix(string(raw), entry.Name()+" (") {
			return false, errors.New("qualification process metadata is malformed")
		}
		fields := strings.Fields(string(raw[end+2:]))
		if len(fields) < 3 {
			return false, errors.New("qualification process group metadata is incomplete")
		}
		group, err := strconv.Atoi(fields[2])
		if err != nil {
			return false, err
		}
		if group == leader {
			return true, nil
		}
	}
	return false, nil
}

// runQualificationProcessGroupWith owns the direct child through every group
// signal and reaps it only once, after copy workers have been joined. It accepts
// the existing finite package-reader and internal decoder-pipe boundaries.
// Trusted tools must remain in their original group; kernel stalls and escaped
// external daemons are outside this userspace supervision contract.
func runQualificationProcessGroupWith(ctx context.Context, command *exec.Cmd, signalGroup func(int, syscall.Signal) error) error {
	if ctx == nil || command == nil || signalGroup == nil {
		return errors.New("qualification command or context is unavailable")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := validateQualificationProcessInput(command.Stdin); err != nil {
		return err
	}
	output, err := prepareQualificationProcessOutput(command)
	if err != nil {
		return err
	}
	defer output.close()
	command.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	// Stdin is either a direct file or a finite authenticated file section.
	// Limit the latter's os/exec pipe drain after child termination as well.
	if command.WaitDelay == 0 || command.WaitDelay > qualificationCommandTerminationGrace {
		command.WaitDelay = qualificationCommandTerminationGrace
	}
	if err := command.Start(); err != nil {
		return err
	}
	output.start()
	pid := command.Process.Pid
	owned := true
	observe := func() (bool, error) {
		exited, err := qualificationLeaderExited(pid)
		if err != nil {
			owned = false
			return false, fmt.Errorf("qualification leader custody was lost: %w", err)
		}
		return exited, nil
	}
	signal := func(number syscall.Signal) error {
		if !owned {
			return errors.New("qualification group signal refused without child custody")
		}
		if _, err := observe(); err != nil {
			return err
		}
		return signalGroup(pid, number)
	}
	poll := time.NewTicker(10 * time.Millisecond)
	defer poll.Stop()
	var result error
observeLeader:
	for {
		exited, err := observe()
		if err != nil || exited {
			result = err
			break
		}
		select {
		case <-ctx.Done():
			result = ctx.Err()
			break observeLeader
		case result = <-output.errors:
			break observeLeader
		case <-poll.C:
		}
	}
	if result == nil {
		peers, err := qualificationGroupHasPeers(pid)
		if err != nil {
			result = err
		} else if peers {
			result = errors.New("qualification command left a live descendant process")
		}
	}
	if result == nil {
		timer := time.NewTimer(qualificationCommandTerminationGrace)
		select {
		case <-output.done:
		case <-ctx.Done():
			result = ctx.Err()
		case <-timer.C:
			result = errors.New("qualification descendant retained output descriptors")
		}
		timer.Stop()
	}
	if result != nil && owned {
		result = errors.Join(result, signal(syscall.SIGTERM))
		deadline := time.Now().Add(qualificationCommandTerminationGrace)
		for owned && time.Now().Before(deadline) {
			exited, err := observe()
			peers, peerErr := qualificationGroupHasPeers(pid)
			if err != nil || peerErr != nil {
				result = errors.Join(result, err, peerErr)
				break
			}
			if exited && !peers {
				break
			}
			<-poll.C
		}
	}
	// This final signal also removes descendants that inherited descriptors.
	// The original leader remains unreaped until no group signal can follow.
	if owned {
		result = errors.Join(result, signal(syscall.SIGKILL))
	}
	result = output.finish(result)
	waitErr := command.Wait()
	contextErr := ctx.Err()
	if result == nil && contextErr == nil {
		// Only complete supervision gives the child's exit status authority.
		return waitErr
	}
	return errors.Join(result, waitErr, contextErr)
}
