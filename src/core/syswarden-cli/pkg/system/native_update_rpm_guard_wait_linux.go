//go:build linux

package system

import (
	"context"
	"errors"
	"regexp"
	"time"

	"golang.org/x/sys/unix"
)

// These are native C-locale RPM diagnostics. Keep each match on one line.
var rpmGuardScriptletFailure = regexp.MustCompile(`%[[:alnum:]_]+\([^)\r\n]+\)[ \t]+scriptlet failed([,.:[:space:]]|$)|Error in [[:alnum:]_]+ scriptlet in rpm package[ \t]`)

// Wait establishes owned-process termination and checks its bounded diagnostics.
// Exit zero cannot establish transaction effects, trigger safety, native lock
// continuity, terminal database validity or product acceptance.
func (g *nativeRPMGuardProcess) Wait(ctx context.Context) (exit int, result error) {
	exit = -1
	if ctx == nil {
		return exit, g.Close(context.Background(), errors.New("RPM guard wait context is absent"))
	}
	if _, bounded := ctx.Deadline(); !bounded {
		return exit, g.Close(ctx, errors.New("RPM guard wait requires a bounded context"))
	}
	if g == nil || g.closed || !g.authorized || g.command == nil || g.command.Process == nil || g.capture == nil || g.join == nil || g.releaseCreator == nil {
		return exit, g.Close(ctx, errors.New("RPM guard wait lacks its authorized owned child"))
	}
	command := g.command
	// Poll without reaping. This retains the original child's process identity
	// until every cancellation callback and group signal has completed, and
	// avoids a blocking wait goroutine that could outlive cancellation.
	for {
		if result = ctx.Err(); result != nil {
			break
		}
		var status unix.Siginfo
		err := unix.Waitid(unix.P_PID, command.Process.Pid, &status, unix.WEXITED|unix.WNOWAIT|unix.WNOHANG, nil)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			result = errors.Join(errors.New("RPM guard original child ownership was lost"), err)
			break
		}
		if status.Signo == int32(unix.SIGCHLD) {
			break
		}
		if status.Signo != 0 {
			result = errors.New("RPM guard wait returned an unrelated child event")
			break
		}
		timer := time.NewTimer(10 * time.Millisecond)
		select {
		case <-ctx.Done():
			if !timer.Stop() {
				<-timer.C
			}
		case <-timer.C:
		}
	}
	g.join()
	g.join = nil
	result = finishAPKNativeProcess(ctx, command, g.capture, result)
	g.command = nil
	g.captureDrained = true
	if command.ProcessState != nil {
		exit = command.ProcessState.ExitCode()
	}
	if g.output.overflow {
		result = errors.Join(result, errors.New("RPM diagnostics exceeded their retained bound"))
	}
	if rpmGuardScriptletFailure.Match(g.output.Bytes()) {
		result = errors.Join(result, errors.New("RPM reported a failed scriptlet"))
	}
	if exit != 0 && result == nil {
		result = errors.New("RPM guard did not terminate successfully")
	}
	return exit, g.Close(ctx, result)
}
