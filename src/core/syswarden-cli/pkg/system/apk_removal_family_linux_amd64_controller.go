//go:build linux && amd64

package system

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"sort"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

type apkRemovalFamilyLaunch struct {
	traceEnding  context.CancelCauseFunc
	Command      *exec.Cmd
	Output       *os.File
	Started      chan int
	Idle         func(apkRemovalFamilyRecord, map[int]*apkRemovalFamilyTask, map[int]int) error
	bootstrap    *apkRemovalFamilyBootstrap
	lockBoundary *apkRemovalFamilyLockBoundary
}

type apkRemovalFamilyJoinRequest struct {
	Native, Helper apkNativeProcess
	Reply          chan apkRemovalFamilyJoinReply
}

type apkRemovalFamilyJoinReply struct {
	Custody *apkRemovalFamilyJoined
	Err     error
}

type apkRemovalFamilyGroup struct {
	Identity apkRemovalFamilyStatus
	Handle   *os.File
}

// Joined custody contains original process handles only, never the native lock
// description. A keeper can pass these handles through an authenticated role
// protocol before taking its separate native-lock custody. A snapshot is not
// continuous supervision; only the still-running family controller owns that.
type apkRemovalFamilyJoined struct {
	Ledger apkRemovalFamilyRecord
	Groups []apkRemovalFamilyGroup
	Tasks  []apkRemovalFamilyStatus
}

func (j *apkRemovalFamilyJoined) Close() error {
	if j == nil {
		return nil
	}
	var result error
	for _, group := range j.Groups {
		result = errors.Join(result, group.Handle.Close())
	}
	j.Groups = nil
	return result
}

type apkRemovalFamilyFinished struct {
	Record apkRemovalFamilyRecord
	Err    error
}

type apkRemovalFamilyController struct {
	traceLifetime     context.Context
	PID               int
	cancel            context.CancelFunc
	done              chan struct{}
	requests          chan apkRemovalFamilyJoinRequest
	nativeRequests    chan apkRemovalFamilyNativeRequest
	lockRequests      chan apkRemovalFamilyLockStopRequest
	firstHookRequests chan apkRemovalFirstHookTraceRequest
	lockBoundary      *apkRemovalFamilyLockBoundary
	once              sync.Once
	final             apkRemovalFamilyFinished
}

// The caller must independently admit the exact executable, argv, output file,
// native runtime and startup inputs. The child must call execAPKRemovalFamilyChildProfile
// before executing native code. This API supplies family custody only and is not
// registered as a CLI command or authorization to dispatch an APK transaction.
// The disposable supervisor must have no other child-creating goroutine.
func startAPKRemovalFamily(ctx context.Context, command *exec.Cmd, output *os.File) (*apkRemovalFamilyController, error) {
	return startAPKRemovalFamilyWithBootstrap(ctx, command, output, nil)
}

func startAPKRemovalFamilyWithBootstrap(ctx context.Context, command *exec.Cmd, output *os.File, bootstrap *apkRemovalFamilyBootstrap) (*apkRemovalFamilyController, error) {
	return startAPKRemovalFamilyWithBoundary(ctx, command, output, bootstrap, nil)
}

func startAPKRemovalFamilyWithBoundary(ctx context.Context, command *exec.Cmd, output *os.File, bootstrap *apkRemovalFamilyBootstrap, boundary *apkRemovalFamilyLockBoundary) (*apkRemovalFamilyController, error) {
	if ctx == nil || command == nil || output == nil {
		return nil, errors.New("APK family launch lacks independently retained inputs")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if _, bounded := ctx.Deadline(); !bounded {
		return nil, errors.New("APK family launch requires a finite operation deadline")
	}
	childCtx, cancel := context.WithCancel(ctx)
	c := &apkRemovalFamilyController{cancel: cancel, done: make(chan struct{}), requests: make(chan apkRemovalFamilyJoinRequest), nativeRequests: make(chan apkRemovalFamilyNativeRequest), lockRequests: make(chan apkRemovalFamilyLockStopRequest), firstHookRequests: make(chan apkRemovalFirstHookTraceRequest), lockBoundary: boundary}
	if boundary != nil {
		if err := boundary.bind(c, output); err != nil {
			cancel()
			return nil, err
		}
	}
	var input *apkRemovalConfirmationInput
	if bootstrap != nil {
		input = bootstrap.input
	}
	if boundary != nil && boundary.input != nil {
		if input != nil && input != boundary.input {
			cancel()
			c.final = apkRemovalFamilyFinished{Record: apkRemovalFamilyRecord{CleanupComplete: true}, Err: errors.New("APK launch input owners differ")}
			close(c.done)
			return nil, c.final.Err
		}
		input = boundary.input
	}
	if input != nil {
		if err := input.bindController(c); err != nil {
			cancel()
			c.final = apkRemovalFamilyFinished{Record: apkRemovalFamilyRecord{CleanupComplete: true}, Err: err}
			close(c.done)
			return nil, err
		}
	}
	traceLifetime, traceEnding := context.WithCancelCause(context.Background())
	c.traceLifetime = traceLifetime
	launch := &apkRemovalFamilyLaunch{traceEnding: traceEnding, Command: command, Output: output, Started: make(chan int, 1), bootstrap: bootstrap, lockBoundary: boundary}
	launch.Idle = func(record apkRemovalFamilyRecord, tasks map[int]*apkRemovalFamilyTask, handles map[int]int) error {
		if boundary != nil {
			select {
			case request := <-c.firstHookRequests:
				reply := boundary.serveFirstHook(childCtx, record, tasks, handles, request)
				request.reply <- reply
				return reply.err
			default:
			}
		}
		if boundary != nil && boundary.held {
			select {
			case request := <-c.lockRequests:
				stop, err := boundary.serveStop(childCtx, record, tasks, handles, request)
				request.Reply <- apkRemovalFamilyLockStopReply{Stop: stop, Err: err}
				return err
			default:
			}
		}
		select {
		case request := <-c.nativeRequests:
			held, err := retainAPKRemovalFamilyNative(childCtx, c, record, tasks, handles, request.Native)
			request.Reply <- apkRemovalFamilyNativeReply{Held: held, Err: err}
			return err
		case request := <-c.requests:
			custody, err := joinAPKRemovalFamily(childCtx, record, tasks, handles, request.Native, request.Helper)
			request.Reply <- apkRemovalFamilyJoinReply{custody, err}
			return err
		default:
			return nil
		}
	}
	go func() {
		record, err := runAPKRemovalFamily(childCtx, launch)
		c.final = apkRemovalFamilyFinished{record, err}
		close(c.done)
		// If family cleanup failed, runAPKRemovalFamily deliberately retained
		// the OS-thread lock. This goroutine must end without doing other work.
	}()
	select {
	case c.PID = <-launch.Started:
		return c, nil
	case <-c.done:
		cancel()
		return nil, errors.Join(errors.New("APK family bootstrap failed"), c.final.Err)
	case <-ctx.Done():
		cleanup, finish := context.WithTimeout(context.Background(), 6*time.Second)
		defer finish()
		final := c.Close(cleanup)
		return nil, errors.Join(ctx.Err(), final.Err)
	}
}

func (c *apkRemovalFamilyController) Join(ctx context.Context, native, helper apkNativeProcess) (*apkRemovalFamilyJoined, error) {
	if c == nil || ctx == nil {
		return nil, errors.New("APK family join lacks live original custody")
	}
	request := apkRemovalFamilyJoinRequest{Native: native, Helper: helper, Reply: make(chan apkRemovalFamilyJoinReply)}
	select {
	case c.requests <- request:
	case <-c.done:
		return nil, errors.Join(errors.New("APK family is already closed"), c.final.Err)
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	// The tracer owns the request once accepted. Receive its bounded reply even
	// if this caller is canceled, then close any duplicated handles on refusal.
	select {
	case reply := <-request.Reply:
		if err := ctx.Err(); err != nil {
			return nil, errors.Join(err, reply.Custody.Close())
		}
		return reply.Custody, reply.Err
	case <-c.done:
		return nil, errors.Join(errors.New("APK family ended before joining original roles"), c.final.Err)
	}
}

// Cancellation never authorizes a new run. Cleanup uses its own finite context;
// timing out leaves an explicit incomplete result and can be observed again.
func (c *apkRemovalFamilyController) Close(cleanup context.Context) apkRemovalFamilyFinished {
	if c == nil {
		return apkRemovalFamilyFinished{}
	}
	c.once.Do(c.cancel)
	if cleanup == nil {
		return apkRemovalFamilyFinished{Err: errors.New("APK family cleanup requires a fresh bounded context")}
	}
	if _, bounded := cleanup.Deadline(); !bounded {
		return apkRemovalFamilyFinished{Err: errors.New("APK family cleanup requires a finite deadline")}
	}
	select {
	case <-c.done:
		return c.final
	case <-cleanup.Done():
		return apkRemovalFamilyFinished{Err: errors.Join(errors.New("APK family cleanup remains incomplete"), cleanup.Err())}
	}
}

func joinAPKRemovalFamily(ctx context.Context, record apkRemovalFamilyRecord, tasks map[int]*apkRemovalFamilyTask, handles map[int]int, native, helper apkNativeProcess) (joined *apkRemovalFamilyJoined, result error) {
	if record.Root != native.PID || helper.ParentPID != native.PID || native.ParentPID != os.Getpid() || record.Options != 0x10005e || !record.BootstrapGateReleased || record.OutputBeforeRelease != "" {
		return nil, errors.New("APK barrier and retained family differ")
	}
	j := &apkRemovalFamilyJoined{}
	defer func() {
		if result != nil {
			result = errors.Join(result, j.Close())
			joined = nil
		}
	}()
	for _, expected := range []apkNativeProcess{native, helper} {
		actual, err := observeAPKNativeProcess(ctx, expected.PID)
		if err != nil || actual != expected {
			return nil, errors.Join(errors.New("APK original family role executable changed"), err)
		}
		if _, ok := handles[expected.PID]; !ok || record.OriginalGroupStarts[expected.PID] != expected.Start {
			return nil, errors.New("APK original family role handle is absent")
		}
	}
	for group, fd := range handles {
		pid, _, err := apkRemovalFamilyPidfdTarget(fd)
		if err != nil || pid != group {
			return nil, errors.Join(errors.New("APK family original process handle changed"), err)
		}
		identity, err := readAPKRemovalFamilyTask(group)
		if err != nil || identity.Start != record.OriginalGroupStarts[group] || identity.TGID != group || identity.Tracer != record.Tracer || identity.NoNewPrivs != 1 || identity.Seccomp != 2 || identity.Filters != 1 {
			return nil, errors.Join(errors.New("APK family original group lost inherited custody"), err)
		}
		entries, err := readAPKRemovalFamilyTasks(group)
		if err != nil {
			return nil, err
		}
		for _, tid := range entries {
			task := tasks[tid]
			if task == nil || !task.Announced || task.WaitingFor != 0 {
				return nil, errors.New("APK family thread lacks joined birth custody")
			}
			actual, err := readAPKRemovalFamilyTask(tid)
			if err != nil || actual.Start != task.Identity.Start || actual.TGID != group || actual.Tracer != record.Tracer || actual.NoNewPrivs != 1 || actual.Seccomp != 2 || actual.Filters != 1 {
				return nil, errors.Join(errors.New("APK family thread lost inherited custody"), err)
			}
			j.Tasks = append(j.Tasks, actual)
		}
		copy, err := unix.FcntlInt(uintptr(fd), unix.F_DUPFD_CLOEXEC, 0)
		if err != nil {
			return nil, err
		}
		j.Groups = append(j.Groups, apkRemovalFamilyGroup{identity, os.NewFile(uintptr(copy), "apk-original-family-group")})
	}
	if len(j.Tasks) != len(tasks) {
		return nil, errors.New("APK family has unresolved or unaccounted tasks")
	}
	sort.Slice(j.Groups, func(i, jj int) bool { return j.Groups[i].Identity.TGID < j.Groups[jj].Identity.TGID })
	sort.Slice(j.Tasks, func(i, jj int) bool { return j.Tasks[i].TID < j.Tasks[jj].TID })
	raw, err := json.Marshal(record)
	if err != nil {
		return nil, err
	}
	if err = json.Unmarshal(raw, &j.Ledger); err != nil {
		return nil, err
	}
	return j, ctx.Err()
}
