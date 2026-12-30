//go:build linux && amd64

package wazuhagent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"time"

	"golang.org/x/sys/unix"
)

const (
	intentName  = "agent-install-request.json"
	outcomeName = "agent-install-result.json"
)

var (
	errPending = errors.New("unresolved Wazuh installation record, preserve the private directory and inspect the native transaction before recovery")
	errStale   = errors.New("the private Wazuh plan changed or expired, review again")
)

// Scope comes from the same configuration capture and exclusive absence
// lease. These digests must stay private. None is an enrollment credential.
type Scope struct {
	Policy  string
	Host    string
	Absence string
}

type review struct {
	Schema     string
	Scope      Scope
	Platform   string
	Family     string
	Package    string
	Version    string
	Archive    artifact
	ValidUntil int64
}

func (r review) encode() ([]byte, string, error) {
	raw, err := json.Marshal(r)
	if err != nil {
		return nil, "", err
	}
	h := sha256.Sum256(raw)
	return raw, hex.EncodeToString(h[:]), nil
}

func makeReview(scope Scope, host Host, now time.Time) (review, error) {
	for _, d := range []string{scope.Policy, scope.Host, scope.Absence} {
		b, err := hex.DecodeString(d)
		if err != nil || len(b) != sha256.Size || hex.EncodeToString(b) != d || d == fmt.Sprintf("%064d", 0) {
			return review{}, errors.New("missing Wazuh review binding")
		}
	}
	a, err := approved(host.Family)
	if err != nil {
		return review{}, err
	}
	validPlatform := (host.Family == "deb" && (host.Platform == "debian-13" || host.Platform == "ubuntu-24.04")) ||
		(host.Family == "rpm" && (host.Platform == "almalinux-10" || host.Platform == "rhel-10"))
	if host.Version != "" || host.ConfigPresent || !validPlatform || now.Unix() <= 0 {
		return review{}, errors.New("first installation requires verified absence")
	}
	return review{"syswarden.wazuh-agent-install.v1", scope, host.Platform, host.Family, "wazuh-agent", nativeVersion, a, now.Truncate(10 * time.Minute).Add(10 * time.Minute).Unix()}, nil
}

// UTC strips Go's process-local monotonic reading. Compare wall times at
// full precision because a backward step can leave the plan digest unchanged.
func (r review) currentSince(previous, now time.Time) bool {
	return !now.UTC().Before(previous.UTC()) && now.Unix() < r.ValidUntil
}

// These records belong to the administrator's private recovery folder. They
// survive package removal and never authorize another operation or a rollback.
func retain(dir *os.File, name string, raw []byte) (*recoveryRecord, error) {
	fd, err := unix.Openat(int(dir.Fd()), name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if err != nil {
		return nil, errPending
	}
	file := os.NewFile(uintptr(fd), name)
	n, writeErr := file.Write(raw)
	var written unix.Stat_t
	if errors.Join(writeErr, file.Sync(), unix.Fstat(fd, &written), dir.Sync()) != nil || n != len(raw) {
		_ = file.Close()
		return nil, errPending
	}
	// Acquire a read-only reference before closing the writer so its inode
	// cannot be recycled between durable creation and the first comparison.
	record, err := openRecord(dir, name)
	closeErr := file.Close()
	if err != nil {
		return nil, err
	}
	if closeErr != nil || !sameRecord(written, record.initial) || !record.matches(dir, raw) {
		_ = record.file.Close()
		return nil, errPending
	}
	return record, nil
}

func recorded(dir *os.File, name string) bool {
	var st unix.Stat_t
	return !errors.Is(unix.Fstatat(int(dir.Fd()), name, &st, unix.AT_SYMLINK_NOFOLLOW), unix.ENOENT)
}

type installer struct {
	inspect        func(context.Context) (Host, error)
	currentRelease func(releaseIdentity) bool
	service        func(context.Context) string
	guard          func(context.Context) error
	stage          func() (*os.File, error)
	copy           func(*os.File, artifact, uint32) (*os.File, error)
	pristine       func(context.Context, string) error
	run            func(context.Context, review, *os.File, bool, func() error) error
	now            func() time.Time
}

// Install only handles the explicitly selected first installation. Its caller
// holds the configuration lease until postflight and durable recording finish.
func Install(ctx context.Context, w io.Writer, scope Scope, approval string, guard func(context.Context) error) error {
	if guard == nil || w == nil || ctx == nil || os.Geteuid() != 0 || os.Getuid() != 0 {
		return errors.New("Wazuh installation requires guarded administrator review")
	}
	probe := hostProbe{lstat: unix.Lstat, run: (*exec.Cmd).Run}
	manager := nativeManager{probe: probe, dispatch: transact}
	return (installer{
		inspect: InspectHost, service: probe.serviceState, guard: guard, stage: openStage,
		currentRelease: func(id releaseIdentity) bool { return id.current(probe) },
		copy:           snapshot, pristine: checkPristine, run: manager.run, now: time.Now,
	}).execute(ctx, w, scope, approval)
}

// Only an independently installed agent may be observed without a stage.
// In that case the stage must remain absent through the second inspection.
func (i installer) checkStage(dir *os.File) error {
	active, err := i.stage()
	if err != nil {
		if dir == nil && errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if dir == nil {
		_ = active.Close()
		return errStale
	}
	a, e1 := dir.Stat()
	b, e2 := active.Stat()
	closeErr := active.Close()
	if e1 != nil || e2 != nil || closeErr != nil || !os.SameFile(a, b) {
		return errStale
	}
	return nil
}

func (i installer) recheckHost(ctx context.Context, before Host, dir *os.File) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := i.guard(ctx); err != nil {
		return err
	}
	if err := i.checkStage(dir); err != nil {
		return err
	}
	live, err := i.inspect(ctx)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err != nil || live != before {
		return errStale
	}
	if before.Version == "" {
		if err := i.pristine(ctx, live.Family); err != nil {
			return err
		}
	}
	if err := i.guard(ctx); err != nil {
		return err
	}
	if err := i.checkStage(dir); err != nil {
		return err
	}
	if !i.currentRelease(before.release) {
		return errStale
	}
	return ctx.Err()
}

// Describe an existing registration without copying package metadata into
// diagnostics or treating any release family as authority to replace it.
func reviewExistingAgent(host Host) error {
	if !host.ConfigPresent {
		return errors.New("preserve the existing agent and review its configuration independently")
	}
	if host.Version == nativeVersion {
		return nil
	}
	if version := packageVersion.FindStringSubmatch(host.Version); version != nil {
		switch version[1] {
		case "1", "2", "3", "4":
			return errors.New("preserve the existing pre-5 Wazuh agent, first installation cannot upgrade it")
		case "5":
			return errors.New("preserve the existing Wazuh 5.x agent, its revision differs from the reviewed package")
		}
	}
	return errors.New("preserve the existing Wazuh agent, its release is outside the supported installation scope")
}

func (i installer) execute(ctx context.Context, w io.Writer, scope Scope, approval string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := i.guard(ctx); err != nil {
		return err
	}
	before, err := i.inspect(ctx)
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if before.Version != "" {
		if err := reviewExistingAgent(before); err != nil {
			return err
		}
		if approval != "" {
			return errStale
		}
		dir, err := i.stage()
		if err == nil {
			defer func() { _ = dir.Close() }()
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		var service string
		if err := verifyRecords(dir, before, scope, func() error {
			service = i.observeService(ctx)
			return i.recheckHost(ctx, before, dir)
		}); err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		_, err = fmt.Fprintf(w, "Wazuh agent 5.0.0-1 is already registered locally. No change applied.\nObserved systemd unit state is %s. Ownership, service health, enrollment, connectivity and log delivery remain unverified.\n", service)
		return err
	}
	if err := i.pristine(ctx, before.Family); err != nil {
		return err
	}
	previous := i.now()
	plan, err := makeReview(scope, before, previous)
	if err != nil {
		return err
	}
	dir, err := i.stage()
	if errors.Is(err, os.ErrNotExist) {
		return errors.New("prepare the private Wazuh archive directory before approval")
	}
	if err != nil {
		return err
	}
	defer func() { _ = dir.Close() }()
	if recorded(dir, intentName) || recorded(dir, outcomeName) {
		return errPending
	}
	file, err := i.copy(dir, plan.Archive, 0)
	if err != nil {
		return err
	}
	defer func() { _ = file.Close() }()
	raw, digest, err := plan.encode()
	if err != nil {
		return err
	}
	if _, err = fmt.Fprintf(w, "First installation of %s %s (%s, %s).\nReviewed source %s\nLocal SHA-512 %s\nNative scripts may add service files, accounts and system policy. No enrollment or SYSwarden log configuration.\nApproval expires %s UTC.\n", plan.Package, plan.Version, plan.Platform, plan.Archive.Architecture, plan.Archive.Source, plan.Archive.SHA512, time.Unix(plan.ValidUntil, 0).UTC().Format(time.DateTime)); err != nil {
		return err
	}
	if approval != "" && approval != digest {
		return errStale
	}
	checkReview := func() error {
		now := i.now()
		current, err := makeReview(scope, before, now)
		if err != nil || current != plan || !plan.currentSince(previous, now) {
			return errStale
		}
		previous = now
		return ctx.Err()
	}
	check := func() error {
		if err := i.recheckHost(ctx, before, dir); err != nil {
			return err
		}
		return checkReview()
	}
	if err := check(); err != nil {
		return err
	}
	if recorded(dir, intentName) || recorded(dir, outcomeName) {
		return errPending
	}
	if approval == "" {
		_, err = fmt.Fprintf(w, "No changes. After review, repeat with --approve-plan %s\n", digest)
		return err
	}
	if err := i.run(ctx, plan, file, true, nil); err != nil {
		return err
	}
	if err := check(); err != nil {
		return err
	}
	if recorded(dir, outcomeName) {
		return errPending
	}
	intent, err := retain(dir, intentName, raw)
	if err != nil {
		return err
	}
	defer func() { _ = intent.file.Close() }()
	if err := check(); err != nil {
		return errors.Join(errPending, err)
	}
	confirm := func() error {
		if err := i.guard(ctx); err != nil {
			return err
		}
		if !dispatchStageCurrent(dir, intent, raw, i.stage) {
			return errPending
		}
		// The guard checks its own sample under the package lock. Bridge
		// the interval between our last full inspection and that sample.
		if !i.currentRelease(before.release) {
			return errStale
		}
		return checkReview()
	}
	if err := confirm(); err != nil {
		return errors.Join(errPending, err)
	}
	if err := i.run(ctx, plan, file, false, confirm); err != nil {
		return errors.Join(errPending, err)
	}
	// Cancellation after the native tool returned successfully must not
	// discard an independently verifiable outcome. This context can only
	// observe and record, never dispatch or retry.
	final, stop := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer stop()
	after, err := i.inspect(final)
	expected := before
	expected.Version = nativeVersion
	expected.ConfigPresent = true
	expected.config = after.config
	if err != nil || after != expected || final.Err() != nil || i.guard(final) != nil || i.checkStage(dir) != nil {
		return errPending
	}
	// A successful native exit cannot complete a different request. Do not
	// publish an outcome if the reviewed intent changed during dispatch.
	if !intent.matches(dir, raw) || !i.currentRelease(before.release) || final.Err() != nil {
		return errPending
	}
	result, err := outcome(digest, after)
	if err != nil {
		return errPending
	}
	observed, err := retain(dir, outcomeName, result)
	if err != nil {
		return err
	}
	defer func() { _ = observed.file.Close() }()
	service := i.observeService(final)
	// Recheck the stage and both records after the last external callback.
	if i.recheckHost(final, after, dir) != nil {
		return errPending
	}
	if !intent.matches(dir, raw) || !observed.matches(dir, result) || !intent.unchanged(dir) || final.Err() != nil {
		return errPending
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	_, err = fmt.Fprintf(w, "Wazuh agent 5.0.0-1 installed. Registration in the native database and configuration file presence verified.\nObserved systemd unit state is %s. Service health, enrollment, connectivity and log delivery remain unverified. Verify the service and enroll separately, then clear the installation request before reviewing log collection.\n", service)
	return err
}
