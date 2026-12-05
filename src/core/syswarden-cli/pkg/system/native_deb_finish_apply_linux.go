//go:build linux

package system

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"golang.org/x/sys/unix"
	"io"
	"os"
	"path/filepath"
	"strconv"
)

type debFinishReview struct {
	Directories  debTerminalDirectories `json:"current_directories"`
	IntentSHA256 string                 `json:"intent_sha256"`
	SealSHA256   string                 `json:"seal_sha256"`
	Current      debFinishStatusObject  `json:"terminal_status"`
	Barrier      string                 `json:"barrier_location"`
	Boot         string                 `json:"observation_boot"`
	Applying     bool                   `json:"applying"`
}
type debFinishDecision struct {
	IntentSHA256 string                `json:"intent_sha256"`
	SealSHA256   string                `json:"seal_sha256"`
	Terminal     debFinishStatusObject `json:"terminal"`
	ReviewSHA256 string                `json:"review_sha256"`
	Authority    string                `json:"authority"`
}
type debFinishClosed struct {
	Decision         debFinishDecision `json:"decision"`
	OriginalBarrier  debFinishFile     `json:"retired_barrier"`
	TerminalVerified bool              `json:"terminal_verified"`
}

func debFinishReadSeal(dir *pinnedServiceDirectory, i debFinishIntent, intent []byte) (debFinishSeal, []byte, error) {
	var seal debFinishSeal
	raw, err := readAPKTransitionBytes(dir, "sealed.json", 16384)
	if err != nil {
		return seal, nil, err
	}
	if err := debFinishCommitment(dir, "seal", raw, false); err != nil {
		return seal, nil, err
	}
	if err := decodeAPKTransitionJSON(raw, &seal); err != nil {
		return seal, nil, err
	}
	if seal.IntentSHA256 != apkTransitionDigest(intent) || seal.Checkpoint.Inventory != i.Checkpoint.Inventory || seal.Prerm != i.Origin.InstalledPrerm || seal.Prerm.SHA256 != i.Origin.PrermSHA256 || seal.RetainedPrerm.SHA256 != seal.Prerm.SHA256 || seal.Barrier.SHA256 != apkTransitionDigest([]byte(RemovalTombstoneRecord)) {
		return seal, nil, errors.New("Debian prerm seal conflicts with the authenticated transaction")
	}
	return seal, raw, nil
}

func debFinishPrevious(dir *pinnedServiceDirectory) (debFinishDecision, bool, error) {
	var rec debFinishDecision
	data, err := readAPKTransitionBytes(dir, "applying.json", 16384)
	if errors.Is(err, os.ErrNotExist) {
		return rec, false, nil
	}
	if err != nil {
		return rec, false, err
	}
	if err := debFinishCommitment(dir, "applying", data, false); err != nil {
		return rec, false, err
	}
	return rec, true, decodeAPKTransitionJSON(data, &rec)
}

func (s debFinishSeal) locateDebianBarrier(dir *pinnedServiceDirectory, started bool) (result *os.File, label string, failure error) {
	parent, err := openExistingPinnedServiceDirectory(filepath.Dir(RemovalFinalizingPath))
	if err != nil {
		return nil, "", err
	}
	defer parent.close()
	gen, err := debFinishFileGeneration(parent.file)
	if err != nil || gen != s.StateParent {
		return nil, "", errors.Join(errors.New("Debian fence parent changed"), err)
	}
	state, err := openExistingPinnedServiceDirectory(filepath.Dir(RemovalTombstonePath))
	if err != nil && (!errors.Is(err, os.ErrNotExist) || !started) {
		return nil, "", err
	}
	if state != nil {
		defer state.close()
		g, e := debFinishFileGeneration(state.file)
		if e != nil || g != s.StateDirectory {
			return nil, "", errors.Join(errors.New("Debian state directory generation changed"), e)
		}
	}
	var held *os.File
	defer func() {
		if failure != nil && held != nil {
			failure = errors.Join(failure, held.Close())
		}
	}()
	spots := []struct {
		dir       *pinnedServiceDirectory
		name, key string
	}{{state, removalTombstoneName, "active"}, {parent, removalFinalizingName, "finalizing"}, {dir, "retired-barrier", "retired"}}
	for _, p := range spots {
		if p.dir == nil {
			continue
		}
		f, e := p.dir.root.OpenFile(p.name, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
		if errors.Is(e, os.ErrNotExist) {
			continue
		}
		if e != nil {
			return nil, "", e
		}
		obj, e := inspectDEBFinishFile(f, 0600, int64(len(RemovalTombstoneRecord)))
		if e != nil || obj != s.Barrier || held != nil || (!started && p.key != "active") {
			return nil, "", errors.Join(errors.New("Debian removal barrier is replaced, duplicated or out of order"), e, f.Close())
		}
		held = f
		label = p.key
	}
	if held == nil {
		return nil, "", errors.New("original Debian removal barrier generation is missing")
	}
	return held, label, nil
}

func debFinishPrermFD(dir *pinnedServiceDirectory, s debFinishSeal) (*os.File, error) {
	f, err := dir.root.OpenFile("terminal-prerm", os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	p, err := inspectDEBFinishFile(f, 0400, 1<<20)
	if err != nil || p != s.RetainedPrerm {
		return nil, errors.Join(errors.New("original retained signed Debian prerm changed"), err, f.Close())
	}
	return f, nil
}

func debFinishManager(ctx context.Context, i debFinishIntent, manual bool) (bool, error) {
	boot, err := debFinishBootID()
	if err != nil {
		return false, err
	}
	if manual {
		if boot != i.Boot {
			return true, nil
		}
		data, err := os.ReadFile("/proc/" + strconv.Itoa(i.Manager.PID) + "/stat")
		if errors.Is(err, os.ErrNotExist) {
			return true, nil
		}
		if err != nil {
			return false, err
		}
		_, start, err := parseAPKNativeProcessStat(data, i.Manager.PID)
		if err != nil {
			return false, err
		}
		if start == i.Manager.Start {
			return false, errors.New("original dpkg is still alive, preserve its native callback")
		}
		return true, nil
	}
	real, argv, err := nativeRemovalAdmissionProcess(ctx)
	if err != nil {
		return false, err
	}
	if boot != i.Boot || real.PID != i.Manager.PID || real.Start != i.Manager.Start {
		return false, nil
	}
	if real != i.Manager || apkTransitionDigest(argv) != i.ArgumentsSHA256 {
		return false, errors.New("Debian native manager or its action changed")
	}
	args, err := parseFirewallRemovalProcessArguments(argv)
	if err != nil {
		return false, err
	}
	name, _, err := attestNativeDEBFinishInvocation(ctx, real, args)
	if err != nil || name != i.Package {
		return false, errors.Join(errors.New("original Debian frontend custody changed"), err)
	}
	return true, nil
}

func debFinishValidateEntries(dir *pinnedServiceDirectory, allowed map[string]bool) error {
	f, err := dir.root.Open(".")
	if err != nil {
		return err
	}
	defer f.Close()
	entries, err := f.Readdirnames(len(allowed) + 1)
	if err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	for _, leaf := range entries {
		if !allowed[leaf] {
			return fmt.Errorf("unexpected private Debian removal entry %q; preserve for review", leaf)
		}
	}
	return nil
}

func debFinishArchiveName(nonce string) string { return ".syswarden-deb-removal-closed-" + nonce }

func debFinishDigest(value any) (string, error) {
	data, err := apkExecutionJSON(value)
	if err != nil {
		return "", err
	}
	return apkTransitionDigest(data), nil
}

func debFinishDecisionMatches(decision debFinishDecision, review debFinishReview) bool {
	return decision.IntentSHA256 == review.IntentSHA256 && decision.SealSHA256 == review.SealSHA256 &&
		decision.Terminal == review.Current && validSHA256(decision.ReviewSHA256) &&
		(decision.Authority == "original-dpkg" || decision.Authority == "approved-recovery")
}

func debFinishValidateApproval(review bool, approval, digest string) error {
	if !review && (!validSHA256(approval) || approval != digest) {
		return errors.New("Debian recovery approval differs from its current physical evidence")
	}
	return nil
}

func observeDebFinishSource(ctx context.Context, i debFinishIntent, manual bool) error {
	if !manual {
		if err := debFinishAuthenticateHelper(i, true); err != nil {
			return err
		}
		action := os.Getenv("DPKG_HOOK_ACTION")
		if action != "remove" && action != "purge" {
			return errors.New("Debian completion requires the original native post-invoke action")
		}
		input, err := os.Stat("/proc/self/fd/0")
		if err != nil {
			return err
		}
		image, err := os.Stat("/proc/self/exe")
		if err != nil || !os.SameFile(input, image) {
			return errors.Join(errors.New("Debian bootstrap lost its original leased executable descriptor"), err)
		}
		lease, err := unix.FcntlInt(0, unix.F_GETLEASE, 0)
		if err != nil || lease != unix.F_RDLCK {
			return errors.Join(errors.New("Debian bootstrap executable read lease is absent"), err)
		}
		return os.Chdir("/")
	}
	// The manual entrypoint runs a separately trusted, byte-identical program
	// after the original dpkg exits. It never executes a path from a receipt.
	file, err := os.Open("/proc/self/exe")
	if err != nil {
		return err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return err
	}
	gen, err := debFinishFileGeneration(file)
	if err != nil || gen == i.Helper.Generation {
		return errors.Join(errors.New("manual recovery requires a separately trusted original executable"), err)
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0022 != 0 || info.Size() != i.Origin.InstalledCLI.Bytes || i.Origin.InstalledCLI != i.InstalledCLI || !serviceFileOwnedByCurrentUser(info) {
		return errors.New("Debian recovery requires the original independently trusted program")
	}
	h := sha256.New()
	if _, err := io.Copy(h, io.NewSectionReader(file, 0, info.Size())); err != nil {
		return err
	}
	if hex.EncodeToString(h.Sum(nil)) != i.Origin.InstalledCLI.SHA256 {
		return errors.New("Debian recovery executable differs from the authenticated package")
	}
	return ctx.Err()
}

// NativeDEBRemovalReview describes the exact terminal operation eligible for
// independent approval. It contains evidence digests and no host identifiers.
type NativeDEBRemovalReview struct {
	Package         string
	Version         string
	Action          string
	BarrierLocation string
	ArchiveSHA256   string
	StatusSHA256    string
	ApprovalSHA256  string
}

type debFinishActor struct {
	report   *NativeDEBRemovalReview
	manual   bool
	review   bool
	approval string
}

// FinishNativeDEBRemoval is the captured native post-invoke entrypoint.
func FinishNativeDEBRemoval(ctx context.Context) error {
	_, err := (debFinishActor{}).run(ctx)
	return err
}

// ReviewNativeDEBRemoval reads the original transaction under native backend exclusion.
func ReviewNativeDEBRemoval(ctx context.Context) (string, error) {
	review, err := InspectNativeDEBRemoval(ctx)
	return review.ApprovalSHA256, err
}

// InspectNativeDEBRemoval returns the action and binding that the operator
// reviews using an independently trusted copy of the original CLI.
func InspectNativeDEBRemoval(ctx context.Context) (NativeDEBRemovalReview, error) {
	var report NativeDEBRemovalReview
	_, err := (debFinishActor{manual: true, review: true, report: &report}).run(ctx)
	if err != nil {
		return NativeDEBRemovalReview{}, err
	}
	return report, nil
}

func (a debFinishActor) describe(i debFinishIntent, facts debFinishReview, digest, action string) {
	if a.report != nil {
		*a.report = NativeDEBRemovalReview{Package: i.Package, Version: i.Origin.Version, Action: action, BarrierLocation: facts.Barrier, ArchiveSHA256: i.Origin.Artifact.SHA256, StatusSHA256: facts.Current.SHA256, ApprovalSHA256: digest}
	}
}

// RecoverNativeDEBRemoval reopens the original transaction and compares its
// present review digest with the operator's explicit approval.
func RecoverNativeDEBRemoval(ctx context.Context, approval string) error {
	_, err := (debFinishActor{manual: true, approval: approval}).run(ctx)
	return err
}

func (a debFinishActor) run(ctx context.Context) (string, error) {
	if ctx == nil || os.Geteuid() != 0 || os.Getegid() != 0 {
		return "", errors.New("Debian removal completion requires its original root transaction")
	}
	dir, err := debFinishRootAt(debFinishRoot, false)
	if errors.Is(err, os.ErrNotExist) {
		if !a.manual {
			return "", nil
		}
		return a.archived(ctx)
	}
	if err != nil {
		return "", err
	}
	defer dir.close()
	i, raw, err := readDEBFinishIntent(dir)
	if err != nil {
		return "", err
	}
	eligible, err := debFinishManager(ctx, i, a.manual)
	if err != nil || !eligible {
		return "", err
	}
	if err := observeDebFinishSource(ctx, i, a.manual); err != nil {
		return "", err
	}
	if err := debFinishAuthenticateHelper(i, false); err != nil {
		return "", err
	}
	seal, sealed, err := debFinishReadSeal(dir, i, raw)
	if err != nil {
		return "", err
	}
	b, err := openDEBFinishBackend("/var/lib/dpkg", 0, 0)
	if err != nil {
		return "", err
	}
	defer b.close()
	var digest string
	err = b.withLease(ctx, i.Backend, func() error {
		if err := attestRetainedDirectoryParent(debFinishRoot, dir, false); err != nil {
			return err
		}
		match, err := debFinishManager(ctx, i, a.manual)
		if err != nil || !match {
			return errors.Join(errors.New("original dpkg transaction changed before completion"), err)
		}
		intentAgain, err := readAPKTransitionBytes(dir, "intent.json", 16384)
		if err != nil || !bytes.Equal(intentAgain, raw) {
			return errors.Join(errors.New("Debian enrollment changed before completion"), err)
		}
		sealAgain, err := readAPKTransitionBytes(dir, "sealed.json", 16384)
		if err != nil || !bytes.Equal(sealAgain, sealed) {
			return errors.Join(errors.New("Debian prerm seal changed before completion"), err)
		}
		original, err := debFinishPrermFD(dir, seal)
		if err != nil {
			return err
		}
		defer original.Close()
		if _, err = extractDebianSignedTerminal(original, seal.Prerm.SHA256); err != nil {
			return err
		}
		current, err := seal.Checkpoint.terminal(b)
		if err != nil {
			return err
		}
		decision, started, err := debFinishPrevious(dir)
		if err != nil {
			return err
		}
		ticket, _ := debFinishTicket(i)
		allowed := map[string]bool{"intent.json": true, "sealed.json": true, "applying.json": true, "closed.json": true, "terminal-prerm": true, debFinishHelper: true, "retired-barrier": true, ticket: true}
		if err := debFinishValidateEntries(dir, allowed); err != nil {
			return err
		}
		barrier, location, err := seal.locateDebianBarrier(dir, started)
		if err != nil {
			return err
		}
		defer barrier.Close()
		boot, err := debFinishBootID()
		if err != nil {
			return err
		}
		facts := debFinishReview{IntentSHA256: apkTransitionDigest(raw), SealSHA256: apkTransitionDigest(sealed), Current: current, Barrier: location, Boot: boot, Applying: started}
		if started && !debFinishDecisionMatches(decision, facts) {
			return errors.New("Debian applying record differs from its original terminal checkpoint")
		}
		observed, held, err := observeDebTerminalDirectories(&seal.Directories)
		facts.Directories = observed
		for _, f := range held {
			if f != nil {
				err = errors.Join(err, f.Close())
			}
		}
		if err != nil {
			return err
		}
		digest, err = debFinishDigest(facts)
		if err != nil {
			return err
		}
		if a.manual {
			if err := debFinishValidateApproval(a.review, a.approval, digest); err != nil {
				return err
			}
		}
		closed, hasClosed, err := readDebFinishClosed(dir)
		if err != nil {
			return err
		}
		if hasClosed && (!started || closed.Decision != decision || closed.OriginalBarrier != seal.Barrier || !closed.TerminalVerified || location != "retired") {
			return errors.New("Debian completion record is inconsistent with its spent original")
		}
		history, err := debHistoryFromIntent(i)
		if err != nil {
			return err
		}
		if a.review {
			action := "Apply signed terminal cleanup and retire the private executable"
			if location == "retired" {
				action = "Verify the spent original barrier and retire the private executable"
			}
			a.describe(i, facts, digest, action)
			return nil
		}
		if started && !a.manual {
			return errors.New("interrupted Debian completion requires explicit review and approval")
		}
		if !started {
			authority := "original-dpkg"
			if a.manual {
				authority = "approved-recovery"
			}
			decision = debFinishDecision{facts.IntentSHA256, facts.SealSHA256, current, digest, authority}
			wire, err := apkExecutionJSON(decision)
			if err != nil {
				return err
			}
			if err := debFinishCommitment(dir, "applying", wire, true); err != nil {
				return err
			}
			if err := writeAPKHookDirectoryRecord(dir, "applying.json", wire); err != nil {
				return err
			}
		}
		if location != "retired" {
			if err := runDebianSignedRemovalTerminal(ctx, original, seal.Prerm.SHA256, b.file, barrier, false, dir.file, seal.Directories, history); err != nil {
				return err
			}
		}
		retired, where, err := seal.locateDebianBarrier(dir, true)
		if err != nil {
			return err
		}
		defer retired.Close()
		if where != "retired" {
			return errors.New("Debian signed terminal has not retired its original removal barrier")
		}
		if err := runDebianSignedRemovalTerminal(ctx, original, seal.Prerm.SHA256, b.file, retired, true, dir.file, seal.Directories, history); err != nil {
			return err
		}
		if _, err := debHistoryFromIntent(i); err != nil {
			return err
		}
		after, err := seal.Checkpoint.terminal(b)
		if err != nil || after != current {
			return errors.Join(errors.New("Debian status changed across terminal cleanup"), err)
		}
		if err := debFinishValidateEntries(dir, allowed); err != nil {
			return err
		}
		record := debFinishClosed{decision, seal.Barrier, true}
		wire, err := apkExecutionJSON(record)
		if err != nil {
			return err
		}
		if err := debFinishCommitment(dir, "closed", wire, true); err != nil {
			return err
		}
		if err := writeAPKHookDirectoryRecord(dir, "closed.json", wire); err != nil {
			return err
		}
		return debFinishArchiveAndRetire(dir, i, seal, raw, sealed, record)
	})
	return digest, err
}

func readDebFinishClosed(dir *pinnedServiceDirectory) (debFinishClosed, bool, error) {
	var rec debFinishClosed
	data, err := readAPKTransitionBytes(dir, "closed.json", 16384)
	if errors.Is(err, os.ErrNotExist) {
		return rec, false, nil
	}
	if err != nil {
		return rec, false, err
	}
	if err := debFinishCommitment(dir, "closed", data, false); err != nil {
		return rec, false, err
	}
	return rec, true, decodeAPKTransitionJSON(data, &rec)
}
