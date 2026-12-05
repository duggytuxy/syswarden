//go:build linux

package sshpolicy

import (
	"bytes"
	"context"
	"errors"
	"os"
	"slices"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// RetirementRecovery describes private archival custody only. Neither an old
// acceptance nor completed archival moves establish current authenticated access.
type RetirementRecovery struct {
	Schema                    int    `json:"schema"`
	Operation                 string `json:"operation"`
	Pending                   bool   `json:"pending"`
	Phase                     int    `json:"phase"`
	PlanSHA256                string `json:"plan_sha256,omitempty"`
	RetirementSHA256          string `json:"retirement_sha256,omitempty"`
	RetirementImageSHA256     string `json:"retirement_image_sha256,omitempty"`
	CompletionImageSHA256     string `json:"completion_image_sha256,omitempty"`
	BuildSHA256               string `json:"qualified_build_sha256,omitempty"`
	InputsSHA256              string `json:"qualified_inputs_sha256,omitempty"`
	ConfigurationSHA256       string `json:"configuration_sha256,omitempty"`
	MembershipSHA256          string `json:"membership_sha256,omitempty"`
	SelectionGenerationSHA256 string `json:"selection_generation_sha256,omitempty"`
	ApprovalSHA256            string `json:"approval_sha256,omitempty"`
	ArchivalComplete          bool   `json:"archival_complete"`
	CurrentAccessVerified     bool   `json:"current_access_verified"`
	RecoveryRequired          bool   `json:"recovery_required"`
}

type sshRetirementRecovery struct {
	root, parent, directory *os.File
	uid                     int
	record                  sshRestoredRetirement
	intent                  sshFileImage
	complete                *sshFileImage
	names                   []string
	phase                   int
}

func (s *sshRetirementRecovery) close() error {
	if s == nil {
		return nil
	}
	var err error
	if s.directory != nil {
		err = s.directory.Close()
	}
	if s.parent != nil {
		err = errors.Join(err, s.parent.Close())
	}
	return err
}

// Selection is restricted to the verified fixed state parent. A caller cannot
// supply a pathname, retirement record, replacement history or fresh intent.
func openSSHRetirementRecovery(root *os.File, uid int, selected string) (_ *sshRetirementRecovery, err error) {
	if selected != "" && !lowerDigest.MatchString(selected) {
		return nil, ErrInventoryUnsafe
	}
	parent, err := openSSHStateParent(root, uid)
	if errors.Is(err, unix.ENOENT) {
		if selected != "" {
			return nil, ErrInventoryChanged
		}
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	s := &sshRetirementRecovery{root: root, parent: parent, uid: uid}
	defer func() {
		if err != nil {
			err = errors.Join(err, s.close())
		}
	}()
	if err = unix.Flock(int(parent.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return nil, err
	}
	s.names, err = sshDirectoryNames(parent, MaxDirectoryEntries)
	if err != nil {
		return nil, err
	}
	slices.Sort(s.names)
	known := map[string]bool{}
	pending := 0
	for _, name := range s.names {
		if !strings.HasPrefix(name, sshRestoredPrefix) || !strings.HasSuffix(name, ".intent.json") {
			continue
		}
		if !validSSHRestoredReceiptName(name) {
			return nil, ErrInventoryUnsafe
		}
		intent, err := readSSHPrivateChild(parent, name, uid, maxSSHOwnerBytes)
		if err != nil {
			return nil, err
		}
		record, err := decodeSSHRestoredRetirement(intent.data, uid)
		if err != nil || record.name(".intent.json") != name {
			return nil, errors.Join(ErrInventoryChanged, err)
		}
		for _, suffix := range []string{"", ".intent.json", ".complete.json", ".owner.json"} {
			known[record.name(suffix)] = true
		}
		completed, err := readSSHPrivateChild(parent, record.name(".complete.json"), uid, maxSSHOwnerBytes)
		if errors.Is(err, unix.ENOENT) {
			pending++
			if pending > 1 || (selected != "" && digestBytes(intent.data) != selected) {
				return nil, ErrInventoryUnsafe
			}
			if s.intent.data != nil || (record.Schema != 2 && record.Schema != 3) {
				return nil, ErrInventoryUnsafe
			}
			s.record, s.intent = record, intent
			continue
		}
		if err != nil || !bytes.Equal(completed.data, intent.data) {
			return nil, errors.Join(ErrInventoryChanged, err)
		}
		if err := checkSSHCompletedRestoration(root, parent, uid, record); err != nil {
			return nil, err
		}
		if selected != "" && digestBytes(intent.data) == selected {
			if s.intent.data != nil || (record.Schema != 2 && record.Schema != 3) {
				return nil, ErrInventoryUnsafe
			}
			s.record, s.intent = record, intent
			s.complete = &completed
		}
	}
	for _, name := range s.names {
		if strings.HasPrefix(name, sshRestoredPrefix) && !known[name] {
			return nil, ErrInventoryUnsafe
		}
	}
	if s.intent.data == nil {
		if selected != "" {
			return nil, ErrInventoryChanged
		}
		err = s.close()
		s.parent = nil
		return nil, err
	}
	s.phase, err = sshRestoredPhase(parent, s.record, uid)
	if err != nil {
		return nil, err
	}
	name := sshStateName
	if s.phase >= 1 {
		name = s.record.name("")
	}
	s.directory, err = openSSHRetainedDirectory(parent, name)
	if err != nil {
		return nil, err
	}
	if err = unix.Flock(int(s.directory.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return nil, err
	}
	return s, s.check()
}

func (s *sshRetirementRecovery) check() error {
	if s == nil || s.directory == nil {
		return ErrInventoryUnsafe
	}
	actual, err := readSSHPrivateChild(s.parent, s.record.name(".intent.json"), s.uid, maxSSHOwnerBytes)
	if err != nil || sshImageDigest(actual) != sshImageDigest(s.intent) {
		return errors.Join(ErrInventoryChanged, err)
	}
	phase, err := sshRestoredPhase(s.parent, s.record, s.uid)
	if err != nil || phase < s.phase {
		return errors.Join(ErrInventoryChanged, err)
	}
	expected := slices.Clone(s.names)
	replace := func(from, to string) {
		for i, name := range expected {
			if name == from {
				expected[i] = to
				return
			}
		}
	}
	if s.phase == 0 && phase >= 1 {
		replace(sshStateName, s.record.name(""))
	}
	if s.phase < 2 && phase == 2 {
		replace(sshOwnerName, s.record.name(".owner.json"))
	}
	complete, err := readSSHPrivateChild(s.parent, s.record.name(".complete.json"), s.uid, maxSSHOwnerBytes)
	if err == nil {
		if phase != 2 || !bytes.Equal(complete.data, s.intent.data) {
			return ErrInventoryChanged
		}
		if s.complete != nil && sshImageDigest(complete) != sshImageDigest(*s.complete) {
			return ErrInventoryChanged
		}
		if !slices.Contains(expected, s.record.name(".complete.json")) {
			expected = append(expected, s.record.name(".complete.json"))
		}
	} else if s.complete != nil || !errors.Is(err, unix.ENOENT) {
		return err
	}
	names, err := sshDirectoryNames(s.parent, MaxDirectoryEntries)
	slices.Sort(expected)
	slices.Sort(names)
	if err != nil || !slices.Equal(names, expected) {
		return errors.Join(ErrInventoryChanged, err)
	}
	owner, err := s.record.validate(s.uid)
	if err != nil {
		return err
	}
	return recheckSSHStateParent(s.root, s.parent, s.uid, owner.Parent)
}

func inspectSSHRetirementRecovery(ctx context.Context, s *sshRetirementRecovery, build, inputs, parser string, run sshParserRun, check func() error) (preview RetirementRecovery, err error) {
	preview = RetirementRecovery{Schema: 1, Operation: "finish-private-archive"}
	if ctx == nil || run == nil || check == nil || !lowerDigest.MatchString(build) || !lowerDigest.MatchString(inputs) || !lowerDigest.MatchString(parser) {
		return preview, ErrInventoryUnsafe
	}
	if err := errors.Join(ctx.Err(), check()); err != nil {
		return preview, err
	}
	if s == nil {
		return preview, nil
	}
	phase, phaseErr := sshRestoredPhase(s.parent, s.record, s.uid)
	if phaseErr != nil || phase != s.phase {
		return preview, errors.Join(ErrInventoryChanged, phaseErr)
	}
	journal := &sshJournal{root: s.root, directory: s.directory, uid: s.uid, retained: &sshRetainedJournal{parent: s.parent, record: s.record}}
	plan, expected, err := inspectSSHRestoredHistory(journal)
	if err != nil {
		return preview, err
	}
	observed, err := readSSHPrivateChild(s.directory, sshRuntimeRecoveryObservationName, s.uid, maxSSHJournalBytes)
	if err != nil {
		return preview, err
	}
	var observation sshRuntimeRecoveryObservation
	if err := decodeSSHRestorationHistoryImage(observed, &observation); err != nil {
		return preview, err
	}
	if observation.Build != build || observation.Inputs != inputs || observation.Parser != parser || s.record.Parser != parser {
		return preview, ErrInventoryChanged
	}
	prepared, err := journal.read()
	if err != nil {
		return preview, err
	}
	if prepared.Schema == 1 && expected.SelectionGeneration == "" {
		live, err := stableSSHRollback(journal, s.record.Transaction)
		if err != nil || !lowerDigest.MatchString(live.SelectionGeneration) {
			return preview, errors.Join(ErrInventoryChanged, err)
		}
		// Finishing this old archive requires a new approval for today's file.
		preview.SelectionGenerationSHA256 = live.SelectionGeneration
	}
	guard := func() error {
		if err := errors.Join(ctx.Err(), check(), s.check(), journal.recheck()); err != nil {
			return err
		}
		current, err := collectSSHRollback(s.root, s.uid, s.record.Transaction)
		if err != nil || !matchesSSHRetirementInventory(current, expected, preview.SelectionGenerationSHA256) {
			return errors.Join(ErrInventoryChanged, err)
		}
		configuration, err := collectInventory(s.root, s.uid)
		if err != nil || sshStateInventoryDigest(configuration) != observation.Configuration {
			return errors.Join(ErrInventoryChanged, err)
		}
		return checkSSHRetainedCandidates(s.root, s.uid, s.record.Transaction, expected)
	}
	if err := verifySSHOriginal(ctx, plan, run, guard); err != nil {
		return preview, err
	}
	membership, err := sshActivationDigest(s.names)
	if err != nil {
		return preview, err
	}
	preview.Pending, preview.RecoveryRequired, preview.Phase = true, true, s.phase
	preview.PlanSHA256, preview.RetirementSHA256, preview.RetirementImageSHA256 = s.record.Plan, digestBytes(s.intent.data), sshImageDigest(s.intent)
	if s.complete != nil {
		preview.CompletionImageSHA256 = sshImageDigest(*s.complete)
	}
	preview.BuildSHA256, preview.InputsSHA256, preview.ConfigurationSHA256, preview.MembershipSHA256 = build, inputs, observation.Configuration, membership
	preview.ApprovalSHA256, err = sshActivationDigest(preview)
	return preview, errors.Join(err, guard())
}

func recoverSSHRetirement(ctx context.Context, s *sshRetirementRecovery, approved, build, inputs, parser string, run sshParserRun, check func() error, ops sshProvisionOps) (result RetirementRecovery, err error) {
	result, err = inspectSSHRetirementRecovery(ctx, s, build, inputs, parser, run, check)
	if err != nil || s == nil || !result.Pending || !lowerDigest.MatchString(approved) || result.ApprovalSHA256 != approved {
		return result, errors.Join(ErrInventoryChanged, err)
	}
	guard := func() error {
		if err := errors.Join(ctx.Err(), check(), s.check()); err != nil {
			return err
		}
		configuration, err := collectInventory(s.root, s.uid)
		if err != nil || sshStateInventoryDigest(configuration) != result.ConfigurationSHA256 {
			return errors.Join(ErrInventoryChanged, err)
		}
		return nil
	}
	err = finishSSHRestoredRetirement(ctx, s.root, s.parent, s.directory, s.uid, s.record, false, run, guard, ops, result.SelectionGenerationSHA256)
	if err != nil {
		return result, err
	}
	result.Phase, result.Pending, result.ArchivalComplete, result.RecoveryRequired = 2, false, true, false
	return result, guard()
}

// InspectSystemdRetirementRecovery reads existing private custody. An absent
// incomplete intent is a no-op, never a runtime or current-access assertion.
func InspectSystemdRetirementRecovery(ctx context.Context, retirement string) (RetirementRecovery, error) {
	return systemdRetirementRecovery(ctx, retirement, "", false)
}

// RecoverSystemdRetirement finishes only a previously published retirement
// intent whose exact current inspection digest was independently approved.
func RecoverSystemdRetirement(ctx context.Context, retirement, approved string) (RetirementRecovery, error) {
	if !lowerDigest.MatchString(approved) {
		return RetirementRecovery{}, ErrInventoryUnsafe
	}
	return systemdRetirementRecovery(ctx, retirement, approved, true)
}

func systemdRetirementRecovery(parent context.Context, retirement, approved string, apply bool) (result RetirementRecovery, err error) {
	if parent == nil || os.Geteuid() != 0 {
		return result, ErrInventoryUnsafe
	}
	ctx, cancel := context.WithTimeout(parent, 2*time.Minute)
	defer cancel()
	lifecycle, err := acquireSSHMutationLifecycle(ctx)
	if err != nil {
		return result, err
	}
	defer func() {
		err = errors.Join(err, lifecycle.RequireNoRemoval(), lifecycle.Close())
		if err != nil {
			result.ArchivalComplete = false
			if result.Pending || apply {
				result.RecoveryRequired = true
			}
		}
	}()
	root, err := os.Open("/")
	if err != nil {
		return result, err
	}
	defer func() { err = errors.Join(err, root.Close()) }()
	s, err := openSSHRetirementRecovery(root, 0, retirement)
	if err != nil {
		return result, err
	}
	defer func() { err = errors.Join(err, s.close()) }()
	if s == nil {
		if apply {
			return result, ErrInventoryChanged
		}
		return RetirementRecovery{Schema: 1, Operation: "finish-private-archive"}, nil
	}
	q, err := pinSSHQualifiedBuild(ctx, root, 0)
	if err != nil {
		return result, err
	}
	defer func() { err = errors.Join(err, q.check(), q.Close()) }()
	daemon, err := openSSHD(root, 0)
	if err != nil {
		return result, err
	}
	defer func() { err = errors.Join(err, daemon.file.Close()) }()
	check := func() error {
		return errors.Join(ctx.Err(), q.check(), lifecycle.RequireNoRemoval(), recheckSSHPinnedHelper(root, 0, daemon.parent+"/sshd", daemon.file, daemon.state, q.custody))
	}
	if apply {
		return recoverSSHRetirement(ctx, s, approved, q.digest, sshStateInventoryDigest(q.inventory), daemon.digest, daemon.run, check, sshProvisionDefaults())
	}
	return inspectSSHRetirementRecovery(ctx, s, q.digest, sshStateInventoryDigest(q.inventory), daemon.digest, daemon.run, check)
}
