//go:build linux && amd64

package system

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path"
	"path/filepath"
	"reflect"
	"slices"
	"syscall"
)

// This independent schema records acquisition and retained cleanup debt. It
// never extends keeper v1-v5, represents live exclusion, or authorizes recovery.
const apkRemovalManagerReceiptSchema = "syswarden-apk-removal-manager-acquisition/v1"
const apkRemovalManagerReceiptLimit = 256 << 10

type apkRemovalManagerIntent struct {
	Schema             string                   `json:"schema"`
	CandidateSHA256    string                   `json:"candidate_sha256"`
	PlanSHA256         string                   `json:"plan_sha256"`
	DormantSHA256      string                   `json:"dormant_sha256"`
	EngineSHA256       string                   `json:"engine_sha256"`
	BootID             string                   `json:"boot_id"`
	Process            apkNativeProcess         `json:"process"`
	Parent             apkTransitionIdentity    `json:"parent"`
	MountID            uint64                   `json:"mount_id"`
	Original           []apkRemovalDormantInput `json:"original"`
	ConsumerExclusion  bool                     `json:"consumer_exclusion"`
	RecoveryAuthorized bool                     `json:"recovery_authorized"`
}

type apkRemovalManagerReceipt struct {
	Schema                  string                         `json:"schema"`
	IntentSHA256            string                         `json:"intent_sha256"`
	PreviousSHA256          string                         `json:"previous_sha256"`
	Kind                    string                         `json:"kind"`
	Mutexes                 []apkRemovalManagerMutexRecord `json:"mutexes"`
	OwnerDescriptorsClosed  bool                           `json:"owner_descriptors_closed"`
	CleanupRequired         bool                           `json:"cleanup_required"`
	RestoredOriginalAbsence bool                           `json:"restored_original_absence"`
	ConsumerExclusion       bool                           `json:"consumer_exclusion"`
	RecoveryAuthorized      bool                           `json:"recovery_authorized"`
}

type apkRemovalManagerReceiptLeaf struct {
	Name   string `json:"name"`
	SHA256 string `json:"sha256"`
}

// The caller must retain these exact hashes independently. Reopening from a
// directory's self-reported hashes would not authenticate an interrupted tail.
type apkRemovalManagerReceiptBinding struct {
	Schema string                         `json:"schema"`
	Leaves []apkRemovalManagerReceiptLeaf `json:"leaves"`
}

type apkRemovalManagerReceiptStore struct {
	journal                  *apkRemovalKeeperJournal
	host                     string
	intent                   apkRemovalManagerIntent
	binding                  apkRemovalManagerReceiptBinding
	created, acquired        []apkRemovalManagerMutexRecord
	writer, released, failed bool
}

func (s *apkRemovalManagerReceiptStore) Binding() apkRemovalManagerReceiptBinding {
	if s == nil {
		return apkRemovalManagerReceiptBinding{}
	}
	return apkRemovalManagerReceiptBinding{Schema: s.binding.Schema, Leaves: slices.Clone(s.binding.Leaves)}
}

func (s *apkRemovalManagerReceiptStore) Close() error {
	if s == nil {
		return nil
	}
	s.writer = false
	return s.journal.Close()
}

func (s *apkRemovalManagerReceiptStore) append(ctx context.Context, name string, raw []byte) (result error) {
	defer func() {
		if result != nil {
			s.failed = true
		}
	}()
	if !s.writer || s.failed || s.released || len(raw) == 0 || len(raw) > apkRemovalManagerReceiptLimit {
		return errors.New("APK manager receipt store is read-only, closed or refused")
	}
	if err := s.journal.publish(ctx, name, bytes.NewReader(raw), int64(len(raw))); err != nil {
		return err
	}
	digest := apkTransitionDigest(raw)
	if err := s.journal.capture(name, digest, apkRemovalManagerReceiptLimit); err != nil {
		return err
	}
	s.binding.Leaves = append(s.binding.Leaves, apkRemovalManagerReceiptLeaf{name, digest})
	return s.journal.Revalidate(ctx)
}

func newAPKRemovalManagerReceiptStore(ctx context.Context, receiptPath, host string, candidate []byte, owner *apkRemovalManagerCustody) (_ *apkRemovalManagerReceiptStore, result error) {
	if owner == nil || len(owner.mutexes) != 0 || owner.parent == nil || owner.closed || owner.failed {
		return nil, errors.New("APK manager intent requires untouched prospective custody")
	}
	var record apkRemovalKeeperJournalRecord
	if err := decodeAPKTransitionJSON(candidate, &record); err != nil {
		return nil, err
	}
	plan, err := apkRemovalBarrierPlanDigest(record.Plan)
	if err != nil || record.Schema != apkRemovalKeeperDormantJournalSchema || plan != owner.record.PlanSHA256 || record.OriginalDormantServicesSHA256 != owner.record.DormantSHA256 || record.Plan.Original.BootID != owner.record.BootID {
		return nil, errors.Join(errors.New("APK manager intent candidate differs from actual owner"), err)
	}
	parent, err := owner.parent.Stat()
	if err != nil {
		return nil, err
	}
	mount, err := openRCWireGuardMutexMount(owner.parent)
	if err != nil {
		return nil, err
	}
	intent := apkRemovalManagerIntent{Schema: apkRemovalManagerReceiptSchema, CandidateSHA256: apkTransitionDigest(candidate), PlanSHA256: plan, DormantSHA256: owner.record.DormantSHA256, EngineSHA256: owner.record.EngineSHA256, BootID: owner.record.BootID, Process: owner.record.Process, Parent: apkRemovalHostIdentity(parent), MountID: mount}
	for _, name := range []string{"syswarden-core", "syswarden-firewall"} {
		for _, input := range owner.original {
			if input.Path == openRCWireGuardMutexDirectory+"/"+name {
				intent.Original = append(intent.Original, input)
			}
		}
	}
	if err := validateAPKRemovalManagerIntent(intent, candidate); err != nil {
		return nil, err
	}
	journal, err := openAPKRemovalKeeperJournalDirectory(ctx, receiptPath, true)
	if err != nil {
		return nil, err
	}
	s := &apkRemovalManagerReceiptStore{journal: journal, host: host, intent: intent, binding: apkRemovalManagerReceiptBinding{Schema: apkRemovalManagerReceiptSchema}, writer: true}
	defer func() {
		if result != nil {
			result = errors.Join(result, s.Close())
		}
	}()
	if err := s.append(ctx, "candidate.json", candidate); err != nil {
		return s, err
	}
	raw, err := apkExecutionJSON(intent)
	if err != nil {
		return s, err
	}
	if err := s.append(ctx, "intent.json", raw); err != nil {
		return s, err
	}
	// Both exact leaves and their directory are durable before the first name
	// is created. A crash before its inode receipt remains unresolved debt.
	return s, s.checkNames(ctx)
}

func validateAPKRemovalManagerIntent(intent apkRemovalManagerIntent, candidate []byte) error {
	if intent.Schema != apkRemovalManagerReceiptSchema || intent.CandidateSHA256 != apkTransitionDigest(candidate) || !validSHA256(intent.PlanSHA256) || !validSHA256(intent.DormantSHA256) || !validSHA256(intent.EngineSHA256) || intent.Process.PID <= 1 || intent.Process.Start == 0 || !validSHA256(intent.Process.Executable.SHA256) || intent.BootID == "" || intent.Parent.Inode == 0 || intent.Parent.Mode&syscall.S_IFMT != syscall.S_IFDIR || intent.MountID == 0 || len(intent.Original) != 2 || intent.ConsumerExclusion || intent.RecoveryAuthorized {
		return errors.New("APK manager acquisition intent is incomplete or grants unsupported authority")
	}
	var record apkRemovalKeeperJournalRecord
	if err := decodeAPKTransitionJSON(candidate, &record); err != nil {
		return err
	}
	plan, err := apkRemovalBarrierPlanDigest(record.Plan)
	canonical, canonicalErr := apkExecutionJSON(record)
	if err != nil || canonicalErr != nil || !bytes.Equal(canonical, candidate) || record.Schema != apkRemovalKeeperDormantJournalSchema || plan != intent.PlanSHA256 || record.OriginalDormantServicesSHA256 != intent.DormantSHA256 || record.Plan.Original.BootID != intent.BootID {
		return errors.Join(errors.New("APK manager acquisition candidate binding differs"), err, canonicalErr)
	}
	for i, name := range []string{"syswarden-core", "syswarden-firewall"} {
		if intent.Original[i] != (apkRemovalDormantInput{Path: openRCWireGuardMutexDirectory + "/" + name, Kind: "absent", ContentSHA256: apkTransitionDigest(nil)}) {
			return errors.New("APK manager intent does not bind exact original absence")
		}
	}
	return nil
}

func (s *apkRemovalManagerReceiptStore) record(ctx context.Context, kind string, entries []apkRemovalManagerMutexRecord) error {
	if s == nil || len(s.binding.Leaves) < 2 {
		return errors.New("APK manager receipt intent is absent")
	}
	receipt := apkRemovalManagerReceipt{Schema: apkRemovalManagerReceiptSchema, IntentSHA256: s.binding.Leaves[1].SHA256, PreviousSHA256: s.binding.Leaves[len(s.binding.Leaves)-1].SHA256, Kind: kind, Mutexes: slices.Clone(entries), CleanupRequired: true, OwnerDescriptorsClosed: kind == "released-retained"}
	name, err := s.checkReceipt(receipt)
	if err != nil {
		s.failed = true
		return err
	}
	raw, err := apkExecutionJSON(receipt)
	if err != nil {
		return err
	}
	if err := s.append(ctx, name, raw); err != nil {
		return err
	}
	s.acceptReceipt(receipt)
	return nil
}

func (s *apkRemovalManagerReceiptStore) checkReceipt(r apkRemovalManagerReceipt) (string, error) {
	bad := func() (string, error) {
		return "", errors.New("APK manager receipt phase or exact inode binding differs")
	}
	if s.released || r.Schema != apkRemovalManagerReceiptSchema || r.IntentSHA256 != s.binding.Leaves[1].SHA256 || r.PreviousSHA256 != s.binding.Leaves[len(s.binding.Leaves)-1].SHA256 || !r.CleanupRequired || r.RestoredOriginalAbsence || r.ConsumerExclusion || r.RecoveryAuthorized {
		return bad()
	}
	if r.Kind == "released-retained" {
		want := slices.Clone(s.created)
		if len(s.acquired) > len(want) {
			return bad()
		}
		copy(want, s.acquired)
		if len(want) == 0 || !r.OwnerDescriptorsClosed || !reflect.DeepEqual(r.Mutexes, want) {
			return bad()
		}
		return "released-retained.json", nil
	}
	if r.OwnerDescriptorsClosed || len(r.Mutexes) != 1 {
		return bad()
	}
	m := r.Mutexes[0]
	if r.Kind == "created" {
		i := len(s.created)
		if i >= 2 || i != len(s.acquired) || m.Original != s.intent.Original[i] || m.Path != m.Original.Path || m.Parent != s.intent.Parent || m.MountID != s.intent.MountID || m.Held.Inode == 0 || m.Held.Mode != syscall.S_IFREG|0600 || m.Held.Links != 1 || m.Held.Size != 0 || m.Held.UID != s.intent.Parent.UID || m.Held.GID != s.intent.Parent.GID || m.FDInfoSHA256 != "" {
			return bad()
		}
		return path.Base(m.Path) + ".created.json", nil
	}
	if r.Kind == "acquired" {
		i := len(s.acquired)
		if i >= len(s.created) || len(s.created) != i+1 || !validSHA256(m.FDInfoSHA256) {
			return bad()
		}
		copy := m
		copy.FDInfoSHA256 = ""
		if copy != s.created[i] {
			return bad()
		}
		return path.Base(m.Path) + ".acquired.json", nil
	}
	return bad()
}

func (s *apkRemovalManagerReceiptStore) acceptReceipt(r apkRemovalManagerReceipt) {
	switch r.Kind {
	case "created":
		s.created = append(s.created, r.Mutexes[0])
	case "acquired":
		s.acquired = append(s.acquired, r.Mutexes[0])
	case "released-retained":
		s.released = true
		s.writer = false
	}
}

func (s *apkRemovalManagerReceiptStore) checkNames(ctx context.Context) (result error) {
	return s.checkNamedProjection(ctx, s.created)
}

func (s *apkRemovalManagerReceiptStore) checkNamedProjection(ctx context.Context, created []apkRemovalManagerMutexRecord) (result error) {
	if s == nil || ctx == nil || ctx.Err() != nil || s.failed {
		return errors.New("APK manager receipt observation is unavailable")
	}
	boot, err := observeAPKRemovalKeeperBoot()
	if err != nil || boot != s.intent.BootID {
		return errors.Join(errors.New("APK manager receipt original boot differs"), err)
	}
	root, err := os.OpenRoot(s.host)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, root.Close()) }()
	observer, err := apkRemovalOpenRCObserver(s.host)
	if err != nil {
		return err
	}
	reader := &nativeOpenRCRead{host: observer, root: root, proofs: map[string]nativeOpenRCProof{}}
	directory, err := reader.directory(openRCWireGuardMutexDirectory)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, directory.Close()) }()
	parent, err := directory.Open(".")
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, parent.Close()) }()
	info, err := parent.Stat()
	mount, mountErr := openRCWireGuardMutexMount(parent)
	if err != nil || mountErr != nil || apkRemovalHostIdentity(info) != s.intent.Parent || mount != s.intent.MountID {
		return errors.Join(errors.New("APK manager receipt parent or mount changed"), err, mountErr)
	}
	for i, original := range s.intent.Original {
		named, err := directory.Lstat(path.Base(original.Path))
		if i >= len(created) {
			if !errors.Is(err, os.ErrNotExist) {
				return errors.Join(errors.New("APK manager unreceipted name is unresolved creation debt"), err)
			}
			continue
		}
		if err != nil || apkRemovalHostIdentity(named) != created[i].Held {
			return errors.Join(errors.New("APK manager receipted name changed or disappeared"), err)
		}
	}
	return ctx.Err()
}

func (s *apkRemovalManagerReceiptStore) recordCreated(ctx context.Context, owner *apkRemovalManagerCustody, index int) error {
	if s == nil || owner == nil || owner.receipts != s || index != len(s.created) || index >= len(owner.mutexes) {
		return errors.New("APK manager creation receipt lacks its concrete owner")
	}
	entry := owner.mutexes[index]
	held, err := entry.file.Stat()
	if err != nil || apkRemovalHostIdentity(held) != entry.view.Held {
		return errors.Join(errors.New("APK manager created descriptor changed before receipt"), err)
	}
	if err := s.checkNamedProjection(ctx, append(slices.Clone(s.created), entry.view)); err != nil {
		return err
	}
	if err := s.record(ctx, "created", []apkRemovalManagerMutexRecord{entry.view}); err != nil {
		return err
	}
	return s.checkNames(ctx)
}

func (s *apkRemovalManagerReceiptStore) recordAcquired(ctx context.Context, owner *apkRemovalManagerCustody, index int) error {
	if s == nil || owner == nil || owner.receipts != s || index != len(s.acquired) || index >= len(owner.mutexes) {
		return errors.New("APK manager acquisition receipt lacks its concrete owner")
	}
	if _, err := owner.checkMutex(ctx, index); err != nil {
		return err
	}
	if err := s.record(ctx, "acquired", []apkRemovalManagerMutexRecord{owner.mutexes[index].view}); err != nil {
		return err
	}
	_, err := owner.checkMutex(ctx, index)
	return err
}

func (s *apkRemovalManagerReceiptStore) recordReleased(ctx context.Context, owner *apkRemovalManagerCustody) error {
	if s == nil || owner == nil || owner.receipts != s || !owner.closed || len(owner.mutexes) != len(s.created) {
		return errors.New("APK manager release receipt lacks complete created-name accounting")
	}
	var entries []apkRemovalManagerMutexRecord
	for _, entry := range owner.mutexes {
		if _, err := entry.file.Stat(); !errors.Is(err, os.ErrClosed) {
			return errors.New("APK manager release receipt requires actually closed owner descriptors")
		}
		entries = append(entries, entry.view)
	}
	if len(entries) == 0 {
		return nil
	}
	if err := s.checkNames(ctx); err != nil {
		return err
	}
	if err := s.record(ctx, "released-retained", entries); err != nil {
		return err
	}
	return s.checkNames(ctx)
}

// Reopen is a read-only evidence operation. It cannot append, adopt a mutex,
// delete a name, reconstruct live custody or publish a keeper original receipt.
func openAPKRemovalManagerReceipts(ctx context.Context, receiptPath, host string, expected apkRemovalManagerReceiptBinding) (_ *apkRemovalManagerReceiptStore, result error) {
	if !filepath.IsAbs(host) || filepath.Clean(host) != host || expected.Schema != apkRemovalManagerReceiptSchema || len(expected.Leaves) < 2 || len(expected.Leaves) > 7 || expected.Leaves[0].Name != "candidate.json" || expected.Leaves[1].Name != "intent.json" {
		return nil, errors.New("APK manager receipts require an independently retained exact new-schema binding")
	}
	j, err := openAPKRemovalKeeperJournalDirectory(ctx, receiptPath, false)
	if err != nil {
		return nil, err
	}
	s := &apkRemovalManagerReceiptStore{journal: j, host: host, binding: apkRemovalManagerReceiptBinding{Schema: apkRemovalManagerReceiptSchema}}
	defer func() {
		if result != nil {
			result = errors.Join(result, s.Close())
		}
	}()
	var candidate []byte
	for i, leaf := range expected.Leaves {
		if !validSHA256(leaf.SHA256) || leaf.Name == "" || path.Base(leaf.Name) != leaf.Name || leaf.Name[0] == '.' {
			return nil, errors.New("APK manager receipt leaf binding is invalid")
		}
		if _, duplicate := j.leaves[leaf.Name]; duplicate {
			return nil, errors.New("APK manager receipt leaf is repeated")
		}
		if err := j.capture(leaf.Name, leaf.SHA256, apkRemovalManagerReceiptLimit); err != nil {
			return nil, err
		}
		retained := j.leaves[leaf.Name]
		raw, err := io.ReadAll(io.NewSectionReader(retained.file, 0, retained.identity.Size))
		if err != nil {
			return nil, err
		}
		switch i {
		case 0:
			candidate = raw
		case 1:
			if err := decodeAPKTransitionJSON(raw, &s.intent); err != nil {
				return nil, err
			}
			if err := validateAPKRemovalManagerIntent(s.intent, candidate); err != nil {
				return nil, err
			}
			canonical, err := apkExecutionJSON(s.intent)
			if err != nil || !bytes.Equal(canonical, raw) {
				return nil, errors.Join(errors.New("APK manager intent is not exact canonical evidence"), err)
			}
		default:
			var receipt apkRemovalManagerReceipt
			if err := decodeAPKTransitionJSON(raw, &receipt); err != nil {
				return nil, err
			}
			name, err := s.checkReceipt(receipt)
			canonical, canonicalErr := apkExecutionJSON(receipt)
			if err != nil || canonicalErr != nil || name != leaf.Name || !bytes.Equal(canonical, raw) {
				return nil, errors.Join(errors.New("APK manager receipt chain differs"), err, canonicalErr)
			}
			s.acceptReceipt(receipt)
		}
		s.binding.Leaves = append(s.binding.Leaves, leaf)
	}
	if err := j.Revalidate(ctx); err != nil {
		return nil, err
	}
	if err := s.checkNames(ctx); err != nil {
		return nil, err
	}
	return s, nil
}
