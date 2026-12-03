//go:build linux

package sshpolicy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"reflect"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

const sshRemovalBackupParent = "/var/backups/syswarden-retired-v1"
const sshRemovalBackupPrefix = "ssh-policy-"
const sshRemovalIntentName = "removal-relocation-intent.json"
const sshRemovalCompleteName = "removal-relocation-complete.json"
const sshRemovalPurpose = "syswarden-ssh-accepted-restoration-relocation-v1"
const maxSSHRemovalArchives = 32

// RemovalEvidenceSummary classifies only verified inactive evidence and the
// documented administrator-provisioned declaration/public enrollment files.
// It grants no SSH activation, restoring reload or current access authority.
type RemovalEvidenceSummary struct {
	EvidenceRetired bool     `json:"evidence_retired"`
	BackupPaths     []string `json:"retained_private_backups"`
	OperatorPaths   []string `json:"preserved_operator_configuration"`
}

type sshRemovalImage struct {
	State      sshStoredStamp    `json:"state"`
	Attributes map[string][]byte `json:"attributes"`
	Digest     string            `json:"content_sha256"`
}

type sshRemovalRelocation struct {
	Schema  int                        `json:"schema"`
	Purpose string                     `json:"purpose"`
	Archive sshRestoredRetirement      `json:"restored_archive"`
	Images  map[string]sshRemovalImage `json:"images"`
	Capsule *sshDirectoryIdentity      `json:"capsule,omitempty"`
}

type sshRemovalArchive struct {
	record    sshRemovalRelocation
	capsule   *os.File
	intent    *sshFileImage
	completed bool
	complete  *sshFileImage
}

func sshRemovalObject(image sshFileImage) sshRemovalImage {
	s := image.state
	return sshRemovalImage{sshStoredStamp{s.exists, s.dev, s.ino, s.links, s.mode, s.uid, s.gid, s.size, s.modified, s.changed}, image.attrs, digestBytes(image.data)}
}

// The only permitted moved objects are derived from the verified restoration
// record. No source or destination pathname is taken from an external document.
func sshRemovalSources(r sshRestoredRetirement) (map[string]string, error) {
	if r.Schema != 2 && r.Schema != 3 {
		return nil, ErrInventoryUnsafe
	}
	main, err := sshMainStagePath(r.Transaction)
	if err != nil {
		return nil, err
	}
	drop, err := sshDropStagePath(r.Transaction)
	if err != nil {
		return nil, err
	}
	result := map[string]string{r.name(""): sshStateParent + "/" + r.name(""), path.Base(main): main, path.Base(drop): drop}
	for _, suffix := range []string{".owner.json", ".intent.json", ".complete.json"} {
		result[r.name(suffix)] = sshStateParent + "/" + r.name(suffix)
	}
	if len(result) != 6 {
		return nil, ErrInventoryUnsafe
	}
	return result, nil
}

func (r sshRemovalRelocation) validate(uid int) error {
	if r.Schema != 1 || r.Purpose != sshRemovalPurpose || (r.Archive.Schema != 2 && r.Archive.Schema != 3) || len(r.Images) != 5 {
		return ErrInventoryUnsafe
	}
	if _, err := r.Archive.validate(uid); err != nil {
		return err
	}
	sources, err := sshRemovalSources(r.Archive)
	if err != nil {
		return err
	}
	delete(sources, r.Archive.name(""))
	for name := range sources {
		image, ok := r.Images[name]
		s := image.State
		if !ok || !s.Exists || s.Inode == 0 || s.Links != 1 || int64(s.UID) != int64(uid) || s.Mode&unix.S_IFMT != unix.S_IFREG || s.Mode&07133 != 0 || s.Mode&0400 == 0 || s.Size < 0 || s.Size > MaxBytes || !lowerDigest.MatchString(image.Digest) || image.Attributes == nil || s.Modified.Nsec < 0 || s.Modified.Nsec >= 1e9 || s.Changed.Nsec < 0 || s.Changed.Nsec >= 1e9 {
			return ErrInventoryUnsafe
		}
		if err := validateSSHAttributes(image.Attributes, true); err != nil {
			return err
		}
	}
	owner := r.Archive.Owner
	wantedOwner := sshRemovalImage{
		State:      sshStoredStamp{true, owner.Device, owner.Inode, owner.Links, owner.Mode, owner.UID, owner.GID, int64(len(owner.Data)), owner.Modified, owner.Changed},
		Attributes: owner.Attributes, Digest: digestBytes(owner.Data),
	}
	actualOwner := r.Images[r.Archive.name(".owner.json")]
	actualOwner.State.Changed = owner.Changed // The first verified retirement renamed this inode.
	if !reflect.DeepEqual(actualOwner, wantedOwner) {
		return ErrInventoryChanged
	}
	archiveWire, err := json.Marshal(r.Archive)
	if err != nil {
		return err
	}
	for _, suffix := range []string{".intent.json", ".complete.json"} {
		image := r.Images[r.Archive.name(suffix)]
		if image.Digest != digestBytes(archiveWire) || image.State.Mode&07777 != 0600 || int64(image.State.GID) != int64(uid) {
			return ErrInventoryChanged
		}
	}
	return nil
}

func decodeSSHRemovalRelocation(wire []byte, uid int) (sshRemovalRelocation, error) {
	var record sshRemovalRelocation
	if len(wire) == 0 || len(wire) > maxSSHOwnerBytes || json.Unmarshal(wire, &record) != nil {
		return record, ErrInventoryUnsafe
	}
	canonical, err := json.Marshal(record)
	if err != nil || !bytes.Equal(canonical, wire) {
		return record, errors.Join(ErrInventoryUnsafe, err)
	}
	if record.Capsule == nil {
		return record, ErrInventoryUnsafe
	}
	return record, record.validate(uid)
}

func sshRemovalOpenParent(root *os.File, uid int, name string) (*os.File, error) {
	reader := inventoryReader{root: root, uid: uid, state: inventorySnapshot{nodes: map[string]inventoryStamp{}}}
	return reader.openDirectory(path.Dir(name))
}

func sshRemovalReadObject(parent *os.File, name string, uid int) (sshFileImage, error) {
	if parent == nil {
		return sshFileImage{}, unix.ENOENT
	}
	fd, err := unix.Openat(int(parent.Fd()), name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return sshFileImage{}, err
	}
	file := os.NewFile(uintptr(fd), "ssh-removal-retained-object")
	defer file.Close()
	image, err := readSSHImage(file, uid, 1, MaxBytes)
	var named unix.Stat_t
	if err != nil || unix.Fstatat(int(parent.Fd()), name, &named, unix.AT_SYMLINK_NOFOLLOW) != nil || stamp(named) != image.state {
		return sshFileImage{}, errors.Join(ErrInventoryChanged, err)
	}
	return image, nil
}

func sshRemovalMatches(image sshFileImage, wanted sshRemovalImage, moved bool) bool {
	current := sshRemovalObject(image)
	if moved {
		current.State.Changed = wanted.State.Changed
	}
	return reflect.DeepEqual(current, wanted)
}

func sshRemovalExists(parent *os.File, name string) (bool, error) {
	if parent == nil {
		return false, nil
	}
	var state unix.Stat_t
	err := unix.Fstatat(int(parent.Fd()), name, &state, unix.AT_SYMLINK_NOFOLLOW)
	if errors.Is(err, unix.ENOENT) {
		return false, nil
	}
	return err == nil, err
}

// Verify each original inode at exactly one of its two fixed locations. An
// uncertain rename is resumable only through this already durable intent.
func (a *sshRemovalArchive) checkObjects(root *os.File, uid int) (map[string]bool, error) {
	if a == nil || a.record.validate(uid) != nil {
		return nil, ErrInventoryUnsafe
	}
	sources, err := sshRemovalSources(a.record.Archive)
	if err != nil {
		return nil, err
	}
	if !a.completed {
		owner, err := a.record.Archive.validate(uid)
		parent, openErr := openSSHStateParent(root, uid)
		if err != nil || openErr != nil {
			return nil, errors.Join(err, openErr)
		}
		checkErr := recheckSSHStateParent(root, parent, uid, owner.Parent)
		closeErr := parent.Close()
		if checkErr != nil || closeErr != nil {
			return nil, errors.Join(checkErr, closeErr)
		}
	}
	if a.capsule != nil {
		if err := a.checkCapsule(root, uid); err != nil {
			return nil, err
		}
	}
	moved := map[string]bool{}
	for _, name := range sortedKeys(sources) {
		source, err := sshRemovalOpenParent(root, uid, sources[name])
		if err != nil {
			return nil, err
		}
		sourcePresent, sourceErr := sshRemovalExists(source, path.Base(sources[name]))
		destinationPresent, destErr := sshRemovalExists(a.capsule, name)
		if sourceErr != nil || destErr != nil || sourcePresent == destinationPresent {
			if source != nil {
				_ = source.Close()
			}
			return nil, errors.Join(ErrInventoryChanged, sourceErr, destErr)
		}
		if sourcePresent && path.Dir(sources[name]) == sshStateParent {
			owner, ownerErr := a.record.Archive.validate(uid)
			if ownerErr != nil || recheckSSHStateParent(root, source, uid, owner.Parent) != nil {
				if source != nil {
					_ = source.Close()
				}
				return nil, ErrInventoryChanged
			}
		}
		selected, selectedName := source, path.Base(sources[name])
		if destinationPresent {
			selected, selectedName = a.capsule, name
		}
		if name == a.record.Archive.name("") {
			directory, err := openSSHRetainedDirectory(selected, selectedName)
			if err != nil {
				if source != nil {
					_ = source.Close()
				}
				return nil, err
			}
			identity, identityErr := sshDirectoryImage(directory, uid)
			hashes, prepared, readErr := observeSSHRestoredFiles(directory, uid)
			owner, ownerErr := a.record.Archive.validate(uid)
			closeErr := directory.Close()
			err = errors.Join(identityErr, readErr, ownerErr, closeErr)
			if err != nil || !reflect.DeepEqual(identity, owner.Directory) || !reflect.DeepEqual(hashes, a.record.Archive.Files) || prepared.Transaction != a.record.Archive.Transaction || prepared.PlanSHA256 != a.record.Archive.Plan || prepared.ParserSHA256 != a.record.Archive.Parser {
				if source != nil {
					_ = source.Close()
				}
				return nil, errors.Join(ErrInventoryChanged, err)
			}
		} else {
			image, err := sshRemovalReadObject(selected, selectedName, uid)
			if err != nil || !sshRemovalMatches(image, a.record.Images[name], destinationPresent) {
				if source != nil {
					_ = source.Close()
				}
				return nil, errors.Join(ErrInventoryChanged, err)
			}
		}
		if source != nil {
			if err := source.Close(); err != nil {
				return nil, err
			}
		}
		moved[name] = destinationPresent
	}
	if a.capsule != nil {
		names, err := sshDirectoryNames(a.capsule, 8)
		if err != nil {
			return nil, err
		}
		expected := map[string]bool{sshRemovalIntentName: true}
		if a.completed {
			expected[sshRemovalCompleteName] = true
		}
		for name, atDestination := range moved {
			if atDestination {
				expected[name] = true
			}
		}
		if len(names) != len(expected) {
			return nil, ErrInventoryChanged
		}
		for _, name := range names {
			if !expected[name] {
				return nil, ErrInventoryUnsafe
			}
		}
		intent, err := readSSHPrivateChild(a.capsule, sshRemovalIntentName, uid, maxSSHOwnerBytes)
		canonical, marshalErr := json.Marshal(a.record)
		if err != nil || marshalErr != nil || !bytes.Equal(intent.data, canonical) || a.intent != nil && !reflect.DeepEqual(intent, *a.intent) {
			return nil, errors.Join(ErrInventoryChanged, err, marshalErr)
		}
		if a.completed {
			complete, err := readSSHPrivateChild(a.capsule, sshRemovalCompleteName, uid, maxSSHOwnerBytes)
			if err != nil || a.complete != nil && !reflect.DeepEqual(complete, *a.complete) {
				return nil, errors.Join(ErrInventoryChanged, err)
			}
			if err := a.validateCompletion(complete.data, uid); err != nil {
				return nil, err
			}
			for _, present := range moved {
				if !present {
					return nil, ErrInventoryChanged
				}
			}
		}
	}
	return moved, nil
}

func (a *sshRemovalArchive) validateHistory(root *os.File, uid int) error {
	moved, err := a.checkObjects(root, uid)
	if err != nil {
		return err
	}
	parent := a.capsule
	var sourceParent *os.File
	name := a.record.Archive.name("")
	if !moved[name] {
		sourceParent, err = openSSHStateParent(root, uid)
		if err != nil {
			return err
		}
		defer sourceParent.Close()
		parent = sourceParent
	}
	directory, err := openSSHRetainedDirectory(parent, name)
	if err != nil {
		return err
	}
	defer directory.Close()
	journal := &sshJournal{root: root, directory: directory, uid: uid, retained: &sshRetainedJournal{parent: parent, record: a.record.Archive, completed: true, relocation: func() error { _, err := a.checkObjects(root, uid); return err }}}
	_, terminal, err := inspectSSHRuntimeRestoredHistory(journal)
	if err != nil {
		return err
	}
	for _, source := range []func(string) (string, error){sshMainStagePath, sshDropStagePath} {
		name, err := source(a.record.Archive.Transaction)
		if err != nil {
			return err
		}
		image := a.record.Images[path.Base(name)]
		if image.State != terminal.Nodes[name] || image.Digest != digestBytes(terminal.Files[name]) || !reflect.DeepEqual(image.Attributes, terminal.Attributes[name]) {
			return ErrInventoryChanged
		}
	}
	return journal.recheck()
}

func inspectSSHRemovalOperatorPaths(root *os.File, uid int, requireAbsent bool) ([]string, error) {
	var paths []string
	names := []string{IntentPath, sshAccessAuthorityPath, sshRestoredAccessAuthorityPath}
	if requireAbsent {
		names = append(names, DropInPath)
	}
	for _, name := range names {
		parent, err := sshRemovalOpenParent(root, uid, name)
		if err != nil {
			return nil, err
		}
		if parent == nil {
			continue
		}
		if requireAbsent {
			var state unix.Stat_t
			statErr := unix.Fstatat(int(parent.Fd()), path.Base(name), &state, unix.AT_SYMLINK_NOFOLLOW)
			closeErr := parent.Close()
			if errors.Is(statErr, unix.ENOENT) && closeErr == nil {
				continue
			}
			return nil, errors.Join(ErrInventoryUnsafe, statErr, closeErr)
		}
		image, err := readSSHPrivateChild(parent, path.Base(name), uid, maxSSHAccessAuthorityBytes)
		closeErr := parent.Close()
		if errors.Is(err, unix.ENOENT) && closeErr == nil {
			continue
		}
		if err != nil || closeErr != nil || image.state.mode&07777 != 0600 {
			return nil, errors.Join(ErrInventoryUnsafe, err, closeErr)
		}
		paths = append(paths, name)
	}
	return paths, nil
}

// Both exported operations are fixed-root and bounded. Neither starts sshd,
// requests a reload or derives controller approval from local history.
func InspectRemovalEvidence(parent context.Context) (summary RemovalEvidenceSummary, err error) {
	if parent == nil || os.Geteuid() != 0 {
		return summary, ErrInventoryUnsafe
	}
	ctx, cancel := context.WithTimeout(parent, 2*time.Minute)
	defer cancel()
	root, err := os.Open("/")
	if err != nil {
		return summary, err
	}
	defer func() {
		err = errors.Join(err, root.Close())
		if err != nil {
			summary = RemovalEvidenceSummary{}
		}
	}()
	archives, operators, err := inspectSSHRemovalEvidence(ctx, root, 0)
	defer func() {
		err = errors.Join(err, closeSSHRemovalArchives(archives))
		if err != nil {
			summary = RemovalEvidenceSummary{}
		}
	}()
	if err != nil {
		return summary, err
	}
	summary.OperatorPaths = operators
	summary.EvidenceRetired = true
	for _, archive := range archives {
		if !archive.completed {
			summary.EvidenceRetired = false
		}
		summary.BackupPaths = append(summary.BackupPaths, sshRemovalBackupParent+"/"+sshRemovalBackupPrefix+archive.record.Archive.Instance)
	}
	return summary, nil
}

func (a *sshRemovalArchive) checkCapsule(root *os.File, uid int) error {
	if a.capsule == nil || a.record.Capsule == nil {
		return ErrInventoryUnsafe
	}
	reader := inventoryReader{root: root, uid: uid, state: inventorySnapshot{nodes: map[string]inventoryStamp{}}}
	named, err := reader.openDirectory(sshRemovalBackupParent + "/" + sshRemovalBackupPrefix + a.record.Archive.Instance)
	if err != nil || named == nil {
		return errors.Join(ErrInventoryChanged, err)
	}
	defer named.Close()
	actual, err := sshDirectoryImage(named, uid)
	held, heldErr := sshDirectoryImage(a.capsule, uid)
	if err != nil || heldErr != nil || actual.Mode&07777 != 0700 || !reflect.DeepEqual(actual, *a.record.Capsule) || !reflect.DeepEqual(actual, held) {
		return errors.Join(ErrInventoryChanged, err, heldErr)
	}
	return nil
}

type sshRemovalCompletion struct {
	Schema int                        `json:"schema"`
	Intent string                     `json:"intent_sha256"`
	Images map[string]sshRemovalImage `json:"images"`
}

func (a *sshRemovalArchive) completion(uid int) (sshRemovalCompletion, error) {
	wire, err := json.Marshal(a.record)
	if err != nil {
		return sshRemovalCompletion{}, err
	}
	result := sshRemovalCompletion{Schema: 1, Intent: digestBytes(wire), Images: map[string]sshRemovalImage{}}
	for name := range a.record.Images {
		image, err := sshRemovalReadObject(a.capsule, name, uid)
		if err != nil || !sshRemovalMatches(image, a.record.Images[name], true) {
			return result, errors.Join(ErrInventoryChanged, err)
		}
		result.Images[name] = sshRemovalObject(image)
	}
	return result, nil
}

func (a *sshRemovalArchive) validateCompletion(wire []byte, uid int) error {
	var record sshRemovalCompletion
	if len(wire) == 0 || len(wire) > maxSSHOwnerBytes || json.Unmarshal(wire, &record) != nil {
		return ErrInventoryUnsafe
	}
	canonical, err := json.Marshal(record)
	if err != nil || !bytes.Equal(canonical, wire) {
		return ErrInventoryUnsafe
	}
	current, err := a.completion(uid)
	if err != nil || !reflect.DeepEqual(current, record) {
		return errors.Join(ErrInventoryChanged, err)
	}
	return nil
}

func closeSSHRemovalArchives(archives []*sshRemovalArchive) error {
	var err error
	for _, a := range archives {
		if a.capsule != nil {
			err = errors.Join(err, a.capsule.Close())
			a.capsule = nil
		}
	}
	return err
}

func inspectSSHRemovalEvidence(ctx context.Context, root *os.File, uid int) (archives []*sshRemovalArchive, operators []string, err error) {
	return inspectSSHRemovalInventory(ctx, root, uid, false)
}

func inspectSSHRemovalInventory(ctx context.Context, root *os.File, uid int, requireAbsent bool) (archives []*sshRemovalArchive, operators []string, err error) {
	if ctx == nil || root == nil {
		return nil, nil, ErrInventoryUnsafe
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, closeSSHRemovalArchives(archives))
			archives = nil
		}
	}()
	operators, err = inspectSSHRemovalOperatorPaths(root, uid, requireAbsent)
	if err != nil {
		return nil, nil, err
	}
	reader := inventoryReader{root: root, uid: uid, state: inventorySnapshot{nodes: map[string]inventoryStamp{}}}
	backup, err := reader.openDirectory(sshRemovalBackupParent)
	if err != nil {
		return nil, nil, err
	}
	seen := map[string]bool{}
	if backup != nil {
		defer backup.Close()
		identity, err := sshDirectoryImage(backup, uid)
		if err != nil || identity.Mode&07777 != 0700 {
			return nil, nil, errors.Join(ErrInventoryUnsafe, err)
		}
		names, err := sshDirectoryNames(backup, MaxDirectoryEntries)
		if err != nil {
			return nil, nil, err
		}
		for _, name := range names {
			if !strings.HasPrefix(name, sshRemovalBackupPrefix) {
				continue
			}
			if requireAbsent {
				return nil, nil, ErrInventoryUnsafe
			}
			instance := strings.TrimPrefix(name, sshRemovalBackupPrefix)
			if !lowerDigest.MatchString(instance) || len(archives) >= maxSSHRemovalArchives {
				return archives, nil, ErrInventoryUnsafe
			}
			directory, err := openSSHRetainedDirectory(backup, name)
			if err != nil {
				return archives, nil, err
			}
			a := &sshRemovalArchive{capsule: directory}
			archives = append(archives, a)
			intent, err := readSSHPrivateChild(directory, sshRemovalIntentName, uid, maxSSHOwnerBytes)
			if err != nil {
				return archives, nil, err
			}
			a.intent = &intent
			a.record, err = decodeSSHRemovalRelocation(intent.data, uid)
			if err != nil || a.record.Archive.Instance != instance {
				return archives, nil, errors.Join(ErrInventoryUnsafe, err)
			}
			complete, err := readSSHPrivateChild(directory, sshRemovalCompleteName, uid, maxSSHOwnerBytes)
			if err == nil {
				a.completed = true
				a.complete = &complete
			} else if !errors.Is(err, unix.ENOENT) {
				return archives, nil, err
			}
			if err := a.validateHistory(root, uid); err != nil {
				return archives, nil, err
			}
			seen[instance] = true
		}
	}
	parent, err := reader.openDirectory(sshStateParent)
	if err != nil {
		return archives, nil, err
	}
	if parent != nil {
		defer parent.Close()
		names, err := sshDirectoryNames(parent, MaxDirectoryEntries)
		if err != nil {
			return archives, nil, err
		}
		for _, name := range names {
			if err := ctx.Err(); err != nil {
				return archives, nil, err
			}
			if name == sshStateName || name == sshOwnerName || strings.HasPrefix(name, sshStateStagePrefix) || strings.HasPrefix(name, sshAbortedPrefix) || strings.HasPrefix(name, sshRetiredPrefix) || strings.HasPrefix(name, sshRetirementReceiptPrefix) {
				return archives, nil, fmt.Errorf("SSH recovery is incomplete; restore and independently verify original access before removal: %w", ErrInventoryUnsafe)
			}
			if !strings.HasPrefix(name, sshRestoredPrefix) {
				continue
			}
			if requireAbsent {
				return nil, nil, ErrInventoryUnsafe
			}
			instance := strings.TrimPrefix(name, sshRestoredPrefix)
			for _, suffix := range []string{".owner.json", ".intent.json", ".complete.json"} {
				instance = strings.TrimSuffix(instance, suffix)
			}
			if !lowerDigest.MatchString(instance) {
				return archives, nil, ErrInventoryUnsafe
			}
			if seen[instance] {
				continue
			}
			if len(archives) >= maxSSHRemovalArchives {
				return archives, nil, ErrInventoryBounds
			}
			intent, err := readSSHPrivateChild(parent, sshRestoredPrefix+instance+".intent.json", uid, maxSSHOwnerBytes)
			if err != nil {
				return archives, nil, err
			}
			record, err := decodeSSHRestoredRetirement(intent.data, uid)
			if err != nil || record.Instance != instance || (record.Schema != 2 && record.Schema != 3) {
				return archives, nil, errors.Join(ErrInventoryUnsafe, err)
			}
			complete, err := readSSHPrivateChild(parent, record.name(".complete.json"), uid, maxSSHOwnerBytes)
			if err != nil || !bytes.Equal(complete.data, intent.data) {
				return archives, nil, errors.Join(ErrInventoryChanged, err)
			}
			if err := attestSSHRestoredArchive(parent, record, uid, 2); err != nil {
				return archives, nil, err
			}
			if err := checkSSHCompletedRestoration(root, parent, uid, record); err != nil {
				return archives, nil, err
			}
			a := &sshRemovalArchive{record: sshRemovalRelocation{Schema: 1, Purpose: sshRemovalPurpose, Archive: record, Images: map[string]sshRemovalImage{}}}
			sources, err := sshRemovalSources(record)
			if err != nil {
				return archives, nil, err
			}
			for name, source := range sources {
				if name == record.name("") {
					continue
				}
				p, err := sshRemovalOpenParent(root, uid, source)
				if err != nil {
					return archives, nil, err
				}
				image, readErr := sshRemovalReadObject(p, path.Base(source), uid)
				var closeErr error
				if p != nil {
					closeErr = p.Close()
				}
				if readErr != nil || closeErr != nil {
					return archives, nil, errors.Join(readErr, closeErr)
				}
				a.record.Images[name] = sshRemovalObject(image)
			}
			archives = append(archives, a)
			if err := a.validateHistory(root, uid); err != nil {
				return archives, nil, err
			}
			seen[instance] = true
		}
	}
	known := map[string]bool{}
	for _, a := range archives {
		sources, sourceErr := sshRemovalSources(a.record.Archive)
		if sourceErr != nil {
			return archives, nil, sourceErr
		}
		for _, source := range sources {
			known[source] = true
		}
	}
	for directory, prefix := range map[string]string{"/etc/ssh": ".syswarden-ssh-main-", "/etc/ssh/sshd_config.d": ".syswarden-ssh-drop-"} {
		p, openErr := reader.openDirectory(directory)
		if openErr != nil {
			return archives, nil, openErr
		}
		if p == nil {
			continue
		}
		names, readErr := sshDirectoryNames(p, MaxDirectoryEntries)
		closeErr := p.Close()
		if readErr != nil || closeErr != nil {
			return archives, nil, errors.Join(readErr, closeErr)
		}
		for _, name := range names {
			if strings.HasPrefix(name, prefix) && !known[directory+"/"+name] {
				return archives, nil, fmt.Errorf("unattributed SSH recovery candidate requires explicit recovery: %w", ErrInventoryUnsafe)
			}
		}
	}
	if len(archives) > 0 {
		snapshot, err := collectInventory(root, uid)
		if err != nil {
			return archives, nil, err
		}
		if err := checkSSHStateIsolation(snapshot); err != nil {
			return archives, nil, err
		}
	}
	return archives, operators, ctx.Err()
}

func ensureSSHRemovalBackupParent(root *os.File, uid int) (*os.File, error) {
	// /var/backups is administrator/system provisioned. Never create ancestors.
	reader := inventoryReader{root: root, uid: uid, state: inventorySnapshot{nodes: map[string]inventoryStamp{}}}
	parent, err := reader.openDirectory("/var/backups")
	if err != nil || parent == nil {
		return nil, errors.Join(ErrInventoryUnsafe, err)
	}
	defer parent.Close()
	err = unix.Mkdirat(int(parent.Fd()), path.Base(sshRemovalBackupParent), 0700)
	if err != nil && !errors.Is(err, unix.EEXIST) {
		return nil, err
	}
	directory, err := openSSHRetainedDirectory(parent, path.Base(sshRemovalBackupParent))
	if err != nil {
		return nil, err
	}
	identity, err := sshDirectoryImage(directory, uid)
	if err != nil || identity.Mode&07777 != 0700 {
		return nil, errors.Join(ErrInventoryUnsafe, err, directory.Close())
	}
	if err := parent.Sync(); err != nil {
		return nil, errors.Join(err, directory.Close())
	}
	return directory, nil
}

func retireSSHRemovalEvidence(ctx context.Context, root *os.File, uid int, guard func() error, ops sshProvisionOps) (summary RemovalEvidenceSummary, err error) {
	if ctx == nil || root == nil || guard == nil || ops.sync == nil || ops.rename == nil {
		return summary, ErrInventoryUnsafe
	}
	if err := guard(); err != nil {
		return summary, err
	}
	archives, operators, err := inspectSSHRemovalEvidence(ctx, root, uid)
	defer func() {
		err = errors.Join(err, closeSSHRemovalArchives(archives))
		if err != nil {
			summary = RemovalEvidenceSummary{}
		}
	}()
	if err != nil {
		return summary, err
	}
	summary.OperatorPaths = operators
	if len(archives) == 0 {
		summary.EvidenceRetired = true
		return summary, guard()
	}
	backup, err := ensureSSHRemovalBackupParent(root, uid)
	if err != nil {
		return summary, err
	}
	defer func() { err = errors.Join(err, backup.Close()) }()
	backupIdentity, err := sshDirectoryImage(backup, uid)
	if err != nil {
		return summary, err
	}
	// All six objects must share the destination filesystem before any rename.
	for _, a := range archives {
		owner, err := a.record.Archive.validate(uid)
		if err != nil || owner.Directory.Device != backupIdentity.Device {
			return summary, fmt.Errorf("SSH private recovery evidence crosses filesystems; preserve all original artifacts: %w", errors.Join(unix.EXDEV, err))
		}
		for _, image := range a.record.Images {
			if image.State.Device != backupIdentity.Device {
				return summary, fmt.Errorf("SSH private recovery evidence crosses filesystems; preserve all original artifacts: %w", unix.EXDEV)
			}
		}
	}
	outerGuard := guard
	guard = func() error {
		if err := outerGuard(); err != nil {
			return err
		}
		snapshot, err := collectInventory(root, uid)
		if err != nil {
			return err
		}
		if err := checkSSHStateIsolation(snapshot); err != nil {
			return err
		}
		for _, a := range archives {
			if err := checkSSHStageIsolation(snapshot, nil, a.record.Archive.Transaction); err != nil {
				return err
			}
		}
		return ctx.Err()
	}
	for _, a := range archives {
		if err := ctx.Err(); err != nil {
			return summary, err
		}
		if err := guard(); err != nil {
			return summary, err
		}
		if err := a.validateHistory(root, uid); err != nil {
			return summary, err
		}
		if a.capsule == nil {
			name := sshRemovalBackupPrefix + a.record.Archive.Instance
			if err := unix.Mkdirat(int(backup.Fd()), name, 0700); err != nil {
				return summary, err
			}
			directory, err := openSSHRetainedDirectory(backup, name)
			if err != nil {
				return summary, err
			}
			a.capsule = directory
			identity, err := sshDirectoryImage(directory, uid)
			if err != nil || identity.Mode&07777 != 0700 {
				return summary, errors.Join(ErrInventoryUnsafe, err)
			}
			a.record.Capsule = &identity
			wire, err := json.Marshal(a.record)
			if err != nil {
				return summary, err
			}
			intent, err := writeSSHPrivateChild(directory, sshRemovalIntentName, wire, uid, ops.sync)
			if err != nil {
				return summary, err
			}
			a.intent = &intent
			if err := ops.sync(backup); err != nil {
				return summary, err
			}
		}
		sources, err := sshRemovalSources(a.record.Archive)
		if err != nil {
			return summary, err
		}
		for _, name := range sortedKeys(sources) {
			if err := ctx.Err(); err != nil {
				return summary, err
			}
			if err := guard(); err != nil {
				return summary, err
			}
			moved, err := a.checkObjects(root, uid)
			if err != nil {
				return summary, err
			}
			if moved[name] {
				// A previous process may have renamed successfully but lost its
				// source-directory sync result. Retry that durability boundary.
				parent, openErr := sshRemovalOpenParent(root, uid, sources[name])
				if openErr != nil {
					return summary, openErr
				}
				if parent != nil {
					if err := errors.Join(ops.sync(parent), parent.Close()); err != nil {
						return summary, err
					}
				}
				if err := ops.sync(a.capsule); err != nil {
					return summary, err
				}
				continue
			}
			source, err := sshRemovalOpenParent(root, uid, sources[name])
			if err != nil || source == nil {
				return summary, errors.Join(ErrInventoryChanged, err)
			}
			renameErr := ops.rename(int(source.Fd()), path.Base(sources[name]), int(a.capsule.Fd()), name, unix.RENAME_NOREPLACE)
			syncErr := errors.Join(ops.sync(source), ops.sync(a.capsule))
			closeErr := source.Close()
			if renameErr != nil || syncErr != nil || closeErr != nil {
				return summary, errors.Join(renameErr, syncErr, closeErr)
			}
		}
		if err := a.validateHistory(root, uid); err != nil {
			return summary, err
		}
		if err := guard(); err != nil {
			return summary, err
		}
		if !a.completed {
			record, err := a.completion(uid)
			if err != nil {
				return summary, err
			}
			wire, err := json.Marshal(record)
			if err != nil {
				return summary, err
			}
			complete, err := writeSSHPrivateChild(a.capsule, sshRemovalCompleteName, wire, uid, ops.sync)
			if err != nil {
				return summary, err
			}
			a.completed = true
			a.complete = &complete
		}
		if err := ops.sync(a.capsule); err != nil {
			return summary, err
		}
		if err := ops.sync(backup); err != nil {
			return summary, err
		}
		if err := a.validateHistory(root, uid); err != nil {
			return summary, err
		}
		summary.BackupPaths = append(summary.BackupPaths, sshRemovalBackupParent+"/"+sshRemovalBackupPrefix+a.record.Archive.Instance)
	}
	summary.EvidenceRetired = true
	return summary, guard()
}

// RetireRemovalEvidence relocates only independently accepted, restored SSH
// archives. The caller must hold the exclusive removal lifecycle lease and its
// durable tombstone guard through this call. It never deletes or copies data.
func RetireRemovalEvidence(parent context.Context, lease *RemovalLifecycle, guard func() error) (summary RemovalEvidenceSummary, err error) {
	if parent == nil || lease == nil || (lease.purpose != privateRemovalLifecycle && lease.purpose != productRemovalLifecycle) || guard == nil || os.Geteuid() != 0 {
		return summary, ErrInventoryUnsafe
	}
	ctx, cancel := context.WithTimeout(parent, 2*time.Minute)
	defer cancel()
	check := func() error { return errors.Join(lease.Revalidate(), guard()) }
	if lease.absenceContext != nil {
		if err := check(); err != nil {
			return summary, err
		}
		return RemovalEvidenceSummary{EvidenceRetired: true}, nil
	}
	root, err := os.Open("/")
	if err != nil {
		return summary, err
	}
	defer func() {
		err = errors.Join(err, root.Close())
		if err != nil {
			summary = RemovalEvidenceSummary{}
		}
	}()
	return retireSSHRemovalEvidence(ctx, root, 0, check, sshProvisionDefaults())
}
