//go:build linux

package firewall

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"syscall"

	"golang.org/x/sys/unix"
	"syswarden-cli/pkg/wireguardstate"
)

// Identity survives a rename, including a cold restart. File bytes, metadata,
// attributes, filesystem and kernel object generation are all bound. An empty
// result denotes absence. Never follow a link or open a FIFO for blocking I/O.
func nftPolicyFileObject(path, expectedSHA string) (string, error) {
	if err := attestNFTStateDirectory(filepath.Dir(path)); err != nil {
		return "", err
	}
	file, err := openRootedNFTFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	return identifyNFTPolicyFile(file, expectedSHA, func() (os.FileInfo, error) { return os.Lstat(path) })
}

func identifyNFTPolicyFile(file *os.File, expectedSHA string, named func() (os.FileInfo, error)) (string, error) {
	defer file.Close()
	before, err := file.Stat()
	if err != nil {
		return "", err
	}
	if err := validatePrivateNFTFileIdentity(before, maximumNFTJournalFieldBytes); err != nil {
		return "", err
	}
	st := before.Sys().(*syscall.Stat_t)
	var birth unix.Statx_t
	if err := unix.Statx(int(file.Fd()), "", unix.AT_EMPTY_PATH, unix.STATX_BTIME|unix.STATX_INO, &birth); err != nil {
		return "", err
	}
	if birth.Mask&unix.STATX_BTIME == 0 || birth.Ino != st.Ino {
		return "", fmt.Errorf("persistent firewall policy creation identity unavailable")
	}
	handle, _, err := unix.NameToHandleAt(int(file.Fd()), "", unix.AT_EMPTY_PATH)
	if err != nil {
		return "", fmt.Errorf("read persistent firewall policy object generation: %w", err)
	}
	if handle.Size() == 0 || handle.Size() > 128 {
		return "", fmt.Errorf("invalid persistent firewall policy object generation")
	}
	uuid, err := wireguardstate.CaptureFilesystemUUID(file)
	if err != nil {
		return "", err
	}
	if uuid == "" {
		uuid = fmt.Sprintf("dev-%d", st.Dev)
	}
	attrs, err := readNFTPersistenceXattrs(file)
	if err != nil {
		return "", err
	}
	content := sha256.New()
	size, err := io.Copy(content, io.LimitReader(file, maximumNFTJournalFieldBytes+1))
	if err != nil {
		return "", err
	}
	digest := fmt.Sprintf("%x", content.Sum(nil))
	after, err := named()
	if err != nil || !sameNFTPersistenceIdentity(before, after) || size != before.Size() || expectedSHA != "" && digest != expectedSHA {
		return "", fmt.Errorf("persistent firewall policy changed during observation")
	}
	identity := fmt.Sprintf("nft-policy-object-v1\n%s\n%d:%x\n%d:%d:%d\n%d:%d:%d:%d:%d\n%s\n%s",
		uuid, handle.Type(), handle.Bytes(), st.Ino, birth.Btime.Sec, birth.Btime.Nsec,
		st.Mode, st.Uid, st.Gid, st.Mtim.Sec, st.Mtim.Nsec, nftPersistenceXattrDigest(attrs), digest)
	return nftSHA256Hex([]byte(identity)), nil
}

func nftJournalPolicyPaths(directory string, j *nftTransactionJournal) (string, string) {
	return filepath.Join(directory, filepath.Base(nftStateFile)), filepath.Join(directory, ".firewall-policy-"+j.TransactionID+".pending")
}

// A rename that changed the durable phase but whose directory sync failed can
// leave the in-memory phase one step behind. A persisted decision never rolls back.
func checkNFTPolicyJournal(directory string, j *nftTransactionJournal, committed bool) error {
	durable, err := readNFTTransactionJournal(directory)
	if err != nil {
		return err
	}
	if (durable.Phase == nftTransactionPersisted) != committed || (j.Phase == nftTransactionPersisted) != committed {
		return fmt.Errorf("firewall recovery decision changed")
	}
	if durable.Phase != j.Phase && !(j.Phase == nftTransactionPrepared && durable.Phase == nftTransactionApplied) && !(j.Phase == nftTransactionApplied && durable.Phase == nftTransactionVerified) {
		return fmt.Errorf("firewall recovery phase differs from the original decision")
	}
	expected := *j
	expected.Phase = durable.Phase
	if !reflect.DeepEqual(&expected, durable) {
		return fmt.Errorf("firewall recovery journal identity changed")
	}
	if !committed && len(j.CandidateOwnership) != 0 {
		receipt, err := readOptionalNFTPolicyOwnership(filepath.Join(directory, nftPolicyOwnershipName))
		if err != nil || !bytes.Equal(receipt, j.PreviousOwnership) {
			return fmt.Errorf("previous firewall ownership receipt changed; retain the recovery journal")
		}
	}
	if j.SchemaVersion != 2 {
		_, stage := nftJournalPolicyPaths(directory, j)
		if _, err := os.Lstat(stage + ".exchange"); !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("unresolved firewall policy exchange at %s; retain the recovery journal", stage+".exchange")
		}
	}
	return nil
}

// Publication and rollback use the same staged path. Exchange keeps the exact
// displaced inode and its attributes until the durable decision is known.
// First install moves exclusively into an absent destination in either direction.
func moveNFTPolicy(from, to string, exchange bool) error {
	flags := uint(unix.RENAME_NOREPLACE)
	if exchange {
		flags = unix.RENAME_EXCHANGE
	}
	return unix.Renameat2(unix.AT_FDCWD, from, unix.AT_FDCWD, to, flags)
}

// A concurrent replacement captured by the move belongs back at its original
// pathname. Only reverse our own observed move; keep both images on ambiguity.
func moveNFTJournalPolicy(from, to, sourceID, destinationID, active string, move func(string, string, bool) error) error {
	exchange := destinationID != ""
	if err := move(from, to, exchange); err != nil {
		return err
	}
	actualSource, sourceErr := nftPolicyFileObject(from, "")
	actualDest, destErr := nftPolicyFileObject(to, "")
	if sourceErr == nil && destErr == nil && actualSource == destinationID && actualDest == sourceID {
		return nil
	}
	// An unexpected source can itself be a link or other unrecognized object.
	// If the other end still has the expected state, exchange preserves both.
	// Never displace a new administrator object at the live name. Only a
	// transaction-owned live image (or expected first-install absence) can
	// be used to return the displaced object to that name.
	reverse := from == active && sourceErr == nil && actualSource == destinationID || to == active && destErr == nil && actualDest == sourceID
	if reverse && !exchange && from == active {
		// The previous policy was absent. Only restore to a still-empty name.
		return errors.Join(fmt.Errorf("administrator policy raced first-install rollback"), moveNFTPolicy(to, from, false), syncDirectory(filepath.Dir(active)))
	}
	if reverse && exchange {
		stage, expectedLive := from, sourceID
		if from == active {
			stage, expectedLive = to, destinationID
		}
		if err := returnNFTDisplacedPolicy(active, stage, expectedLive, unix.Renameat2); err != nil {
			return err
		}
	}
	return fmt.Errorf("firewall policy changed during rename; inspect the retained journal and staged objects")
}

// A second exchange can displace an administrator policy installed after the
// first postcheck. Capture the expected live file, then use no-replace renames
// for every return. A collision preserves both objects for reviewed recovery.
func returnNFTDisplacedPolicy(active, stage, expectedLive string, rename nftCustodyRename) (result error) {
	if filepath.Dir(active) != filepath.Dir(stage) || filepath.Clean(active) != active || active == "/" {
		return fmt.Errorf("firewall exchange paths do not share their original directory")
	}
	parent, err := openNFTPolicyParent(stage)
	if err != nil {
		return err
	}
	defer parent.Close()
	stage = filepath.Base(stage)
	active = filepath.Base(active)
	custody, err := openNFTPolicyCustody(parent, stage+".exchange", true)
	if err != nil {
		return err
	}
	defer custody.Close()
	defer func() { result = errors.Join(result, removeEmptyNFTCustody(parent, custody)) }()
	move := func(from *os.File, fromName string, to *os.File, toName string) error {
		if err := attestNFTPolicyCustody(parent, custody); err != nil {
			return err
		}
		return rename(int(from.Fd()), fromName, int(to.Fd()), toName, unix.RENAME_NOREPLACE)
	}
	if err := move(parent, active, custody, "captured"); err != nil {
		return err
	}
	captured, err := nftPolicyFileObjectAt(custody, "captured")
	if err != nil || captured != expectedLive {
		return errors.Join(fmt.Errorf("preserve concurrent administrator policy in %s", filepath.Join(parent.Name(), custody.Name())), err, move(custody, "captured", parent, active), custody.Sync(), parent.Sync())
	}
	if err := move(parent, stage, parent, active); err != nil {
		return errors.Join(fmt.Errorf("retain displaced policy in %s", filepath.Join(parent.Name(), custody.Name())), err, custody.Sync(), parent.Sync())
	}
	return errors.Join(move(custody, "captured", parent, stage), custody.Sync(), parent.Sync())
}

func publishNFTJournalPolicy(directory, candidatePath string, j *nftTransactionJournal) error {
	if err := checkNFTActivePolicyObject(directory, j, false); err != nil {
		return err
	}
	if j.SchemaVersion != nftTransactionJournalSchemaVersion || j.Phase != nftTransactionVerified {
		return fmt.Errorf("persistent publication requires verified policy identities")
	}
	active, stage := nftJournalPolicyPaths(directory, j)
	if err := moveNFTPolicy(candidatePath, stage, false); err != nil {
		return err
	}
	if err := errors.Join(syncDirectory(directory), syncDirectory(filepath.Dir(candidatePath))); err != nil {
		return err
	}
	staged, err := nftPolicyFileObject(stage, "")
	if err != nil || staged != j.CandidateObject {
		return fmt.Errorf("staged firewall policy changed before publication")
	}
	if err := moveNFTJournalPolicy(stage, active, j.CandidateObject, j.PreviousObject, active, moveNFTPolicy); err != nil {
		return err
	}
	return syncDirectory(directory)
}

func restoreNFTJournalPolicy(directory string, j *nftTransactionJournal) error {
	if err := checkNFTPolicyJournal(directory, j, false); err != nil {
		return err
	}
	active, stage := nftJournalPolicyPaths(directory, j)
	if j.SchemaVersion == 2 {
		// Older journals bound only bytes. An unchanged prior policy needs no write.
		// A candidate-looking replacement has no recoverable inode attribution.
		if err := verifyNFTPersistentPolicy(active, j.PreviousPersistentExists, j.PreviousPersistentSHA256); err != nil {
			return fmt.Errorf("legacy firewall policy differs from its previous state; preserve the active file and journal for reviewed recovery: %w", err)
		}
		return nil
	}
	current, err := nftPolicyFileObject(active, "")
	if err != nil {
		return err
	}
	saved, err := nftPolicyFileObject(stage, "")
	if err != nil {
		return err
	}
	captured, err := nftPolicyFileObjectInCustody(stage + ".retiring")
	if err != nil {
		return err
	}
	if captured != "" && (saved != "" || current != j.PreviousObject || captured != j.CandidateObject) {
		return fmt.Errorf("firewall policy quarantine differs from the original transaction; preserve the active file and journal")
	}
	if current == j.PreviousObject && (saved == "" || saved == j.CandidateObject) {
		return nil
	}
	if j.Phase != nftTransactionVerified || current != j.CandidateObject || saved != j.PreviousObject {
		return fmt.Errorf("firewall policy ownership differs from the recorded transaction; retain the active file and journal")
	}
	if err := moveNFTJournalPolicy(active, stage, j.CandidateObject, j.PreviousObject, active, moveNFTPolicy); err != nil {
		return err
	}
	return syncDirectory(directory)
}

func checkNFTActivePolicyObject(directory string, j *nftTransactionJournal, committed bool) error {
	if err := checkNFTPolicyJournal(directory, j, committed); err != nil {
		return err
	}
	return checkNFTJournalDiskObjects(directory, j, committed)
}

// After exchange, the journal remains verified until both objects are checked.
// A same-byte replacement must not move this decision forward to persisted.
func checkNFTJournalDiskObjects(directory string, j *nftTransactionJournal, published bool) error {
	active, stage := nftJournalPolicyPaths(directory, j)
	exists, expected, digest := j.PreviousPersistentExists, j.PreviousObject, j.PreviousPersistentSHA256
	if published {
		exists, expected, digest = true, j.CandidateObject, j.CandidatePersistentSHA256
	}
	if j.SchemaVersion == 2 {
		return verifyNFTPersistentPolicy(active, exists, digest)
	}
	current, err := nftPolicyFileObject(active, "")
	if err != nil || current != expected {
		return fmt.Errorf("active firewall policy object changed; preserve the recovery journal")
	}
	expectedStage := j.CandidateObject
	if published {
		expectedStage = j.PreviousObject
	}
	saved, err := nftPolicyFileObject(stage, "")
	if err != nil || saved != "" && saved != expectedStage {
		return fmt.Errorf("staged firewall policy object changed; preserve the recovery journal")
	}
	captured, err := nftPolicyFileObjectInCustody(stage + ".retiring")
	if err != nil || captured != "" && (saved != "" || captured != expectedStage) {
		return fmt.Errorf("firewall policy retirement custody is ambiguous; preserve the recovery journal")
	}
	if published && j.Phase == nftTransactionVerified && (saved != j.PreviousObject || captured != "") {
		return fmt.Errorf("previous firewall policy staging changed before the persistence decision; retain the recovery journal")
	}
	return nil
}

// An interrupted staging disposal has one private file at this fixed location.
func nftPolicyFileObjectInCustody(custody string) (string, error) {
	parent, err := openNFTPolicyParent(custody)
	if err != nil {
		return "", err
	}
	defer parent.Close()
	directory, err := openNFTPolicyCustody(parent, filepath.Base(custody), false)
	if errors.Is(err, errNFTCustodyAbsent) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	defer directory.Close()
	names, err := directory.Readdirnames(2)
	if err != nil || len(names) != 1 || names[0] != "captured" {
		return "", fmt.Errorf("unexpected contents in private firewall staging directory %s", custody)
	}
	id, err := nftPolicyFileObjectAt(directory, "captured")
	if err != nil || id == "" {
		return "", errors.Join(fmt.Errorf("private firewall staging object disappeared or changed"), err)
	}
	return id, attestNFTPolicyCustody(parent, directory)
}

// Quarantine before unlinking. An unexpected object at the public staging
// pathname is returned only to an absent name. The final unlink addresses
// the private directory through its pinned descriptor.
func retireNFTPolicyStage(stage, expected string, check func() error, rename nftCustodyRename) error {
	parent, err := openNFTPolicyParent(stage)
	if err != nil {
		return err
	}
	defer parent.Close()
	stage = filepath.Base(stage)
	source, err := nftPolicyFileObjectAt(parent, stage)
	if err != nil {
		return err
	}
	if source != "" && source != expected {
		return fmt.Errorf("firewall policy staging changed; preserve the recovery journal")
	}
	custody, err := openNFTPolicyCustody(parent, stage+".retiring", source != "")
	if source == "" && errors.Is(err, errNFTCustodyAbsent) {
		return nil
	}
	if err != nil {
		return err
	}
	defer custody.Close()
	if source != "" {
		if err := rename(int(parent.Fd()), stage, int(custody.Fd()), "captured", unix.RENAME_NOREPLACE); err != nil {
			return err
		}
		if err := errors.Join(custody.Sync(), parent.Sync()); err != nil {
			return err
		}
	}
	captured, err := nftPolicyFileObjectAt(custody, "captured")
	if err != nil || captured != expected || captured == "" {
		if source != "" {
			if bindErr := attestNFTPolicyCustody(parent, custody); bindErr != nil {
				return errors.Join(err, bindErr)
			}
			return errors.Join(fmt.Errorf("unexpected captured firewall staging object"), err, unix.Renameat2(int(custody.Fd()), "captured", int(parent.Fd()), stage, unix.RENAME_NOREPLACE), custody.Sync(), parent.Sync())
		}
		return fmt.Errorf("interrupted firewall custody at %s is ambiguous; retain the recovery journal", filepath.Join(parent.Name(), custody.Name()))
	}
	if err := check(); err != nil {
		return err
	}
	if err := attestNFTPolicyCustody(parent, custody); err != nil {
		return err
	}
	if captured, err = nftPolicyFileObjectAt(custody, "captured"); err != nil || captured != expected {
		return fmt.Errorf("private firewall staging object changed")
	}
	if err := unix.Unlinkat(int(custody.Fd()), "captured", 0); err != nil {
		return err
	}
	if err := custody.Sync(); err != nil {
		return err
	}
	return removeEmptyNFTCustody(parent, custody)
}

func finishNFTJournalPolicy(directory string, j *nftTransactionJournal, committed bool) error {
	_, stage := nftJournalPolicyPaths(directory, j)
	check := func() error { return checkNFTActivePolicyObject(directory, j, committed) }
	if err := check(); err != nil {
		return err
	}
	if j.SchemaVersion != 2 {
		expected := j.CandidateObject
		if committed {
			expected = j.PreviousObject
		}
		if err := retireNFTPolicyStage(stage, expected, check, unix.Renameat2); err != nil {
			return err
		}
		if err := syncDirectory(directory); err != nil {
			return err
		}
		if err := check(); err != nil {
			return err
		}
	}
	return removeNFTTransactionJournal(directory)
}
