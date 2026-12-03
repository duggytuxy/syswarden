//go:build linux

package system

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"golang.org/x/sys/unix"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
)

const debFinishRoot = "/var/backups/syswarden-deb-removal-v1"
const debFinishHelper = "finisher"
const debFinishSchema = "syswarden-dpkg-removal/v1"
const debFinishNonceAttribute = "user.syswarden.deb-removal-v1"

var debFinishBootPattern = regexp.MustCompile("^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\n$")

// RequireUnoccupiedDEBRemovalEnrollment is also checked under the shared
// activation lifecycle before a new legacy completion intent may be published.
// An occupied name grants no authority over its contents.
func RequireUnoccupiedDEBRemovalEnrollment() error {
	return requireUnoccupiedDEBRemovalEnrollment(debFinishRoot)
}

func requireUnoccupiedDEBRemovalEnrollment(path string) error {
	_, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("inspect Debian removal enrollment: %w", err)
	}
	return errors.New("preserve the occupied Debian removal enrollment; review its original transaction before starting new work")
}

type debFinishFile struct {
	Generation debFinishGeneration `json:"generation"`
	Bytes      int64               `json:"bytes"`
	SHA256     string              `json:"sha256"`
}

// The issuer verifies the original signed archive and the native installation
// receipt, including the installed generation. These fields retain that result
// without giving untrusted disk records or a caller-supplied digest authority.
type nativeDEBFinishOrigin struct {
	PrermSHA256               string         `json:"prerm_sha256"`
	ManifestSHA256            string         `json:"manifest_sha256"`
	SignatureSHA256           string         `json:"signature_sha256"`
	TrustedKeyID              string         `json:"trusted_key_id"`
	Artifact                  updateArtifact `json:"artifact"`
	Package                   string         `json:"package"`
	Version                   string         `json:"version"`
	Architecture              string         `json:"architecture"`
	PolicySHA256              string         `json:"policy_sha256"`
	ArchiveInventorySHA256    string         `json:"archive_inventory_sha256"`
	InstallationReceiptSHA256 string         `json:"installation_receipt_sha256"`
	RepairExecutionSHA256     string         `json:"repair_execution_sha256,omitempty"`
	InstalledCLI              debFinishFile  `json:"installed_cli"`
	InstalledPrerm            debFinishFile  `json:"installed_prerm"`
}
type nativeDEBFinishOriginReader func(context.Context, string) (nativeDEBFinishOrigin, error)

type debFinishIntent struct {
	Prepared        *debPreparedHandoff     `json:"preparation,omitempty"`
	Origin          nativeDEBFinishOrigin   `json:"origin"`
	Schema          string                  `json:"schema"`
	Nonce           string                  `json:"nonce"`
	Boot            string                  `json:"boot"`
	Manager         apkNativeProcess        `json:"manager"`
	ArgumentsSHA256 string                  `json:"arguments_sha256"`
	Package         string                  `json:"package"`
	Root            debFinishGeneration     `json:"root"`
	Backend         debFinishDatabaseOrigin `json:"backend"`
	Checkpoint      debFinishCheckpoint     `json:"checkpoint"`
	Helper          debFinishFile           `json:"helper"`
	InstalledCLI    debFinishFile           `json:"installed_cli"`
}

func debFinishBootID() (string, error) {
	raw, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil || !debFinishBootPattern.Match(raw) {
		return "", errors.Join(errors.New("Debian removal boot identity is unavailable"), err)
	}
	return string(raw[:len(raw)-1]), nil
}
func debFinishTicket(i debFinishIntent) (string, []byte) {
	ticks := strconv.FormatUint(i.Manager.Start, 10)
	return "native-" + strconv.Itoa(i.Manager.PID) + "-" + i.Boot + "-" + ticks, []byte(i.Boot + " " + ticks + "\n")
}

func inspectDEBFinishFile(file *os.File, mode os.FileMode, max int64) (debFinishFile, error) {
	var empty debFinishFile
	info, err := file.Stat()
	if err != nil {
		return empty, err
	}
	id, err := exactRemovalArtifactIdentity(info)
	if err != nil || !info.Mode().IsRegular() || info.Mode() != mode || id.nlink != 1 || int64(id.uid) != int64(os.Geteuid()) || int64(id.gid) != int64(os.Getegid()) || id.size <= 0 || id.size > max {
		return empty, errors.Join(errors.New("Debian removal file metadata differs"), err)
	}
	obj, err := debFinishFileGeneration(file)
	if err != nil {
		return empty, err
	}
	sum := sha256.New()
	n, err := io.Copy(sum, io.NewSectionReader(file, 0, id.size))
	if err != nil || n != id.size {
		return empty, errors.Join(errors.New("Debian removal file cannot be hashed completely"), err)
	}
	after, err := file.Stat()
	if err != nil {
		return empty, err
	}
	later, err := exactRemovalArtifactIdentity(after)
	if err != nil || later != id {
		return empty, errors.Join(errors.New("Debian removal file changed during hashing"), err)
	}
	return debFinishFile{obj, n, hex.EncodeToString(sum.Sum(nil))}, nil
}

func debFinishRootAt(path string, create bool) (*pinnedServiceDirectory, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, errors.New("Debian removal custody path is invalid")
	}
	for p := filepath.Dir(path); ; p = filepath.Dir(p) {
		info, err := os.Lstat(p)
		if err != nil || !info.IsDir() || info.Mode().Perm()&0022 != 0 || !serviceFileOwnedByCurrentUser(info) {
			return nil, errors.Join(errors.New("Debian removal custody ancestry is unsafe"), err)
		}
		if p == "/" {
			break
		}
	}
	parent, err := openExistingPinnedServiceDirectory(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	defer parent.close()
	if create {
		if err := parent.root.Mkdir(filepath.Base(path), 0700); err != nil {
			return nil, err
		}
		if err := parent.sync(); err != nil {
			return nil, err
		}
	}
	dir, err := openExistingPinnedServiceDirectory(path)
	if err != nil {
		return nil, err
	}
	info, err := dir.file.Stat()
	if err != nil || info.Mode() != os.ModeDir|0700 {
		dir.close()
		return nil, errors.Join(errors.New("Debian removal custody must be private"), err)
	}
	if err := attestRetainedDirectoryParent(filepath.Dir(path), parent, false); err != nil {
		dir.close()
		return nil, err
	}
	return dir, nil
}

func publishDEBFinishProgram(dir *pinnedServiceDirectory, installed *os.File, expected debFinishFile, nonce, name string, mode os.FileMode) (debFinishFile, error) {
	var empty debFinishFile
	if !(name == debFinishHelper && mode == 0500 || name == "terminal-prerm" && mode == 0400) {
		return empty, errors.New("unexpected retained Debian program")
	}
	fd, err := unix.Openat(dir.fd, ".", unix.O_TMPFILE|unix.O_RDWR|unix.O_CLOEXEC, uint32(mode))
	if err != nil {
		return empty, err
	}
	file := os.NewFile(uintptr(fd), "private-debian-removal-finisher")
	defer file.Close()
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(h, file), io.NewSectionReader(installed, 0, expected.Bytes))
	if err != nil || n != expected.Bytes || hex.EncodeToString(h.Sum(nil)) != expected.SHA256 {
		return empty, errors.Join(errors.New("Debian finisher copy differs from the admitted executable"), err)
	}
	if err := unix.Fsetxattr(fd, debFinishNonceAttribute, []byte(nonce), unix.XATTR_CREATE); err != nil {
		return empty, err
	}
	if err := errors.Join(file.Chmod(mode), file.Sync()); err != nil {
		return empty, err
	}
	if err := unix.Linkat(fd, "", dir.fd, name, unix.AT_EMPTY_PATH); err != nil {
		return empty, err
	}
	if err := dir.sync(); err != nil {
		return empty, err
	}
	return inspectDEBFinishFile(file, mode, maximumAPKExecutionHelperBytes)
}

func prepareNativeDEBFinish(ctx context.Context, manager apkNativeProcess, argv []byte, selected, expected string, authenticate nativeDEBFinishOriginReader) error {
	if os.Geteuid() != 0 || os.Getegid() != 0 || !validNativeProductPackageName(selected) || !validSHA256(expected) || ctx == nil || authenticate == nil {
		return errors.New("Debian removal enrollment lacks its authenticated target")
	}
	recheck := func() error {
		current, args, err := nativeRemovalAdmissionProcess(ctx)
		if err != nil || current != manager || !bytes.Equal(argv, args) {
			return errors.Join(errors.New("Debian removal enrollment lost its original dpkg action"), err)
		}
		return ctx.Err()
	}
	if err := recheck(); err != nil {
		return err
	}
	args, err := parseFirewallRemovalProcessArguments(argv)
	if err != nil {
		return err
	}
	name, _, err := attestNativeDEBFinishInvocation(ctx, manager, args)
	if err != nil || name != selected {
		return errors.Join(errors.New("Debian removal enrollment selected another action"), err)
	}
	if root := os.Getenv("DPKG_ROOT"); root != "" && root != "/" {
		return errors.New("alternate Debian root cannot enroll")
	}
	if db := os.Getenv("DPKG_ADMINDIR"); db != "" && db != "/var/lib/dpkg" {
		return errors.New("alternate Debian database cannot enroll")
	}
	boot, err := debFinishBootID()
	if err != nil {
		return err
	}
	self, err := os.Open("/proc/self/exe")
	if err != nil {
		return err
	}
	defer self.Close()
	st, err := self.Stat()
	if err != nil {
		return err
	}
	pub, err := os.Lstat("/opt/syswarden/bin/syswarden-cli")
	if err != nil || !os.SameFile(st, pub) {
		return errors.Join(errors.New("Debian removal enrollment must run the installed original CLI"), err)
	}
	installed, err := inspectDEBFinishFile(self, 0750, maximumAPKExecutionHelperBytes)
	if err != nil || installed.SHA256 != expected {
		return errors.Join(errors.New("Debian finisher differs from the build-bound original"), err)
	}
	backend, err := openDEBFinishBackend("/var/lib/dpkg", 0, 0)
	if err != nil {
		return err
	}
	defer backend.close()
	return backend.withLease(ctx, backend.origin, func() error {
		prior, err := observeDEBFinishCheckpoint(backend, selected)
		if err != nil {
			return err
		}
		origin, err := authenticate(ctx, selected)
		if err != nil {
			return err
		}
		if origin.InstalledCLI != installed || origin.InstalledPrerm.SHA256 != origin.PrermSHA256 || origin.Artifact.OS != "linux" || origin.Artifact.Format != "deb" || origin.Artifact.Architecture != "amd64" || (origin.Artifact.PackageName != selected && !(selected == "syswarden" && origin.Artifact.PackageName == "")) || origin.Package != selected || origin.Architecture != "amd64" || origin.Version != prior.Inventory.Version ||
			!validSHA256(origin.ManifestSHA256) || !validSHA256(origin.SignatureSHA256) || !validSHA256(origin.PolicySHA256) || !validSHA256(origin.PrermSHA256) ||
			!validSHA256(origin.ArchiveInventorySHA256) || !validSHA256(origin.InstallationReceiptSHA256) || origin.TrustedKeyID == "" ||
			!validSHA256(origin.Artifact.SHA256) || origin.Artifact.Size <= 0 || !safeAssetName(origin.Artifact.Filename) {
			return errors.New("original signed Debian installation custody differs from the live source")
		}
		prepared, err := observeDebPreparedHandoff(origin, false)
		if err != nil {
			return err
		}
		// Only a complete intent, executable and original-generation ticket are
		// published at the path captured by dpkg. A power cut during staging
		// preserves a private, unarmed preparation for independent inspection.
		parent, err := openExistingPinnedServiceDirectory(filepath.Dir(debFinishRoot))
		if err != nil {
			return err
		}
		defer parent.close()
		active := filepath.Base(debFinishRoot)
		if _, err := parent.root.Lstat(active); !errors.Is(err, os.ErrNotExist) {
			return errors.Join(errors.New("preserve existing Debian removal custody for explicit recovery; an unsealed earlier attempt requires its own recovery point"), err)
		}
		var random [32]byte
		if _, err := rand.Read(random[:]); err != nil {
			return err
		}
		nonce := hex.EncodeToString(random[:])
		staging := ".syswarden-deb-removal-preparing-" + nonce
		path := filepath.Join(filepath.Dir(debFinishRoot), staging)
		dir, err := debFinishRootAt(path, true)
		if err != nil {
			return err
		}
		defer dir.close()
		rootgen, err := debFinishFileGeneration(dir.file)
		if err != nil {
			return err
		}
		helper, err := publishDEBFinishProgram(dir, self, installed, nonce, debFinishHelper, 0500)
		if err != nil {
			return err
		}
		intent := debFinishIntent{
			Origin: origin, Schema: debFinishSchema, Nonce: nonce, Boot: boot, Manager: manager,
			ArgumentsSHA256: apkTransitionDigest(argv), Package: selected, Root: rootgen, Backend: backend.origin,
			Checkpoint: prior, Helper: helper, InstalledCLI: installed, Prepared: prepared,
		}
		raw, err := apkExecutionJSON(intent)
		if err != nil {
			return err
		}
		if err := writeAPKHookDirectoryRecord(dir, "intent.json", raw); err != nil {
			return err
		}
		if err := debFinishCommitment(dir, "intent", raw, true); err != nil {
			return err
		}
		ticket, contents := debFinishTicket(intent)
		if err := recheck(); err != nil {
			return err
		}
		if err := writeAPKHookDirectoryRecord(dir, ticket, contents); err != nil {
			return err
		}
		if err := attestRetainedDirectoryParent(path, dir, false); err != nil {
			return err
		}
		if err := recheck(); err != nil {
			return err
		}
		if err := backend.named(); err != nil {
			return err
		}
		if err := unix.Renameat2(parent.fd, staging, parent.fd, active, unix.RENAME_NOREPLACE); err != nil {
			return fmt.Errorf("preserve the original private Debian preparation at %s: %w", path, err)
		}
		return errors.Join(parent.sync(), attestRetainedDirectoryParent(debFinishRoot, dir, false))
	})
}

func readDEBFinishIntent(dir *pinnedServiceDirectory) (debFinishIntent, []byte, error) {
	return readDEBFinishIntentAt(dir, true)
}

func readDEBFinishIntentAt(dir *pinnedServiceDirectory, requireTicket bool) (debFinishIntent, []byte, error) {
	var i debFinishIntent
	raw, err := readAPKTransitionBytes(dir, "intent.json", 16384)
	if err != nil {
		return i, nil, err
	}
	if err := decodeAPKTransitionJSON(raw, &i); err != nil {
		return i, nil, err
	}
	g, err := debFinishFileGeneration(dir.file)
	if err != nil || g != i.Root || i.Schema != debFinishSchema || !validSHA256(i.Nonce) || !validNativeProductPackageName(i.Package) || !validSHA256(i.ArgumentsSHA256) || i.Manager.PID <= 1 || i.Manager.Start == 0 || !debFinishBootPattern.MatchString(i.Boot+"\n") {
		return i, nil, errors.Join(errors.New("Debian removal enrollment is malformed or changed"), err)
	}
	if err := debFinishCommitment(dir, "intent", raw, false); err != nil {
		return i, nil, err
	}
	if !requireTicket {
		return i, raw, nil
	}
	ticket, data := debFinishTicket(i)
	observed, err := readAPKTransitionBytes(dir, ticket, 128)
	if err != nil || !bytes.Equal(observed, data) {
		return i, nil, errors.Join(errors.New("original Debian removal routing ticket differs"), err)
	}
	return i, raw, nil
}

// Commit record bytes to the original directory while the native issuer has
// authority. An unrelated file at the same name cannot inherit this commitment.
func debFinishCommitment(dir *pinnedServiceDirectory, label string, raw []byte, create bool) error {
	if label != "intent" && label != "seal" && label != "closed" && label != "applying" && label != "barrier" {
		return errors.New("invalid Debian custody commitment")
	}
	name := "user.syswarden.deb-removal-" + label + "-v1"
	digest := []byte(apkTransitionDigest(raw))
	if create {
		err := unix.Fsetxattr(dir.fd, name, digest, unix.XATTR_CREATE)
		if err != nil && !errors.Is(err, unix.EEXIST) {
			return err
		}
		if err := dir.sync(); err != nil {
			return err
		}
	}
	var actual [65]byte
	n, err := unix.Fgetxattr(dir.fd, name, actual[:])
	if err != nil || n != len(digest) || !bytes.Equal(actual[:n], digest) {
		return errors.Join(errors.New("Debian original custody commitment differs"), err)
	}
	return nil
}
