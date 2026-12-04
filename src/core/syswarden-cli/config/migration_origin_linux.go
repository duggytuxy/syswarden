//go:build linux

package config

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

const migrationOriginAttribute = "user.syswarden.migration-origin-v1"

// DeclaresMigrationDefaults is only a reason to preserve an unproven file.
// The declaration never conveys permission to remove it.
func DeclaresMigrationDefaults(content []byte) bool {
	return bytes.HasPrefix(content, []byte(migratedDefaultsHeader))
}

func migrationOriginRole(relative string) bool {
	switch relative {
	case "config.toml", "modules/00-core.toml", "modules/10-network.toml", "modules/20-security.toml",
		"modules/30-waap.toml", "modules/40-integrations.toml", "modules/99-user.toml":
		return true
	default:
		return false
	}
}

const retainedUserScope = "retained-user:"
const unresolvedUserScope = "unresolved-user"

// MigrationScopePreservesUser distinguishes a retained or unresolved user
// override from a user file created by the original migration transaction.
func MigrationScopePreservesUser(scope string) bool { return validInitialMigrationUser(scope) }

func MigrationScopeMatchesUser(scope, fingerprint string) bool {
	return validMigrationGeneration(fingerprint) && scope == retainedUserScope+fingerprint
}

func validInitialMigrationUser(scope string) bool {
	return scope == unresolvedUserScope ||
		strings.HasPrefix(scope, retainedUserScope) && validMigrationGeneration(strings.TrimPrefix(scope, retainedUserScope))
}

func validMigrationOriginScope(relative, scope string) bool {
	if validMigrationGeneration(scope) {
		return true
	}
	return relative == "config.toml" && validInitialMigrationUser(scope)
}

func migrationOriginRecord(parent *os.Root, file *os.File, relative string, digest [sha256.Size]byte, creation bool) ([]byte, error) {
	if parent == nil || file == nil || !migrationOriginRole(relative) {
		return nil, fmt.Errorf("invalid generated migration file role")
	}
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.Mode().IsRegular() || info.Mode().Perm()&0037 != 0 {
		return nil, fmt.Errorf("migration origin requires a private regular file")
	}
	if creation && ((info.Mode().Perm() != 0600 && info.Mode().Perm() != 0640) ||
		info.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 || st.Nlink != 1 || int64(st.Uid) != int64(os.Geteuid())) {
		return nil, fmt.Errorf("generated migration origin requires an exclusive private owned inode")
	}
	fd := int(file.Fd())
	handle, _, err := unix.NameToHandleAt(fd, "", unix.AT_EMPTY_PATH)
	if err != nil {
		return nil, err
	}
	if handle.Size() == 0 || handle.Size() > 128 {
		return nil, fmt.Errorf("generated migration file generation is unavailable")
	}
	dir, err := parent.Open(".")
	if err != nil {
		return nil, err
	}
	defer func() { _ = dir.Close() }()
	parentHandle, _, err := unix.NameToHandleAt(int(dir.Fd()), "", unix.AT_EMPTY_PATH)
	if err != nil {
		return nil, err
	}
	if parentHandle.Size() == 0 || parentHandle.Size() > 128 {
		return nil, fmt.Errorf("generated migration directory generation is unavailable")
	}
	var fs unix.Statfs_t
	if err := unix.Fstatfs(fd, &fs); err != nil {
		return nil, err
	}
	return fmt.Appendf(nil, "SYSWARDEN_MIGRATION_ORIGIN_V1\nrole=%s\nfilesystem=%x:%x:%x\nparent=%d:%x\nhandle=%d:%x\ninode=%d\nuid=%d\ngid=%d\nmode=%o\nsize=%d\nmtime=%d:%d\nsha256=%x\n",
		relative, fs.Type, int64(fs.Fsid.Val[0])&0xffffffff, int64(fs.Fsid.Val[1])&0xffffffff, parentHandle.Type(), parentHandle.Bytes(),
		handle.Type(), handle.Bytes(), st.Ino, st.Uid, st.Gid, st.Mode, st.Size, st.Mtim.Sec, st.Mtim.Nsec, digest), nil
}

func markGeneratedMigrationFile(parent *os.Root, file *os.File, relative string, content []byte, generation string) error {
	record, err := migrationOriginRecord(parent, file, relative, sha256.Sum256(content), true)
	if err != nil {
		return err
	}
	if generation != "" {
		if !validMigrationOriginScope(relative, generation) {
			return fmt.Errorf("invalid generated migration transaction identity")
		}
		record = fmt.Appendf(record, "transaction=%s\n", generation)
	}
	return unix.Fsetxattr(int(file.Fd()), migrationOriginAttribute, record, unix.XATTR_CREATE)
}

func migrationOriginUnavailable(err error) bool {
	return errors.Is(err, unix.EOPNOTSUPP) || errors.Is(err, unix.ENOSYS) || errors.Is(err, unix.EPERM)
}

// An unsupported filesystem still permits publication, without an ownership
// claim. The generated migration header keeps these files out of automatic
// retirement and out of automatic classification as operator selections.
func generatedConfigReplacementOps(relative string, content []byte, generation string) configReplacementOps {
	ops := defaultConfigReplacementOps()
	ops.markCreated = func(parent *os.Root, file *os.File) error {
		err := markGeneratedMigrationFile(parent, file, relative, content, generation)
		if migrationOriginUnavailable(err) {
			return nil
		}
		return err
	}
	return ops
}

func publishNewGeneratedConfigFile(directory, name, relative string, content []byte) error {
	return replaceSecureConfigFileUsing(directory, name, content, nil, nil, nil, nil, generatedConfigReplacementOps(relative, content, ""))
}

// MigrationUserFingerprint identifies a retained override without writing it.
func MigrationUserFingerprint(root *os.Root, file *os.File, digest [sha256.Size]byte) (string, error) {
	record, err := migrationOriginRecord(root, file, "modules/"+userModuleName, digest, false)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%x", sha256.Sum256(record)), nil
}

// RetainedUserMasterFingerprint identifies the authenticated creation record
// of the master that preserved the exact user file. Callers verify its scope.
func RetainedUserMasterFingerprint(root *os.Root, file *os.File, digest [sha256.Size]byte, scope string) (string, error) {
	if !strings.HasPrefix(scope, retainedUserScope) || !validInitialMigrationUser(scope) {
		return "", fmt.Errorf("invalid preserved user scope")
	}
	record, err := migrationOriginRecord(root, file, "config.toml", digest, true)
	if err != nil {
		return "", err
	}
	record = fmt.Appendf(record, "transaction=%s\n", scope)
	return fmt.Sprintf("%x", sha256.Sum256(record)), nil
}

func observeMigrationUserScope(root *os.Root, before os.FileInfo, content []byte, generation string) (string, error) {
	file, err := root.OpenFile(userModuleName, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return "", err
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil || !sameSecureFileMetadata(before, info) {
		return "", fmt.Errorf("migration user module changed before identifying its origin")
	}
	digest := sha256.Sum256(content)
	var proven bool
	var actual string
	if generation != "" {
		var present bool
		present, proven, actual, err = GeneratedMigrationOriginGeneration(root, file, "modules/"+userModuleName, digest)
		if err != nil {
			return "", err
		}
		if present && !proven {
			return "", fmt.Errorf("migration user module has inconsistent creation evidence")
		}
	}
	scope := generation
	if !proven || actual != generation {
		fingerprint, err := MigrationUserFingerprint(root, file, digest)
		switch {
		case migrationOriginUnavailable(err):
			scope = unresolvedUserScope
		case err != nil:
			return "", err
		default:
			scope = retainedUserScope + fingerprint
		}
	}
	after, err := root.Lstat(userModuleName)
	if err != nil || !sameSecureFileMetadata(info, after) {
		return "", fmt.Errorf("migration user module changed during creation check")
	}
	return scope, nil
}

func migrationOwnsUserModule(root *os.Root, before os.FileInfo, content []byte, generation string) (bool, error) {
	scope, err := observeMigrationUserScope(root, before, content, generation)
	return scope == generation, err
}

func publishScopedMigrationMaster(directory string, content []byte, generation, initialUser string) error {
	modules, err := openConfigDirectory(filepath.Join(directory, "modules"), false, 0)
	if err != nil {
		return err
	}
	defer func() { _ = modules.Close() }()
	user, before, err := readSecureRegularFileSnapshotBounded(modules, userModuleName, userModuleName, maximumUserModuleSize)
	if err != nil {
		return err
	}
	source := generation
	if initialUser != "" {
		// An existing override is preserved independently of any previous
		// product marker. It must never gain a new creation claim.
		source = ""
	}
	scope, err := observeMigrationUserScope(modules, before, user, source)
	if err != nil {
		return err
	}
	if initialUser != "" && scope != initialUser {
		return fmt.Errorf("original preserved user file changed before migration master publication")
	}
	if initialUser == "" && scope != generation && DeclaresGeneratedUserTemplate(user) {
		scope = unresolvedUserScope
	}
	return publishMigrationDestinationInGeneration(directory, "config.toml", "config.toml", content, true, scope)
}

func publishNewMigrationUserFile(directory, name string, content []byte, generation string) error {
	if name != userModuleName || !validMigrationGeneration(generation) {
		return fmt.Errorf("invalid generated user module transaction")
	}
	return replaceSecureConfigFileUsing(directory, name, content, nil, nil, nil, nil, generatedConfigReplacementOps("modules/"+name, content, generation))
}

// GeneratedMigrationOriginGeneration returns the original transaction of a
// bound file. A fresh default has no migration transaction.
func GeneratedMigrationOriginGeneration(parent *os.Root, file *os.File, relative string, digest [sha256.Size]byte) (present, proven bool, generation string, err error) {
	if !migrationOriginRole(relative) {
		return false, false, "", nil
	}
	if parent == nil || file == nil {
		return false, false, "", fmt.Errorf("generated migration origin requires its original file and directory")
	}
	var raw [1024]byte
	size, err := unix.Fgetxattr(int(file.Fd()), migrationOriginAttribute, raw[:])
	switch {
	case errors.Is(err, unix.ENODATA), errors.Is(err, unix.EOPNOTSUPP):
		return false, false, "", nil
	case errors.Is(err, unix.ERANGE):
		return true, false, "", nil
	case err != nil:
		return false, false, "", err
	}
	expected, err := migrationOriginRecord(parent, file, relative, digest, true)
	if err != nil {
		if migrationOriginUnavailable(err) {
			return true, false, "", nil
		}
		return true, false, "", err
	}
	if bytes.Equal(raw[:size], expected) {
		return true, true, "", nil
	}
	tail, ok := bytes.CutPrefix(raw[:size], expected)
	if !ok {
		return true, false, "", nil
	}
	g, ok := bytes.CutPrefix(tail, []byte("transaction="))
	if !ok || len(g) < 2 || g[len(g)-1] != '\n' || !validMigrationOriginScope(relative, string(g[:len(g)-1])) {
		return true, false, "", nil
	}
	return true, true, string(g[:len(g)-1]), nil
}

// A publishing retry may reuse an original proven artifact. A pre-existing user
// file, even with identical bytes, never acquires a creation record.
func publishGeneratedMigrationFile(directory, name, relative string, content []byte) error {
	return publishMigrationDestination(directory, name, relative, content, true)
}

func publishMigrationDestination(directory, name, relative string, content []byte, generated bool) error {
	return publishMigrationDestinationInGeneration(directory, name, relative, content, generated, "")
}

func publishMigrationDestinationInGeneration(directory, name, relative string, content []byte, generated bool, generation string) error {
	if !migrationOriginRole(relative) || filepath.Base(relative) != name {
		return fmt.Errorf("invalid generated migration destination")
	}
	root, err := openConfigDirectory(directory, false, 0)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	file, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if errors.Is(err, os.ErrNotExist) {
		if !generated {
			return writeMissingSecureFile(directory, name, content)
		}
		return replaceSecureConfigFileUsing(directory, name, content, nil, nil, nil, nil, generatedConfigReplacementOps(relative, content, generation))
	}
	if err != nil {
		return err
	}
	defer func() { _ = file.Close() }()
	actual, named, err := readSecureRegularFileSnapshotBounded(root, name, filepath.Join(directory, name), maximumUserModuleSize)
	if err != nil {
		return err
	}
	identity := newSecureFileIdentity(actual, named)
	info, err := file.Stat()
	if err != nil || !identity.matches(actual, info) {
		return fmt.Errorf("existing migration destination changed while opening")
	}
	present, proven, previous, err := GeneratedMigrationOriginGeneration(root, file, relative, identity.digest)
	if err != nil {
		return err
	}
	if !proven {
		if !present && bytes.Equal(actual, content) {
			return verifyConfigReplacementFile(root, name, identity)
		}
		return fmt.Errorf("existing migration destination lacks original generation evidence")
	}
	recheck := func() error {
		if err := verifyConfigReplacementFile(root, name, identity); err != nil {
			return err
		}
		_, proven, current, err := GeneratedMigrationOriginGeneration(root, file, relative, identity.digest)
		if err != nil || !proven || current != previous {
			return fmt.Errorf("existing migration destination lost its creation evidence")
		}
		return nil
	}
	if bytes.Equal(actual, content) && (!generated || generation == previous) {
		return recheck()
	}
	ops := defaultConfigReplacementOps()
	if generated {
		ops = generatedConfigReplacementOps(relative, content, generation)
	}
	return replaceSecureConfigFileUsing(directory, name, content, identity, recheck, nil, nil, ops)
}
