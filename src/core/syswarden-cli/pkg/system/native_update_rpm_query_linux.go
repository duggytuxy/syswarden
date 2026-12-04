//go:build linux

package system

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"sort"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// This internal protocol is not an admission of public RPM coordination.
const NativeRPMQueryHelperArgument = "__syswarden-native-rpm-query-v4"
const nativeRPMQueryLimit = 128 << 20
const nativeRPMQueryFileLimit = 64 << 20
const nativeRPMQueryProtocol = "syswarden-native-rpm-query-v4"

type nativeRPMQueryIdentity struct {
	Device   uint64 `json:"device"`
	Inode    uint64 `json:"inode"`
	Links    uint64 `json:"links"`
	Size     int64  `json:"size"`
	Mode     uint32 `json:"mode"`
	UID      uint32 `json:"uid"`
	GID      uint32 `json:"gid"`
	Modified int64  `json:"modified"`
	Changed  int64  `json:"changed"`
}
type nativeRPMQueryImage struct {
	Path     string                 `json:"path"`
	Identity nativeRPMQueryIdentity `json:"identity"`
	SHA256   string                 `json:"sha256"`
}
type nativeRPMQueryReply struct {
	StoppedPlugins *nativeRPMStoppedPluginReview `json:"stopped_plugins,omitempty"`
	Selection      *nativeRPMDNF4Selection       `json:"selection,omitempty"`
	Schema         string                        `json:"schema"`
	Rows           string                        `json:"rows"`
	Inputs         []nativeRPMQueryImage         `json:"inputs"`
	Headers        []nativeRPMQueryHeader        `json:"headers"`
	Packages       []nativeRPMQueryPackage       `json:"packages"`
}
type nativeRPMQuerySource struct {
	exactRepair   bool
	stoppedReview bool
	transaction   *nativeRPMDatabaseWriteSet
	root          string
	uid, gid      uint32
	watch         int
	dirs          map[string]*pinnedServiceDirectory
	files         map[string]*os.File
	images        map[string]nativeRPMQueryImage
	absent        map[string]bool
	closed        bool
	packages      []nativeRPMQueryPackageInput
}

func (s *nativeRPMQuerySource) basePreflight() bool {
	return len(s.packages) == 2 && !strings.HasPrefix(s.packages[0].Path, nativeUpdateRoot+"/")
}

func nativeRPMQueryInfo(info os.FileInfo, uid, gid uint32, directory bool) (nativeRPMQueryIdentity, error) {
	return nativeRPMQueryBoundedInfo(info, uid, gid, directory, 1)
}
func nativeRPMQueryRuntimeInfo(path string, info os.FileInfo, uid, gid uint32) (nativeRPMQueryIdentity, error) {
	limit := uint64(1)
	if _, _, ok := nativeRPMQueryBytecodeFamily(path); ok {
		limit = 3
	}
	return nativeRPMQueryBoundedInfo(info, uid, gid, false, limit)
}
func nativeRPMQueryBoundedInfo(info os.FileInfo, uid, gid uint32, directory bool, maxLinks uint64) (nativeRPMQueryIdentity, error) {
	var out nativeRPMQueryIdentity
	if info == nil {
		return out, errors.New("native query input is absent")
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st.Uid != uid || st.Gid != gid || info.Mode().Perm()&0022 != 0 || directory != info.IsDir() || !directory && (!info.Mode().IsRegular() || st.Nlink < 1 || st.Nlink > maxLinks || info.Size() > nativeRPMQueryFileLimit) {
		return out, errors.New("native query input is not a protected exact file")
	}
	return nativeRPMQueryIdentity{uint64(st.Dev), st.Ino, st.Nlink, info.Size(), uint32(info.Mode().Perm()), st.Uid, st.Gid, st.Mtim.Sec*1e9 + st.Mtim.Nsec, st.Ctim.Sec*1e9 + st.Ctim.Nsec}, nil
}
func nativeRPMQueryHash(file *os.File) (string, error) {
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		return "", err
	}
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(file, nativeRPMQueryFileLimit+1))
	if err != nil || n > nativeRPMQueryFileLimit {
		return "", errors.Join(errors.New("native query file exceeds its bound"), err)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
func (s *nativeRPMQuerySource) close() error {
	if s == nil || s.closed {
		return nil
	}
	s.closed = true
	var err error
	for _, f := range s.files {
		err = errors.Join(err, f.Close())
	}
	for _, d := range s.dirs {
		err = errors.Join(err, closeAPKExecutionDirectory(d))
	}
	if s.watch >= 0 {
		err = errors.Join(err, unix.Close(s.watch))
	}
	return err
}
func (s *nativeRPMQuerySource) events() error {
	var buf [16384]byte
	for {
		n, err := unix.Read(s.watch, buf[:])
		if errors.Is(err, unix.EAGAIN) {
			return nil
		}
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return err
		}
		if n != 0 {
			if s.transaction != nil {
				if err := s.transaction.events(buf[:n]); err != nil {
					return err
				}
				continue
			}
			return errors.New("native query source changed during retained custody")
		}
		return errors.New("native query watch became unavailable")
	}
}
func nativeRPMQueryLogical(root, name string) string {
	return filepath.Join(root, strings.TrimPrefix(name, "/"))
}
func nativeRPMQueryParents(root, path string, uid, gid uint32) error {
	parent := filepath.Dir(path)
	if path == root {
		parent = root
	}
	for current := parent; ; current = filepath.Dir(current) {
		if current != root && !strings.HasPrefix(current, strings.TrimSuffix(root, "/")+"/") {
			return errors.New("native query parent escaped its held root")
		}
		info, err := os.Lstat(current) // #nosec G703 -- Each read-only parent observation is root-contained and must have protected directory metadata.
		if err != nil {
			return err
		}
		if _, err = nativeRPMQueryInfo(info, uid, gid, true); err != nil {
			return err
		}
		if current == root {
			return nil
		}
	}
}
func holdNativeRPMQuerySource(ctx context.Context, root string, uid, gid uint32) (_ *nativeRPMQuerySource, result error) {
	return holdNativeRPMQueryDatabases(ctx, root, uid, gid, false)
}

// A stopped-target scope check can coexist with other readers on a read-only
// mount. Its OFD read lock still conflicts with SQLite writers. Every other
// consumer keeps its original exclusive lock on the main file and SHM.
func holdNativeRPMQueryDatabases(ctx context.Context, root string, uid, gid uint32, stopped bool) (_ *nativeRPMQuerySource, result error) {
	if ctx == nil {
		return nil, errors.New("native query requires context")
	}
	s := &nativeRPMQuerySource{root: root, uid: uid, gid: gid, watch: -1, dirs: map[string]*pinnedServiceDirectory{}, files: map[string]*os.File{}, images: map[string]nativeRPMQueryImage{}, absent: map[string]bool{}}
	defer func() {
		if result != nil {
			result = errors.Join(result, s.close())
		}
	}()
	var err error
	s.watch, err = unix.InotifyInit1(unix.IN_CLOEXEC | unix.IN_NONBLOCK)
	if err != nil {
		return nil, err
	}
	// The supported native SQLite layout is explicit. No legacy conversion,
	// checkpoint, missing history creation or alternate database is authorized.
	for _, parent := range []string{"/usr/lib/sysimage/rpm", "/var/lib/dnf"} {
		path := nativeRPMQueryLogical(root, parent)
		if err := nativeRPMQueryParents(root, path, uid, gid); err != nil {
			return nil, err
		}
		d, err := openExistingPinnedServiceDirectory(path)
		if err != nil {
			return nil, err
		}
		s.dirs[parent] = d
		info, err := d.file.Stat()
		if err != nil {
			return nil, err
		}
		if _, err = nativeRPMQueryInfo(info, uid, gid, true); err != nil {
			return nil, err
		}
		// Watch the held directory, rather than following its mutable pathname.
		if _, err = unix.InotifyAddWatch(s.watch, fmt.Sprintf("/proc/self/fd/%d", d.fd), unix.IN_ATTRIB|unix.IN_MODIFY|unix.IN_CLOSE_WRITE|unix.IN_CREATE|unix.IN_DELETE|unix.IN_DELETE_SELF|unix.IN_MOVE_SELF|unix.IN_MOVED_FROM|unix.IN_MOVED_TO|unix.IN_ONLYDIR); err != nil {
			return nil, err
		}
	}
	if err := retainNativeRPMDatabaseMarker(s); err != nil {
		return nil, err
	}
	for _, main := range []string{"/usr/lib/sysimage/rpm/rpmdb.sqlite", "/var/lib/dnf/history.sqlite"} {
		d := s.dirs[filepath.Dir(main)]
		access, lockType := unix.O_RDWR, int16(unix.F_WRLCK)
		if stopped {
			var fs unix.Statfs_t
			if err := unix.Fstatfs(d.fd, &fs); err != nil {
				return nil, err
			}
			if fs.Flags&unix.ST_RDONLY != 0 {
				access, lockType = unix.O_RDONLY, unix.F_RDLCK
			}
		}
		for _, suffix := range []string{"", "-shm", "-wal", "-journal"} {
			name := main + suffix
			flags := unix.O_RDONLY | unix.O_NOFOLLOW | unix.O_NONBLOCK | unix.O_CLOEXEC
			if suffix == "" || suffix == "-shm" {
				flags = (flags &^ unix.O_ACCMODE) | access
			}
			fd, err := unix.Openat(d.fd, filepath.Base(name), flags, 0)
			if errors.Is(err, unix.ENOENT) && suffix != "" {
				s.absent[name] = true
				continue
			}
			if err != nil {
				return nil, err
			}
			f := os.NewFile(uintptr(fd), name)
			s.files[name] = f
			info, err := f.Stat()
			if err != nil {
				return nil, err
			}
			id, err := nativeRPMQueryInfo(info, uid, gid, false)
			if err != nil {
				return nil, err
			}
			if suffix == "-journal" {
				return nil, errors.New("native query refuses a rollback journal requiring native recovery")
			}
			if suffix == "" || suffix == "-shm" {
				// OFD locks conflict with the native POSIX SQLite locks. They never create
				// a native lock file or change its bytes. Main and SHM are both excluded.
				lock := unix.Flock_t{Type: lockType, Whence: io.SeekStart, Start: 0, Len: 0}
				if err = unix.FcntlFlock(f.Fd(), unix.F_OFD_SETLK, &lock); err != nil {
					return nil, errors.Join(errors.New("native SQLite database is busy"), err)
				}
			}
			digest, err := nativeRPMQueryHash(f)
			if err != nil {
				return nil, err
			}
			s.images[name] = nativeRPMQueryImage{name, id, digest}
		}
	}
	if err = s.revalidate(ctx); err != nil {
		return nil, err
	}
	return s, nil
}
func (s *nativeRPMQuerySource) revalidate(ctx context.Context) error {
	if s == nil || s.closed || ctx == nil {
		return errors.New("native query source custody is unavailable")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := s.events(); err != nil {
		return err
	}
	for name, d := range s.dirs {
		if err := nativeRPMQueryParents(s.root, nativeRPMQueryLogical(s.root, name), s.uid, s.gid); err != nil {
			return err
		}
		if err := attestRetainedDirectoryParent(nativeRPMQueryLogical(s.root, name), d, false); err != nil {
			return err
		}
	}
	for name, f := range s.files {
		if s.transaction.covers(name) {
			continue
		}
		before := s.images[name]
		info, err := f.Stat()
		if err != nil {
			return err
		}
		id, err := nativeRPMQueryInfo(info, s.uid, s.gid, false)
		if err != nil || id != before.Identity {
			return errors.Join(errors.New("native query held input changed"), err)
		}
		named, err := s.dirs[filepath.Dir(name)].root.Lstat(filepath.Base(name))
		if err != nil || !os.SameFile(info, named) {
			return errors.Join(errors.New("native query input pathname changed"), err)
		}
		digest, err := nativeRPMQueryHash(f)
		if err != nil || digest != before.SHA256 {
			return errors.Join(errors.New("native query source bytes changed"), err)
		}
	}
	for name := range s.absent {
		if s.transaction.covers(name) {
			continue
		}
		if _, err := s.dirs[filepath.Dir(name)].root.Lstat(filepath.Base(name)); !errors.Is(err, os.ErrNotExist) {
			return errors.Join(errors.New("native query sidecar appeared"), err)
		}
	}
	if s.transaction != nil {
		if err := s.transaction.revalidate(s); err != nil {
			return err
		}
	}
	return errors.Join(ctx.Err(), s.events())
}
func (s *nativeRPMQuerySource) copy(ctx context.Context, target string) error {
	if s == nil || s.transaction != nil {
		return errors.New("native query cannot snapshot an active RPM write set")
	}
	if err := s.revalidate(ctx); err != nil {
		return err
	}
	names := make([]string, 0, len(s.files))
	for name := range s.files {
		names = append(names, name)
	}
	sort.Strings(names)
	var total int64
	for _, name := range names {
		image := s.images[name]
		total += image.Identity.Size
		if total > nativeRPMQueryLimit {
			return errors.New("native query snapshot exceeds its total bound")
		}
		path := nativeRPMQueryLogical(target, name)
		// External bundles never choose a destination in the helper's snapshot.
		// Only the retained descriptors of the two registered roles map here.
		for _, input := range s.packages {
			if !strings.HasPrefix(input.Path, nativeUpdateRoot+"/") && filepath.Dir(name) == filepath.Dir(input.Path) {
				path = filepath.Join(target, "preflight-bundles", input.Role, filepath.Base(name))
			}
		}
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			return err
		}
		out, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600) // #nosec G304 -- Admitted source inventory paths are copied only into the private snapshot with exclusive creation.
		if err != nil {
			return err
		}
		f := s.files[name]
		_, err = f.Seek(0, io.SeekStart)
		h := sha256.New()
		var n int64
		if err == nil {
			n, err = io.Copy(io.MultiWriter(out, h), io.LimitReader(f, nativeRPMQueryFileLimit+1))
		}
		for _, artifact := range s.packages {
			if artifact.Path == name {
				err = errors.Join(err, out.Chmod(0400))
			}
		}
		err = errors.Join(err, out.Close())
		if err != nil {
			return err
		}
		if n != image.Identity.Size || hex.EncodeToString(h.Sum(nil)) != image.SHA256 {
			return errors.New("native query copy differs from retained source")
		}
	}
	if err := s.writePackageRequest(target); err != nil {
		return err
	}
	return s.revalidate(ctx)
}

// The caller owns the source for the complete observation and any subsequent
// consumer decision. Returning an observation does not transfer that custody.
func observeNativeRPMStateWithSource(ctx context.Context, source *nativeRPMQuerySource) (_ *nativeRPMStateObservation, result error) {
	return observeNativeRPMStateIn(ctx, source, nil)
}

func openNativeRPMQueryScratch() (*pinnedServiceDirectory, error) {
	if err := nativeRPMQueryParents("/", "/run/syswarden-rpm-query-placeholder", 0, 0); err != nil {
		return nil, err
	}
	name, err := os.MkdirTemp("/run", "syswarden-rpm-query-")
	if err != nil {
		return nil, err
	}
	return openNativeUpdateDirectory(name)
}

func closeNativeRPMQueryScratch(d *pinnedServiceDirectory) error {
	path := d.file.Name()
	err := attestRetainedDirectoryParent(path, d, false)
	if err == nil {
		err = os.RemoveAll(path)
	}
	return errors.Join(err, closeAPKExecutionDirectory(d))
}

func observeNativeRPMStateIn(ctx context.Context, source *nativeRPMQuerySource, d *pinnedServiceDirectory) (_ *nativeRPMStateObservation, result error) {
	if ctx == nil || source == nil || source.transaction != nil || source.root != "/" || source.uid != 0 || source.gid != 0 || runtime.GOOS != "linux" || runtime.GOARCH != "amd64" || os.Geteuid() != 0 || os.Getegid() != 0 {
		return nil, errors.New("native RPM query requires its live production source")
	}
	bounded, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	if err := source.revalidate(bounded); err != nil {
		return nil, err
	}
	// A fixed vendor database link is copied, not followed as new authority.
	link, err := os.Readlink("/var/lib/rpm")
	if err != nil || link != "../../usr/lib/sysimage/rpm" {
		return nil, errors.Join(errors.New("native RPM database layout is unsupported"), err)
	}
	if d == nil {
		d, err = openNativeRPMQueryScratch()
		if err != nil {
			return nil, err
		}
		defer func() { result = errors.Join(result, closeNativeRPMQueryScratch(d)) }()
	}
	scratch := d.file.Name()
	if err := attestRetainedDirectoryParent(scratch, d, false); err != nil {
		return nil, err
	}
	if source.stoppedReview {
		if err := writeAPKTransitionBytes(d, "stopped-plugin-review-v1", []byte("inspect configured plugins\n")); err != nil {
			return nil, err
		}
	}
	if err = source.copy(bounded, scratch); err != nil {
		return nil, err
	}
	if err = os.Symlink("../../usr/lib/sysimage/rpm", filepath.Join(scratch, "var/lib/rpm")); err != nil {
		return nil, err
	}
	for _, name := range []string{"var/cache/dnf", "var/log", "tmp", "home", "etc/dnf", "etc/yum.repos.d"} {
		if err = os.MkdirAll(filepath.Join(scratch, name), 0700); err != nil {
			return nil, err
		}
	}
	command := exec.Command("/proc/self/exe", NativeRPMQueryHelperArgument, scratch) // #nosec G204 -- fixed self-helper and privately created bounded directory
	command.Dir = "/"
	command.Env = []string{"LC_ALL=C", "LANG=C", "PATH=/usr/sbin:/usr/bin:/sbin:/bin"}
	command.ExtraFiles = []*os.File{d.file}
	if source.basePreflight() {
		candidate := source.packages[1]
		reference, sealErr := copySealedNativeArchive(source.files[candidate.Path], candidate.Artifact.Size, "syswarden-rpm-preflight")
		if sealErr != nil {
			return nil, sealErr
		}
		defer func() { result = errors.Join(result, reference.Close()) }()
		command.ExtraFiles = append(command.ExtraFiles, reference)
	}
	if err = source.revalidate(bounded); err != nil {
		return nil, err
	}
	replyWire, err := runNativeRPMQueryHelper(bounded, command)
	if err != nil {
		return nil, err
	}
	if err = source.revalidate(bounded); err != nil {
		return nil, err
	}
	if current, err := os.Readlink("/var/lib/rpm"); err != nil || current != link {
		return nil, errors.Join(errors.New("native RPM database link changed"), err)
	}
	var reply nativeRPMQueryReply
	dec := json.NewDecoder(bytes.NewReader(replyWire))
	dec.DisallowUnknownFields()
	if err = dec.Decode(&reply); err != nil {
		return nil, err
	}
	if dec.Decode(new(any)) != io.EOF {
		return nil, errors.New("native query reply has trailing data")
	}
	if reply.Schema != nativeRPMQueryProtocol || len(reply.Inputs) == 0 || len(reply.Inputs) > 1024 {
		return nil, errors.New("native query input proof is incomplete")
	}
	if err = validateNativeRPMQueryInputs(reply.Inputs); err != nil {
		return nil, err
	}
	if _, err = nativeUpdateStableLines([]byte(reply.Rows)); err != nil {
		return nil, err
	}
	state, err := finishNativeRPMStateObservation(bounded, reply, source)
	return state, errors.Join(err, bounded.Err(), source.revalidate(bounded))
}

func validateNativeRPMQueryInputs(inputs []nativeRPMQueryImage) error {
	return validateNativeRPMQueryInputsAt("/", 0, 0, inputs)
}

func validateNativeRPMQueryInputsAt(root string, uid, gid uint32, inputs []nativeRPMQueryImage) error {
	var total int64
	previous := ""
	for _, input := range inputs {
		if input.Path <= previous || !strings.HasPrefix(input.Path, "/usr/") && !strings.HasPrefix(input.Path, "/etc/rpm/") && !strings.HasPrefix(input.Path, "/etc/dnf/") && input.Path != "/etc/ld.so.cache" && input.Path != rpmRescueAlmaCertificate || filepath.Clean(input.Path) != input.Path {
			return errors.New("native query runtime input is outside the qualified roots")
		}
		previous = input.Path
		if err := nativeRPMQueryParents(root, nativeRPMQueryLogical(root, input.Path), uid, gid); err != nil {
			return err
		}
		f, err := os.OpenFile(nativeRPMQueryLogical(root, input.Path), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
		if err != nil {
			return err
		}
		info, err := f.Stat()
		var id nativeRPMQueryIdentity
		if err == nil {
			id, err = nativeRPMQueryRuntimeInfo(input.Path, info, uid, gid)
		}
		digest := ""
		if err == nil {
			digest, err = nativeRPMQueryHash(f)
		}
		if err == nil {
			final, statErr := f.Stat()
			named, nameErr := os.Lstat(nativeRPMQueryLogical(root, input.Path))
			finalID, idErr := nativeRPMQueryRuntimeInfo(input.Path, final, uid, gid)
			if statErr != nil || nameErr != nil || idErr != nil || id != finalID || !os.SameFile(final, named) {
				err = errors.Join(errors.New("native query runtime input changed during final read"), statErr, nameErr, idErr)
			}
		}
		err = errors.Join(err, f.Close())
		if err != nil || !reflect.DeepEqual(id, input.Identity) || digest != input.SHA256 {
			return errors.Join(errors.New("native query runtime input changed"), err)
		}
		total += id.Size
		if total > nativeRPMQueryLimit {
			return errors.New("native query runtime inputs exceed bound")
		}
	}
	return validateNativeRPMQueryAliasGraph(inputs)
}

// Only the three CPython 3.12 optimization variants of one vendor source may
// share a runtime inode. This grants no mutation authority or database aliasing.
func nativeRPMQueryBytecodeFamily(name string) (string, string, bool) {
	if !strings.HasPrefix(name, "/usr/lib/python3.12/") && !strings.HasPrefix(name, "/usr/lib64/python3.12/") {
		return "", "", false
	}
	parent := filepath.Dir(name)
	if filepath.Base(parent) != "__pycache__" || filepath.Clean(name) != name || !strings.HasSuffix(name, ".pyc") {
		return "", "", false
	}
	stem := strings.TrimSuffix(filepath.Base(name), ".pyc")
	for _, suffix := range []string{".opt-1", ".opt-2"} {
		stem = strings.TrimSuffix(stem, suffix)
	}
	if !strings.HasSuffix(stem, ".cpython-312") {
		return "", "", false
	}
	module := strings.TrimSuffix(stem, ".cpython-312")
	if module == "" || len(module) > 128 {
		return "", "", false
	}
	plugin := filepath.Dir(parent) == "/usr/lib/python3.12/site-packages/dnf-plugins" || filepath.Dir(parent) == "/usr/lib64/python3.12/site-packages/dnf-plugins"
	for i, c := range module {
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '_' || i > 0 && (c >= '0' && c <= '9' || plugin && c == '-') {
			continue
		}
		return "", "", false
	}
	valid := false
	for _, suffix := range []string{".pyc", ".opt-1.pyc", ".opt-2.pyc"} {
		valid = valid || filepath.Base(name) == stem+suffix
	}
	if !valid {
		return "", "", false
	}
	return parent + "/" + stem, filepath.Join(filepath.Dir(parent), module+".py"), true
}
func validateNativeRPMQueryAliasGraph(inputs []nativeRPMQueryImage) error {
	byName := make(map[string]nativeRPMQueryImage, len(inputs))
	for _, input := range inputs {
		if _, exists := byName[input.Path]; exists {
			return errors.New("duplicate native runtime alias proof")
		}
		byName[input.Path] = input
	}
	for _, input := range inputs {
		if input.Identity.Links == 1 {
			continue
		}
		family, source, ok := nativeRPMQueryBytecodeFamily(input.Path)
		if !ok || input.Identity.Links < 2 || input.Identity.Links > 3 {
			return errors.New("native runtime hardlink family is unsupported")
		}
		original, found := byName[source]
		if !found || original.Identity.Links != 1 {
			return errors.New("native bytecode source proof is absent or aliased")
		}
		count := uint64(0)
		for _, suffix := range []string{".pyc", ".opt-1.pyc", ".opt-2.pyc"} {
			alias, exists := byName[family+suffix]
			if !exists || alias.Identity.Device != input.Identity.Device || alias.Identity.Inode != input.Identity.Inode {
				continue
			}
			if alias.Identity != input.Identity || alias.SHA256 != input.SHA256 {
				return errors.New("native bytecode aliases differ in metadata or bytes")
			}
			count++
		}
		if count != input.Identity.Links {
			return errors.New("native bytecode has an unaccounted hardlink")
		}
	}
	return nil
}
