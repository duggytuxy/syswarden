//go:build linux

package integration

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"golang.org/x/sys/unix"
	"syswarden-cli/config"
)

const divertedCompletion = "/etc/bash_completion.d/syswarden"

// The declaration must be independent of any product executable, function or
// sourced script. Other administrator files stay in the bounded recovery path.
var independentBashRegistration = regexp.MustCompile(`^complete -W '[-a-zA-Z0-9_.+]+( [-a-zA-Z0-9_.+]+)*' ([a-zA-Z0-9][-a-zA-Z0-9_.+]*)\n$`)

// A local dpkg diversion is an independent administrator declaration for its
// original path. Only accept one unambiguous record and an absent destination
// directly under /etc, outside the directory Bash loads.
func localCompletionDiversion(raw []byte) string {
	if len(raw) == 0 || raw[len(raw)-1] != '\n' || bytes.IndexByte(raw, 0) >= 0 {
		return ""
	}
	lines := strings.Split(string(raw[:len(raw)-1]), "\n")
	if len(lines)%3 != 0 {
		return ""
	}
	var target string
	paths := make(map[string]bool)
	for i := 0; i < len(lines); i += 3 {
		from, to, owner := lines[i], lines[i+1], lines[i+2]
		if !filepath.IsAbs(from) || filepath.Clean(from) != from || !filepath.IsAbs(to) || filepath.Clean(to) != to || from == to || owner == "" || paths[from] || paths[to] {
			return ""
		}
		paths[from], paths[to] = true, true
		if from == divertedCompletion && owner == ":" && filepath.Dir(to) == "/etc" && validOwnedArtifactName(filepath.Base(to)) {
			target = to
		}
	}
	return target
}

// Read a single-link administrator file from the pinned directory. The
// returned review binds the actual bytes, inode, birth and directory.
func declaredCompletionFile(dir *os.File, name string, limit int64, uid, gid uint32) (data []byte, review LegacyBashCompletionReview, result error) {
	fd, err := unix.Openat(int(dir.Fd()), name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, review, err
	}
	f := os.NewFile(uintptr(fd), name)
	defer func() { result = errors.Join(result, f.Close()) }()
	var before, after, named unix.Stat_t
	if err := unix.Fstat(fd, &before); err != nil {
		return nil, review, err
	}
	if before.Mode&unix.S_IFMT != unix.S_IFREG || before.Uid != uid || before.Gid != gid || before.Nlink != 1 || before.Mode&07022 != 0 || before.Size <= 0 || before.Size > limit {
		return nil, review, errors.New("unsupported administrator file generation")
	}
	data, err = io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, review, err
	}
	if err := unix.Fstat(fd, &after); err != nil {
		return nil, review, err
	}
	if err := unix.Fstatat(int(dir.Fd()), name, &named, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return nil, review, err
	}
	if int64(len(data)) != before.Size || !sameOwnedArtifactStat(&before, &after) || !sameOwnedArtifactStat(&after, &named) {
		return nil, review, errors.New("administrator file changed during observation")
	}
	review, err = identifyLegacyCompletion(dir, f, ownedArtifactIdentity(&after, sha256.Sum256(data)))
	if err != nil || review.Disposition != "remove" {
		return nil, review, errors.Join(errors.New("administrator file has no stable generation"), err)
	}
	return data, review, nil
}

func declaredCompletionAt(root string, uid, gid uint32) (review LegacyBashCompletionReview, result error) {
	ambiguous := LegacyBashCompletionReview{Disposition: "preserve"}
	// Open every ancestor below the trusted root directly without following links.
	fd, err := unix.Open(root, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return review, err
	}
	anchor := os.NewFile(uintptr(fd), root)
	held := []*os.File{anchor}
	type link struct {
		parent, child *os.File
		name          string
	}
	var links []link
	defer func() {
		for _, f := range held {
			result = errors.Join(result, f.Close())
		}
	}()
	child := func(parent *os.File, name string) (*os.File, error) {
		fd, err := unix.Openat(int(parent.Fd()), name, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_DIRECTORY, 0)
		if err != nil {
			return nil, err
		}
		f := os.NewFile(uintptr(fd), name)
		held = append(held, f)
		links = append(links, link{parent, f, name})
		var st unix.Stat_t
		if err := unix.Fstat(fd, &st); err != nil {
			return nil, err
		}
		return f, validateOwnedArtifactDirectory(name, &st, uid, gid)
	}
	etc, err := child(anchor, "etc")
	if err != nil {
		return ambiguous, err
	}
	hooks, err := child(etc, "bash_completion.d")
	if err != nil {
		return ambiguous, err
	}
	vr, err := child(anchor, "var")
	if err != nil {
		return ambiguous, err
	}
	lib, err := child(vr, "lib")
	if err != nil {
		return ambiguous, err
	}
	db, err := child(lib, "dpkg")
	if errors.Is(err, fs.ErrNotExist) {
		return ambiguous, nil
	}
	if err != nil {
		return ambiguous, err
	}
	raw, registry, err := declaredCompletionFile(db, "diversions", 1<<20, uid, gid)
	if errors.Is(err, fs.ErrNotExist) {
		return ambiguous, nil
	}
	if err != nil {
		return ambiguous, err
	}
	target := localCompletionDiversion(raw)
	if target == "" {
		return ambiguous, nil
	}
	var st unix.Stat_t
	if err := unix.Fstatat(int(etc.Fd()), filepath.Base(target), &st, unix.AT_SYMLINK_NOFOLLOW); !errors.Is(err, unix.ENOENT) {
		return ambiguous, err
	}
	entries, err := hooks.Readdirnames(1025)
	if err != nil && !errors.Is(err, io.EOF) {
		return ambiguous, err
	}
	if len(entries) > 1024 {
		return ambiguous, nil
	}
	for _, entry := range entries {
		if entry != legacyCompletionName && isLegacyCompletionPackageRemovalTargetName(entry) {
			return ambiguous, nil
		}
	}
	data, subject, err := declaredCompletionFile(hooks, legacyCompletionName, 64<<10, uid, gid)
	if err != nil {
		return ambiguous, err
	}
	registration := independentBashRegistration.FindSubmatch(data)
	if len(registration) != 3 || strings.Contains(strings.ToLower(string(registration[2])), "syswarden") || sha256.Sum256(data) == legacyCompletionExpectation().digest {
		return ambiguous, nil
	}
	for _, link := range links {
		var named, opened unix.Stat_t
		if err := unix.Fstatat(int(link.parent.Fd()), link.name, &named, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			return ambiguous, err
		}
		if err := unix.Fstat(int(link.child.Fd()), &opened); err != nil {
			return ambiguous, err
		}
		if named.Dev != opened.Dev || named.Ino != opened.Ino || validateOwnedArtifactDirectory(link.name, &named, uid, gid) != nil {
			return ambiguous, errors.New("administrator declaration ancestry changed")
		}
	}
	subject.Disposition = "retain-operator"
	subject.MovedSHA256 = ""
	// The directory and selected local tuple establish the authority.
	// Another package may atomically update unrelated records between calls.
	stable, reread, err := declaredCompletionFile(db, "diversions", 1<<20, uid, gid)
	if err != nil || reread != registry || !bytes.Equal(raw, stable) {
		return ambiguous, errors.Join(errors.New("diversions changed during observation"), err)
	}
	tuple := sha256.Sum256([]byte("syswarden-local-dpkg-diversion-v1\x00" + registry.DirectorySHA256 + "\x00" + divertedCompletion + "\x00" + target + "\x00:"))
	subject.OwnershipSHA256 = hex.EncodeToString(tuple[:])
	return subject, nil
}

// VerifyDeclaredCompletionForRemoval binds the applied approval to two current observations.
func VerifyDeclaredCompletionForRemoval() error {
	observed, err := InspectLegacyBashCompletion()
	if err != nil || observed.Disposition != "retain-operator" {
		return errors.Join(errors.New("independent Debian local diversion and original completion generation required"), err)
	}
	if err := config.VerifyAppliedLegacyCompletionPreservation(config.LegacyCompletionDecision(observed)); err != nil {
		return err
	}
	again, err := InspectLegacyBashCompletion()
	if err != nil || again != observed {
		return errors.Join(errors.New("administrator completion or local diversion changed during removal review"), err)
	}
	return nil
}

// ObserveStandaloneCompletion measures the current independent local declaration.
func ObserveStandaloneCompletion() (config.LegacyCompletionDecision, error) {
	review, err := InspectLegacyBashCompletion()
	if err != nil || review.Disposition != "retain-operator" {
		return config.LegacyCompletionDecision{}, errors.Join(errors.New("independent local completion ownership is unavailable"), err)
	}
	return config.LegacyCompletionDecision(review), nil
}

func CheckAppliedCompletionPreservation() (bool, error) {
	expected, err := config.AppliedLegacyCompletionPreservation()
	if err != nil || expected == nil {
		return false, err
	}
	current, err := InspectLegacyBashCompletion()
	if err != nil || config.LegacyCompletionDecision(current) != *expected {
		return true, errors.Join(errors.New("previously approved administrator completion or diversion changed"), err)
	}
	return true, config.VerifyAppliedLegacyCompletionPreservation(*expected)
}
