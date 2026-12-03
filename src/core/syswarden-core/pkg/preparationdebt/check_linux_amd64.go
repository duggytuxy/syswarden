//go:build linux && amd64

package preparationdebt

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"syscall"
)

var hashPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)
var transactionPattern = regexp.MustCompile(`^attempt-[0-9a-f]{64}$`)

type directory struct {
	root     *os.Root
	file     *os.File
	parent   *directory
	name     string
	identity Identity
}

type reader struct {
	ctx         context.Context
	uid, gid    uint32
	directories []*directory
	files       []*os.File
	checks      []func() error
	observation CatalogObservation
}

// Check refuses active, incomplete or changed preparation evidence. Success is
// only an admission observation. It supplies no effect, recovery or retirement
// authority. Mutating callers still require their own original live custody.
// A protected local filesystem is trusted against unprivileged tampering; this
// protocol cannot detect an offline privileged rollback of all retained state.
func Check(ctx context.Context, host string) error { return check(ctx, host, 0, 0) }

func check(ctx context.Context, host string, uid, gid uint32) (result error) {
	if ctx == nil || ctx.Err() != nil || !filepath.IsAbs(host) || filepath.Clean(host) != host {
		return errors.New("APK preparation debt requires a live context and exact host root")
	}
	r := &reader{ctx: ctx, uid: uid, gid: gid}
	defer func() { result = errors.Join(result, r.finish()) }()
	d, err := r.openHost(host)
	if err != nil {
		return err
	}
	if err := r.firstHookAbsent(d); err != nil {
		return err
	}
	for _, name := range []string{"var", "backups"} {
		next, err := r.openDirectory(d, name, 0)
		if errors.Is(err, os.ErrNotExist) {
			r.checks = append(r.checks, func() error { return absent(d.root, name) })
			return nil
		}
		if err != nil {
			return err
		}
		d = next
	}
	active := filepath.Base(ActiveRoot)
	if err := absent(d.root, active); err != nil {
		return errors.New("APK preparation retains active or ambiguous effect debt")
	}
	r.checks = append(r.checks, func() error { return absent(d.root, active) })
	catalog, err := r.openDirectory(d, filepath.Base(CatalogRoot), 0700)
	if errors.Is(err, os.ErrNotExist) {
		r.checks = append(r.checks, func() error { return absent(d.root, filepath.Base(CatalogRoot)) })
		return nil
	}
	if err != nil {
		return err
	}
	// An independent descriptor takes a shared observation lock. The prospective
	// live writer must retain the exclusive original catalog lock through commit.
	if err := syscall.Flock(int(catalog.file.Fd()), syscall.LOCK_SH|syscall.LOCK_NB); err != nil {
		return errors.Join(errors.New("APK preparation retirement catalog is being changed"), err)
	}
	return r.catalog(catalog)
}

func (r *reader) finish() (result error) {
	for _, verify := range r.checks {
		result = errors.Join(result, verify())
	}
	for _, d := range r.directories {
		result = errors.Join(result, r.verifyDirectory(d))
	}
	for _, f := range r.files {
		result = errors.Join(result, f.Close())
	}
	for _, d := range r.directories {
		result = errors.Join(result, d.file.Close(), d.root.Close())
	}
	return errors.Join(result, r.ctx.Err())
}

func (r *reader) openHost(host string) (*directory, error) {
	base, err := os.OpenRoot(host)
	if err != nil {
		return nil, err
	}
	file, err := base.OpenFile(".", os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, errors.Join(err, base.Close())
	}
	id, err := identity(file)
	if err != nil {
		return nil, errors.Join(err, file.Close(), base.Close())
	}
	d := &directory{root: base, file: file, name: host, identity: id}
	r.directories = append(r.directories, d)
	if err := r.protectedDirectory(id, 0); err != nil {
		return nil, err
	}
	return d, nil
}

func (r *reader) protectedDirectory(id Identity, exact uint32) error {
	if id.Device == 0 || id.Inode == 0 || id.Mode&syscall.S_IFMT != syscall.S_IFDIR || id.Mode&0022 != 0 || id.UID != r.uid || id.GID != r.gid || id.Links == 0 || exact != 0 && id.Mode != syscall.S_IFDIR|exact {
		return errors.New("APK preparation retirement ancestry is not a protected original directory")
	}
	return nil
}

func identity(f *os.File) (Identity, error) {
	info, err := f.Stat()
	if err != nil {
		return Identity{}, err
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return Identity{}, errors.New("APK retirement metadata is unavailable")
	}
	return physical(st), nil
}

func namedIdentity(root *os.Root, name string) (Identity, error) {
	info, err := root.Lstat(name)
	if err != nil {
		return Identity{}, err
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return Identity{}, errors.New("APK retirement named metadata is unavailable")
	}
	return physical(st), nil
}

func absent(root *os.Root, name string) error {
	_, err := root.Lstat(name)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return errors.Join(errors.New("APK preparation expected absence differs"), err)
}

func (r *reader) openDirectory(parent *directory, name string, exact uint32) (*directory, error) {
	if err := r.ctx.Err(); err != nil {
		return nil, err
	}
	before, err := namedIdentity(parent.root, name)
	if err != nil {
		return nil, err
	}
	if err := r.protectedDirectory(before, exact); err != nil {
		return nil, err
	}
	root, err := parent.root.OpenRoot(name)
	if err != nil {
		return nil, err
	}
	file, err := root.OpenFile(".", os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, errors.Join(err, root.Close())
	}
	id, err := identity(file)
	if err != nil || id != before {
		return nil, errors.Join(errors.New("APK retirement directory changed during opening"), err, file.Close(), root.Close())
	}
	d := &directory{root: root, file: file, parent: parent, name: name, identity: id}
	r.directories = append(r.directories, d)
	return d, r.verifyDirectory(d)
}

func (r *reader) verifyDirectory(d *directory) error {
	id, err := identity(d.file)
	if err != nil || id != d.identity {
		return errors.Join(errors.New("APK retirement retained directory changed"), err)
	}
	var named Identity
	if d.parent != nil {
		named, err = namedIdentity(d.parent.root, d.name)
	} else {
		info, e := os.Lstat(d.name)
		err = e
		if e == nil {
			st, ok := info.Sys().(*syscall.Stat_t)
			if !ok {
				return errors.New("APK retirement host metadata is unavailable")
			}
			named = physical(st)
		}
	}
	if err != nil || named != id {
		return errors.Join(errors.New("APK retirement directory name differs from original descriptor"), err)
	}
	return nil
}

func (r *reader) read(d *directory, name string, limit int) ([]byte, Identity, error) {
	if err := r.ctx.Err(); err != nil {
		return nil, Identity{}, err
	}
	f, err := d.root.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, Identity{}, err
	}
	r.files = append(r.files, f)
	id, err := identity(f)
	if err != nil || id.Mode != syscall.S_IFREG|0400 || id.UID != r.uid || id.GID != r.gid || id.Links != 1 || id.Inode == 0 || id.Device == 0 || id.Size <= 0 || id.Size > int64(limit) {
		return nil, Identity{}, errors.Join(errors.New("APK retirement record is not an exact immutable file"), err)
	}
	raw, err := io.ReadAll(io.NewSectionReader(f, 0, id.Size))
	if err != nil || int64(len(raw)) != id.Size {
		return nil, Identity{}, errors.Join(errors.New("APK retirement record was truncated"), err)
	}
	sum := Digest(raw)
	verify := func() error {
		after, e := identity(f)
		named, ne := namedIdentity(d.root, name)
		if e != nil || ne != nil || after != id || named != id {
			return errors.Join(errors.New("APK retirement record metadata or name changed"), e, ne)
		}
		again, e := io.ReadAll(io.NewSectionReader(f, 0, id.Size))
		if e != nil || Digest(again) != sum {
			return errors.Join(errors.New("APK retirement immutable bytes changed"), e)
		}
		return nil
	}
	r.checks = append(r.checks, verify)
	return raw, id, verify()
}

func (r *reader) names(d *directory, want []string) error {
	want = append([]string(nil), want...)
	sort.Strings(want)
	verify := func() error {
		f, err := d.root.OpenFile(".", os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
		if err != nil {
			return err
		}
		names, readErr := f.Readdirnames(2*MaximumEntries + MaximumReceipts + 16)
		closeErr := f.Close()
		if readErr != nil && !errors.Is(readErr, io.EOF) {
			return errors.Join(readErr, closeErr)
		}
		sort.Strings(names)
		if !reflect.DeepEqual(names, want) {
			return errors.Join(errors.New("APK retirement namespace is incomplete or contains unrecorded entries"), closeErr)
		}
		return closeErr
	}
	r.checks = append(r.checks, verify)
	return verify()
}

func canonical(raw []byte, target any) error {
	if err := uniqueJSON(raw); err != nil {
		return err
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(target); err != nil {
		return err
	}
	if err := d.Decode(new(any)); !errors.Is(err, io.EOF) {
		return errors.New("APK retirement JSON has trailing data")
	}
	want, err := CanonicalBytes(target)
	if err != nil || !bytes.Equal(raw, want) {
		return errors.Join(errors.New("APK retirement JSON is noncanonical or repeats a key"), err)
	}
	return nil
}

func uniqueJSON(raw []byte) error {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	nodes := 0
	var visit func(int) error
	visit = func(depth int) error {
		nodes++
		if depth > 32 || nodes > 32768 {
			return errors.New("APK retirement JSON exceeds its structural bound")
		}
		token, err := d.Token()
		if err != nil {
			return err
		}
		if delimiter, ok := token.(json.Delim); ok {
			switch delimiter {
			case '{':
				seen := map[string]bool{}
				for d.More() {
					key, err := d.Token()
					if err != nil {
						return err
					}
					name, ok := key.(string)
					if !ok || seen[name] {
						return errors.New("APK retirement JSON repeats an object key")
					}
					seen[name] = true
					if err := visit(depth + 1); err != nil {
						return err
					}
				}
			case '[':
				for d.More() {
					if err := visit(depth + 1); err != nil {
						return err
					}
				}
			default:
				return errors.New("APK retirement JSON has an unexpected delimiter")
			}
			_, err = d.Token()
			return err
		}
		return nil
	}
	if err := visit(0); err != nil {
		return err
	}
	if _, err := d.Token(); !errors.Is(err, io.EOF) {
		return errors.New("APK retirement JSON has trailing data")
	}
	return nil
}

func (r *reader) catalog(d *directory) error {
	raw, _, err := r.read(d, "catalog.json", RecordLimit)
	if err != nil {
		return err
	}
	var catalog Catalog
	if err := canonical(raw, &catalog); err != nil {
		return err
	}
	if catalog.Schema != CatalogSchema || catalog.Capacity != MaximumEntries || catalog.Directory != anchor(d.identity) || !transactionPattern.MatchString(catalog.FirstTransaction) {
		return errors.New("APK retirement catalog does not bind its original protected directory")
	}
	catalogSHA := Digest(raw)
	head, headIdentity, err := r.read(d, "head.log", HeadLimit)
	if err != nil {
		return err
	}
	if head[len(head)-1] != '\n' {
		return errors.New("APK retirement catalog tail is truncated")
	}
	lines := bytes.Split(head[:len(head)-1], []byte{'\n'})
	if len(lines) == 0 || len(lines)%2 != 0 || len(lines) > 2*MaximumEntries {
		return errors.New("APK retirement catalog has pending or excessive entries")
	}
	previousHead, previousCommit := "", ""
	names := []string{"catalog.json", "head.log"}
	for n := 0; n < len(lines)/2; n++ {
		entry := uint64(n + 1)
		name := EntryName(entry)
		names = append(names, name)
		var heads [2]Head
		for part := 0; part < 2; part++ {
			data := append(append([]byte(nil), lines[2*n+part]...), '\n')
			if err := canonical(data, &heads[part]); err != nil {
				return err
			}
			h := heads[part]
			operation := []string{"intent", "commit"}[part]
			if h.Schema != HeadSchema || h.Sequence != uint64(2*n+part+1) || h.Entry != entry || h.Operation != operation || h.PreviousSHA256 != previousHead || !hashPattern.MatchString(h.RecordSHA256) {
				return errors.New("APK retirement catalog chain was replayed, reordered or truncated")
			}
			previousHead = Digest(data)
		}
		ed, err := r.openDirectory(d, name, 0700)
		if err != nil {
			return err
		}
		if err := r.names(ed, []string{"intent.json", "archive", "commit.json"}); err != nil {
			return err
		}
		intentRaw, _, err := r.read(ed, "intent.json", RecordLimit)
		if err != nil {
			return err
		}
		commitRaw, _, err := r.read(ed, "commit.json", RecordLimit)
		if err != nil {
			return err
		}
		if Digest(intentRaw) != heads[0].RecordSHA256 || Digest(commitRaw) != heads[1].RecordSHA256 {
			return errors.New("APK retirement catalog head differs from immutable entry records")
		}
		var intent Intent
		var commit Commit
		if err := errors.Join(canonical(intentRaw, &intent), canonical(commitRaw, &commit)); err != nil {
			return err
		}
		hookGeneration, firstHook := firstHookProfile(intent.Schema)
		if (intent.Schema != IntentSchema && intent.Schema != NoEffectIntentSchema && intent.Schema != PrefixIntentSchema && !firstHook) || intent.CatalogSHA256 != catalogSHA || intent.Entry != entry || intent.PreviousCommitSHA256 != previousCommit || !transactionPattern.MatchString(intent.Transaction) || intent.Archive != name+"/archive" || !hashPattern.MatchString(intent.HeadSHA256) || !hashPattern.MatchString(intent.TerminalReceiptSHA256) || !hashPattern.MatchString(intent.ScopeSHA256) || n == 0 && intent.Transaction != catalog.FirstTransaction {
			return errors.New("APK retirement intent differs from its original catalog generation")
		}
		if intent.Schema == PrefixIntentSchema && (intent.PrefixCount < 1 || intent.PrefixCount > 3) || intent.Schema != PrefixIntentSchema && intent.PrefixCount != 0 {
			return errors.New("APK retirement prefix count does not match its exact schema")
		}
		commitSchema, outcome := CommitSchema, "exact-restoration-archived"
		if intent.Schema == PrefixIntentSchema {
			commitSchema, outcome = PrefixCommitSchema, "settled-prefix-restoration-archived"
		}
		if intent.Schema == NoEffectIntentSchema {
			commitSchema, outcome = NoEffectCommitSchema, "no-effect-abort-archived"
		}
		if firstHook {
			commitSchema, outcome = hookGeneration.commit, FirstHookOutcome
		}
		if commit.Schema != commitSchema || commit.Entry != entry || commit.IntentSHA256 != Digest(intentRaw) || commit.Outcome != outcome || commit.TerminalReceiptSHA256 != intent.TerminalReceiptSHA256 || commit.NativeResume != firstHook || commit.PackageErase || commit.HookAcknowledgment {
			return errors.New("APK retirement commit lacks exact terminal restoration")
		}
		archive, err := r.openDirectory(ed, "archive", 0700)
		if err != nil {
			return err
		}
		if archive.identity != commit.ArchiveRoot {
			return errors.New("APK retired archive root was replaced or changed")
		}
		original := commit.ArchiveRoot
		original.ChangedSec = intent.SourceRoot.ChangedSec
		original.ChangedNS = intent.SourceRoot.ChangedNS
		if original != intent.SourceRoot {
			return errors.New("APK archive rename changed more than its original directory change time")
		}
		if _, err := r.archive(archive, intent); err != nil {
			return err
		}
		previousCommit = Digest(commitRaw)
	}
	if err := r.names(d, names); err != nil {
		return err
	}
	r.observation = CatalogObservation{Directory: catalog.Directory, CatalogSHA256: catalogSHA, Entries: uint64(len(lines) / 2), HeadIdentity: headIdentity, HeadRaw: append([]byte(nil), head...), LastCommitSHA256: previousCommit}
	return nil
}

func (r *reader) archive(d *directory, intent Intent) ([][]byte, error) {
	receiptsCount := 14
	if _, ok := firstHookProfile(intent.Schema); ok {
		receiptsCount = 16
	}
	if intent.Schema == PrefixIntentSchema {
		if intent.PrefixCount < 1 || intent.PrefixCount > 3 {
			return nil, errors.New("APK prefix archive count is invalid")
		}
		receiptsCount = 3 + 4*intent.PrefixCount
	}
	if intent.Schema == NoEffectIntentSchema {
		receiptsCount = 2
	}
	if len(intent.Objects) != receiptsCount+2 {
		return nil, errors.New("APK absent-image archive must retain its exact profile receipts and original head")
	}
	if err := r.names(d, []string{"head.log", intent.Transaction}); err != nil {
		return nil, err
	}
	transaction, err := r.openDirectory(d, intent.Transaction, 0700)
	if err != nil {
		return nil, err
	}
	objects := map[string]Object{}
	previous := ""
	for _, object := range intent.Objects {
		if object.Path <= previous {
			return nil, errors.New("APK archive inventory is not unique and ordered")
		}
		previous = object.Path
		objects[object.Path] = object
	}
	if object, ok := objects[intent.Transaction]; !ok || object.Identity != transaction.identity || object.SHA256 != "" {
		return nil, errors.New("APK archive transaction directory differs from original identity")
	}
	readObject := func(parent *directory, name, path string, limit int) ([]byte, error) {
		raw, id, err := r.read(parent, name, limit)
		if err != nil {
			return nil, err
		}
		object, ok := objects[path]
		if !ok || object.Identity != id || object.SHA256 != Digest(raw) {
			return nil, errors.New("APK archive immutable object differs from original identity or bytes")
		}
		return raw, nil
	}
	head, err := readObject(d, "head.log", "head.log", HeadLimit)
	if err != nil {
		return nil, err
	}
	if Digest(head) != intent.HeadSHA256 {
		return nil, errors.New("APK archive original head differs")
	}
	names := []string{}
	receipts := [][]byte{}
	for i := 1; i <= receiptsCount; i++ {
		name := fmt.Sprintf("receipt-%06d.json", i)
		names = append(names, name)
		raw, err := readObject(transaction, name, intent.Transaction+"/"+name, RecordLimit)
		if err != nil {
			return nil, err
		}
		receipts = append(receipts, raw)
	}
	if err := r.names(transaction, names); err != nil {
		return nil, err
	}
	if err := validateArchiveChain(intent, head, receipts); err != nil {
		return nil, err
	}
	return receipts, nil
}
