//go:build linux && amd64

package preparationdebt

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"syscall"
)

// CatalogObservation is bounded historical data. Possessing it does not own a
// flock, permit namespace changes or reconstruct any live preparation owner.
type CatalogObservation struct {
	Directory        DirectoryAnchor
	CatalogSHA256    string
	Entries          uint64
	HeadIdentity     Identity
	HeadRaw          []byte
	LastCommitSHA256 string
}

// InspectHeldCatalog borrows the original caller-owned catalog descriptors.
// It neither replaces the catalog-lock descriptor, changes locks nor closes
// borrowed references. Bounded enumeration opens and closes separate read-only
// listing descriptors; these acquire no flock and do not change the borrowed
// descriptor's offset or custody. The live supervisor must independently retain and validate its
// original exclusive flock, parent, active journal, stopped task and terminal
// association before and after inspection. This function makes no such claim.
// Ordinary startup must call Check, whose active-root refusal is unchanged.
func InspectHeldCatalog(ctx context.Context, parent, catalog *os.Root, original *os.File) (CatalogObservation, error) {
	return inspectHeld(ctx, "/", 0, 0, parent, catalog, original)
}

func inspectHeld(ctx context.Context, host string, uid, gid uint32, parent, catalog *os.Root, original *os.File) (observation CatalogObservation, result error) {
	if ctx == nil || ctx.Err() != nil || parent == nil || catalog == nil || original == nil || !filepath.IsAbs(host) || filepath.Clean(host) != host {
		return observation, errors.New("APK retirement inspection requires exact original borrowed descriptors")
	}
	parentPath := filepath.Join(host, "var/backups")
	catalogPath := filepath.Join(host, CatalogRoot)
	if parent.Name() != parentPath || catalog.Name() != catalogPath {
		return observation, errors.New("APK retirement borrowed roots do not name the fixed protected catalog")
	}
	r := &reader{ctx: ctx, uid: uid, gid: gid}
	var borrowed *directory
	defer func() {
		for _, verify := range r.checks {
			result = errors.Join(result, verify())
		}
		for _, d := range r.directories {
			result = errors.Join(result, r.verifyDirectory(d))
		}
		if borrowed != nil {
			result = errors.Join(result, r.verifyDirectory(borrowed))
		}
		for _, f := range r.files {
			result = errors.Join(result, f.Close())
		}
		for _, d := range r.directories {
			result = errors.Join(result, d.file.Close(), d.root.Close())
		}
		result = errors.Join(result, ctx.Err())
		if result != nil {
			observation = CatalogObservation{}
		}
	}()
	root, err := os.OpenRoot(host)
	if err != nil {
		return observation, err
	}
	file, err := root.OpenFile(".", os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return observation, errors.Join(err, root.Close())
	}
	id, err := identity(file)
	if err != nil {
		return observation, errors.Join(err, file.Close(), root.Close())
	}
	d := &directory{root: root, file: file, name: host, identity: id}
	r.directories = append(r.directories, d)
	if err := r.protectedDirectory(id, 0); err != nil {
		return observation, err
	}
	for _, name := range []string{"var", "backups"} {
		d, err = r.openDirectory(d, name, 0)
		if err != nil {
			return observation, err
		}
	}
	parentIdentity, err := namedIdentity(parent, ".")
	if err != nil || parentIdentity != d.identity {
		return observation, errors.Join(errors.New("APK retirement original parent differs from protected ancestry"), err)
	}
	verifyParent := func() error {
		current, err := namedIdentity(parent, ".")
		if err != nil || current != parentIdentity {
			return errors.Join(errors.New("APK retirement borrowed parent changed"), err)
		}
		return nil
	}
	r.checks = append(r.checks, verifyParent)
	id, err = identity(original)
	if err != nil {
		return observation, err
	}
	if err := r.protectedDirectory(id, 0700); err != nil {
		return observation, err
	}
	rootIdentity, err := namedIdentity(catalog, ".")
	if err != nil || rootIdentity != id {
		return observation, errors.Join(errors.New("APK retirement borrowed root differs from the actual original descriptor"), err)
	}
	r.checks = append(r.checks, func() error {
		current, err := namedIdentity(catalog, ".")
		if err != nil || current != rootIdentity {
			return errors.Join(errors.New("APK retirement borrowed catalog root changed"), err)
		}
		return nil
	})
	borrowed = &directory{root: catalog, file: original, parent: d, name: filepath.Base(CatalogRoot), identity: id}
	if err := r.verifyDirectory(borrowed); err != nil {
		return observation, err
	}
	if err := r.catalog(borrowed); err != nil {
		return observation, err
	}
	return r.observation, nil
}
