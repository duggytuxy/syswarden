//go:build linux

package config

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// Every created preparation namespace is retained debt until a separately
// reviewed retirement operation exists. Empty and terminal stores are not
// silently adopted as permission to start, update or mutate the product.
const APKRemovalPreparationRoot = "/var/backups/syswarden-apk-removal-preparation-v1"

func captureAPKRemovalPreparationParents(host string, uid, gid uint32) (map[string]os.FileInfo, error) {
	proof := map[string]os.FileInfo{}
	current := host
	for _, part := range append([]string{""}, strings.Split(strings.TrimPrefix(APKRemovalPreparationRoot, "/"), "/")...) {
		if part != "" {
			current = filepath.Join(current, part)
		}
		info, err := os.Lstat(current)
		if errors.Is(err, os.ErrNotExist) {
			proof[current] = nil
			return proof, nil
		}
		if err != nil {
			return nil, err
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0022 != 0 || st.Uid != uid || st.Gid != gid {
			return nil, errors.New("APK preparation recovery ancestry is unsafe; preserve existing evidence")
		}
		proof[current] = info
	}
	return proof, nil
}

func verifyAPKRemovalPreparationDebtAt(ctx context.Context, host string, uid, gid uint32) (result error) {
	if ctx == nil || !filepath.IsAbs(host) || filepath.Clean(host) != host {
		return errors.New("APK preparation debt requires an exact host and context")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	before, err := captureAPKRemovalPreparationParents(host, uid, gid)
	if err != nil {
		return err
	}
	defer func() {
		after, err := captureAPKRemovalPreparationParents(host, uid, gid)
		if err == nil && !sameAPKDebtGateProof(before, after) {
			err = errors.New("APK preparation ancestry changed during debt inspection")
		}
		result = errors.Join(result, err, ctx.Err())
	}()
	if before[filepath.Join(host, APKRemovalPreparationRoot)] != nil {
		return errors.New("APK preparation recovery remains required; preserve the retained private preparation store and restore only through a separately reviewed bounded recovery")
	}
	return nil
}
