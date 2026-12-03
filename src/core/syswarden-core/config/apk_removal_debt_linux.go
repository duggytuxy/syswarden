//go:build linux

package config

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"syswarden-core/pkg/preparationdebt"
)

// APKRemovalRecoveryRoot contains original removal evidence, never an erase
// permit. No terminal closure schema is admitted yet, so every retained entry,
// including an incomplete publication, blocks a new mutation or startup.
const APKRemovalRecoveryRoot = "/var/backups/syswarden-apk-removals-v1"

func VerifyAPKRemovalDebt(ctx context.Context) error {
	if err := preparationdebt.Check(ctx, "/"); err != nil {
		return err
	}
	return verifyAPKRemovalDebtAt(ctx, "/", 0, 0)
}

func captureAPKRemovalDebtParents(host string, uid, gid uint32) (map[string]os.FileInfo, error) {
	proof := map[string]os.FileInfo{}
	current := host
	for _, part := range append([]string{""}, strings.Split(strings.TrimPrefix(APKRemovalRecoveryRoot, "/"), "/")...) {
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
			return nil, errors.New("APK removal recovery ancestry is unsafe; preserve existing evidence")
		}
		proof[current] = info
	}
	return proof, nil
}

func verifyAPKRemovalDebtAt(ctx context.Context, host string, uid, gid uint32) (result error) {
	if ctx == nil || !filepath.IsAbs(host) || filepath.Clean(host) != host {
		return errors.New("APK removal exclusion requires an exact host and context")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	before, err := captureAPKRemovalDebtParents(host, uid, gid)
	if err != nil {
		return err
	}
	path := filepath.Join(host, APKRemovalRecoveryRoot)
	defer func() {
		after, err := captureAPKRemovalDebtParents(host, uid, gid)
		if err == nil && (!sameAPKDebtGateProof(before, after) || before[path] != nil && !nativeDebtSameStat(before[path], after[path])) {
			err = errors.New("APK removal recovery ancestry or inventory changed during inspection")
		}
		result = errors.Join(result, err, ctx.Err())
	}()
	if before[path] == nil {
		return nil
	}
	root, opened, err := nativeDebtDirectory(path, uid, gid)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, root.Close()) }()
	if !nativeDebtSameStat(before[path], opened) {
		return errors.New("APK removal recovery store changed while opening")
	}
	names, err := apkDebtNames(root, 1)
	if err != nil {
		return err
	}
	if len(names) != 0 {
		return errors.New("APK removal recovery remains required; inspect the retained original with syswarden recover-removal apk --original-sha256 DIGEST; preserve all evidence")
	}
	return nil
}
