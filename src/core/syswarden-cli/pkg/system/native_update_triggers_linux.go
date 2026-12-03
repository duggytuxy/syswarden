//go:build linux

package system

import (
	"context"
	"errors"
	"os"
	"path"
	"strings"
)

// Installed package triggers are independent lifecycle programs. A package's
// own four reviewed scripts do not authorize a foreign trigger on its paths.
// Reject every matching trigger; never suppress the native trigger mechanism.
func nativeUpdateTriggerMatches(trigger string, archive nativeUpdateArchive) (bool, error) {
	if trigger == "" || path.Clean(trigger) != trigger || !strings.HasPrefix(trigger, "/") || strings.ContainsAny(trigger, "\x00\r\n\t *?[]") {
		return false, errors.New("installed native trigger path is ambiguous")
	}
	for _, member := range archive.Members {
		candidate := "/" + member.Path
		if trigger == "/" || candidate == trigger || strings.HasPrefix(candidate, trigger+"/") {
			return true, nil
		}
	}
	return false, nil
}

func observeNativeUpdateTriggersInputs(ctx context.Context, plan *nativePayloadObservationInputs) (string, error) {
	return observeNativeUpdateTriggersWithReaderInputs(ctx, plan, nativeUpdateReadCommand)
}

func observeNativeUpdateTriggersWithReader(ctx context.Context, plan *nativeUpdatePreparation, read func(context.Context, string, ...string) ([]byte, error)) (_ string, result error) {
	return observeNativeUpdateTriggersWithReaderInputs(ctx, nativeObservationInputsForUpdate(plan), read)
}

func observeNativeUpdateTriggersWithReaderInputs(ctx context.Context, plan *nativePayloadObservationInputs, read func(context.Context, string, ...string) ([]byte, error)) (_ string, result error) {
	if ctx == nil || plan == nil || read == nil || plan.Format != packageFormatDEB && plan.Format != packageFormatRPM {
		return "", errors.New("native trigger observation is incomplete")
	}
	if plan.Format == packageFormatDEB {
		root, err := os.OpenRoot("/")
		if err != nil {
			return "", err
		}
		defer func() { result = errors.Join(result, root.Close()) }()
		reader := &nativeOpenRCRead{host: nativeOpenRCObserver{root: "/", uid: 0, gid: 0}, root: root, proofs: map[string]nativeOpenRCProof{}}
		pending, err := reader.file("var/lib/dpkg/triggers/Unincorp", 1<<20)
		if err != nil {
			return "", err
		}
		if len(pending) != 0 {
			return "", errors.New("native update refuses unrelated pending dpkg triggers")
		}
		registry, err := reader.file("var/lib/dpkg/triggers/File", 1<<20)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return "", err
		}
		if len(registry) > 0 && !strings.HasSuffix(string(registry), "\n") {
			return "", errors.New("dpkg trigger registry is truncated")
		}
		for _, line := range strings.Split(strings.TrimSuffix(string(registry), "\n"), "\n") {
			if line == "" {
				continue
			}
			fields := strings.Fields(line)
			if len(fields) != 2 {
				return "", errors.New("dpkg trigger registry has an unclassified declaration")
			}
			matches, err := nativeUpdateTransactionTriggerMatchesInputs(strings.TrimSuffix(fields[0], "/"), plan)
			if err != nil {
				return "", err
			}
			if matches {
				return "", errors.New("native candidate paths activate an unreviewed installed dpkg trigger")
			}
		}
		return apkTransitionDigest(registry), ctx.Err()
	}
	return observeNativeRPMTriggers(ctx, plan)
}
