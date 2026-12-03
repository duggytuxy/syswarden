//go:build linux

package system

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
)

type nativeInactiveHistoricalKey struct{}

type nativeInactiveHistoricalEvidence struct {
	host    string
	source  []byte
	runtime nativeActivationRuntimeSnapshot
}

// Only authenticated original effects can select this historical shape. The
// evidence is copied, never a mutable source record or an environment exemption.
func withNativeInactiveHistorical(ctx context.Context, host string, original nativeActivationBindingPlan) (context.Context, error) {
	if ctx == nil || ctx.Err() != nil || !filepath.IsAbs(host) || filepath.Clean(host) != host {
		return nil, errors.New("historical inactive context is invalid")
	}
	if original.HistoricalSource == nil {
		if ctx.Value(nativeInactiveHistoricalKey{}) != nil {
			return nil, errors.New("ordinary inactive admission cannot inherit historical source authority")
		}
		return ctx, nil
	}
	if !original.HistoricalSource.valid(original) {
		return nil, errors.New("historical inactive directories require the exact authenticated source contract")
	}
	raw, err := json.Marshal(original.HistoricalSource)
	if err != nil {
		return nil, err
	}
	evidence := nativeInactiveHistoricalEvidence{host: host, source: raw, runtime: original.Installed}
	if previous, ok := ctx.Value(nativeInactiveHistoricalKey{}).(nativeInactiveHistoricalEvidence); ok && !reflect.DeepEqual(previous, evidence) {
		return nil, errors.New("historical inactive context cannot replace original source evidence")
	}
	return context.WithValue(ctx, nativeInactiveHistoricalKey{}, evidence), nil
}

func inheritNativeInactiveHistorical(ctx, original context.Context) (context.Context, error) {
	if ctx == nil || original == nil {
		return nil, errors.New("inactive observation context is absent")
	}
	evidence, ok := original.Value(nativeInactiveHistoricalKey{}).(nativeInactiveHistoricalEvidence)
	if !ok {
		if ctx.Value(nativeInactiveHistoricalKey{}) != nil {
			return nil, errors.New("ordinary inactive revalidation cannot inherit historical authority")
		}
		return ctx, nil
	}
	if existing, ok := ctx.Value(nativeInactiveHistoricalKey{}).(nativeInactiveHistoricalEvidence); ok && !reflect.DeepEqual(existing, evidence) {
		return nil, errors.New("inactive revalidation received a different historical source")
	}
	return context.WithValue(ctx, nativeInactiveHistoricalKey{}, evidence), nil
}

func nativeInactiveHistoricalSource(ctx context.Context, host nativeOpenRCObserver) (bool, error) {
	evidence, ok := ctx.Value(nativeInactiveHistoricalKey{}).(nativeInactiveHistoricalEvidence)
	if !ok {
		return false, nil
	}
	var record apkHistoricalSourceRecord
	if evidence.host != host.root || json.Unmarshal(evidence.source, &record) != nil {
		return false, errors.New("historical inactive source belongs to another host")
	}
	canonical, err := json.Marshal(record)
	original := nativeActivationBindingPlan{PackageName: "syswarden", InstalledVersion: "v4.10.4", Installed: evidence.runtime, HistoricalSource: &record}
	if err != nil || !bytes.Equal(canonical, evidence.source) || !record.valid(original) {
		return false, errors.New("historical inactive source evidence changed")
	}
	return true, ctx.Err()
}

// These exact empty directories are created by the qualified historical source
// installation. Reading them grants no ownership, deletion or activation right.
func captureNativeInactiveHistoricalDirectories(reader *nativeOpenRCRead) error {
	for _, item := range []struct {
		path     string
		children []string
	}{
		{"var/lib/syswarden", []string{"ui"}},
		{"var/lib/syswarden/ui", nil},
		{"etc/syswarden/lists", nil},
		{"etc/syswarden/tls", nil},
	} {
		entries, err := reader.entries(item.path)
		if err != nil {
			return err
		}
		proof := reader.proofs[item.path+"/"]
		if proof.identity == nil || proof.identity.Mode() != os.ModeDir|0750 || len(entries) != len(item.children) {
			return errors.New("historical inactive directory is modified or contains retained data")
		}
		names := make([]string, len(entries))
		for index, entry := range entries {
			if entry.Name() != item.children[index] || !entry.IsDir() || entry.Type()&os.ModeSymlink != 0 {
				return errors.New("historical inactive directory membership is ambiguous")
			}
			names[index] = entry.Name()
		}
		raw, err := json.Marshal(names)
		if err != nil {
			return err
		}
		reader.proofs[item.path+"/membership"] = nativeOpenRCProof{content: string(raw)}
	}
	return nil
}
