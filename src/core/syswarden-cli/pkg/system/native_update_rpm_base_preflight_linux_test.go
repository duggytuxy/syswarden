//go:build linux

package system

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestNativeRPMBasePreflightNeverOpensPreparationJournal(t *testing.T) {
	witness := errors.New("isolated RPM preflight stopped at an observed boundary")
	for _, tc := range []struct {
		name    string
		inspect error
		want    bool
	}{
		{baseNativePackageName, witness, true},
		{baseNativePackageName, nil, true},
		{compatibilityNativePackageName, witness, false},
	} {
		called := false
		root, name, format, err := openAdmittedNativeUpdateRoot(t.Context(), func(context.Context) (string, string, error) {
			return tc.name, packageFormatRPM, nil
		}, func(bool) (*pinnedServiceDirectory, error) {
			t.Fatal("RPM preflight opened the persistent journal")
			return nil, nil
		}, func(context.Context) error {
			called = true
			return tc.inspect
		})
		if root != nil || name != "" || format != "" || called != tc.want || !errors.Is(err, errNativeUpdateRPMUnavailable) || errors.Is(err, witness) != (tc.want && tc.inspect != nil) {
			t.Fatal("RPM preflight changed admission or lost its observed refusal", err)
		}
	}
}

func TestNativeRPMBasePreflightChecksBothRolesAndOriginalInstalledHeader(t *testing.T) {
	plan := nativeRPMConsumerInstalledFixture(t, false)
	plan.SourceContract = nativeUpdateProtocol
	if err := classifyNativeRPMBasePreflight(t.Context(), plan, plan.rpmState); err != nil {
		t.Fatal("stable fixture could not reach guard review", err)
	}
	plan.SourceContract = "historical-4.10.4-rpm-manager-refresh-v1"
	if err := classifyNativeRPMBasePreflight(t.Context(), plan, plan.rpmState); err == nil {
		t.Fatal("historical source gained cooperative review")
	}
	plan, _ = nativeRPMGroupedTriggerFixture(t, false, "TRANSFILETRIGGER")
	plan.SourceContract = nativeUpdateProtocol
	var effects *nativeRPMFileTriggerRefusal
	if err := classifyNativeRPMBasePreflight(t.Context(), plan, plan.rpmState); !errors.As(err, &effects) || len(effects.Triggers) != 2 {
		t.Fatal("review failed to reach installed trigger classification", err)
	}
	plan.rpmState.Packages[1].Verification.ConsumedBytes--
	nativeRPMConsumerSeal(t, plan.rpmState)
	if err := classifyNativeRPMBasePreflight(t.Context(), plan, plan.rpmState); err == nil || errors.As(err, &effects) {
		t.Fatal("incomplete native candidate verification reached trigger classification")
	}
	plan, _ = nativeRPMGroupedTriggerFixture(t, true, "TRANSFILETRIGGER")
	plan.SourceContract = nativeUpdateProtocol
	if err := classifyNativeRPMBasePreflight(t.Context(), plan, plan.rpmState); err == nil || errors.As(err, &effects) {
		t.Fatal("already replaced source reached preflight trigger classification")
	}
}

func TestNativeRPMBasePreflightCopiesOnlyFixedRoleLocations(t *testing.T) {
	host, requests, keys := nativeRPMQueryPackageFixture(t, baseNativePackageName)
	for i := range requests {
		path := "/operator-input-" + []string{"a", "b"}[i]
		if err := os.Rename(nativeRPMQueryLogical(host, requests[i].Bundle), nativeRPMQueryLogical(host, path)); err != nil {
			t.Fatal(err)
		}
		requests[i].Bundle = path
	}
	source := holdNativeRPMQueryFixture(t, host)
	if err := source.retainPackages(t.Context(), requests, keys); err == nil {
		t.Fatal("executable preparation took external bundle paths")
	}
	if err := source.retainPackageInputs(t.Context(), requests, keys, true); err != nil {
		t.Fatal(err)
	}
	target := t.TempDir()
	if err := source.copy(t.Context(), target); err != nil {
		t.Fatal(err)
	}
	for i, input := range source.packages {
		if _, err := os.Lstat(nativeRPMQueryLogical(target, requests[i].Bundle)); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("operator path influenced the snapshot destination", err)
		}
		directory := filepath.Join(target, "preflight-bundles", input.Role)
		for name, hash := range map[string]string{input.Artifact.Filename: input.Artifact.SHA256, updateManifestAssetName: input.ManifestSHA256, updateManifestSignatureAssetName: input.SignatureSHA256} {
			data, err := os.ReadFile(filepath.Join(directory, name)) // #nosec G304 -- The authenticated fixture files are inside the test-owned snapshot.
			if err != nil || apkTransitionDigest(data) != hash {
				t.Fatal("copied role lost exact artifact or manifest", err)
			}
		}
		st, err := os.Stat(filepath.Join(directory, input.Artifact.Filename))
		if err != nil || st.Mode() != 0400 {
			t.Fatal("copied role is not an exact read-only regular file", err)
		}
	}
}

func TestNativeRPMBasePreflightChecksCompressedMemberBoundary(t *testing.T) {
	plain := qualificationCPIOFixture(t, nil)
	var compressed bytes.Buffer
	w := gzip.NewWriter(&compressed)
	if _, err := w.Write(plain); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	wire := compressed.Bytes()
	corrupt := bytes.Clone(wire)
	corrupt[len(corrupt)-8] ^= 1
	for _, tc := range []struct {
		name string
		wire []byte
		want bool
	}{
		{"complete", wire, true},
		{"truncated", wire[:len(wire)-4], false},
		{"checksum", corrupt, false},
		{"trailing", append(bytes.Clone(wire), 0), false},
		{"second-member", append(bytes.Clone(wire), wire...), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := readNativeUpdateGzipCPIO(t.Context(), bytes.NewReader(tc.wire), newNativeUpdateInventory())
			if (err == nil) != tc.want {
				t.Fatal("gzip payload boundary changed", err)
			}
		})
	}
}
