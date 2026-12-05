//go:build linux

package system

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestNativeRepairExecutionReadReauthenticatesSerializedOrigin(t *testing.T) {
	for _, state := range []string{"exact", "authentication-error", "foreign-origin", "same-version-other-archive", "unhydrated-origin", "missing-authenticated-descriptor", "changed-execution", "changed-file-mode", "update-schema", "old-activation-field", "noncanonical", "wrong-digest", "cancelled", "missing-authenticator"} {
		t.Run(state, func(t *testing.T) {
			plan := nativeRepairContractFixture()
			raw, err := apkExecutionJSON(plan)
			if err != nil {
				t.Fatal(err)
			}
			var decoded nativeRepairExecution
			if err := decodeAPKTransitionJSON(raw, &decoded); err != nil {
				t.Fatal(err)
			}
			if err := validateNativeRepairExecution(decoded); err == nil {
				t.Fatal("plain execution JSON acquired authenticated native header and descriptor authority")
			}
			if state == "update-schema" {
				plan.Schema = "syswarden-native-update-execution/v1"
				raw, err = apkExecutionJSON(plan)
				if err != nil {
					t.Fatal(err)
				}
			}
			if state == "old-activation-field" {
				raw = []byte(strings.Replace(string(raw), "activation_authority_unchanged", "runtime_activation_pending", 1))
			}
			if state == "noncanonical" {
				raw = append([]byte(" "), raw...)
			}
			directory := t.TempDir()
			if err := os.Chmod(directory, 0700); err != nil { // #nosec G302 -- Exact positive or adversarial permission metadata is required inside the private test fixture; changing it would invalidate the scenario.
				t.Fatal(err)
			}
			file := filepath.Join(directory, "execution-plan.json")
			if err := os.WriteFile(file, raw, 0600); err != nil {
				t.Fatal(err)
			}
			pinned, err := openExistingPinnedServiceDirectory(directory)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := closeAPKExecutionDirectory(pinned); err != nil {
					t.Error(err)
				}
			})
			digest := apkTransitionDigest(raw)
			if state == "wrong-digest" {
				digest = strings.Repeat("f", 64)
			}
			calls := 0
			// This controlled origin is a component fixture. It does not claim a
			// signed release or native repair proof. Production reauthenticates the
			// full retained signed origin through authenticateNativeRepairOriginWithRoot.
			authenticate := func(ctx context.Context, requested nativeRepairOrigin) (nativeRepairOrigin, error) {
				calls++
				if err := ctx.Err(); err != nil {
					return nativeRepairOrigin{}, err
				}
				if err := attestNativeRepairOriginRecord(decoded.Source.Origin, requested); err != nil {
					t.Fatal("serialized origin request changed", err)
				}
				value := nativeRepairContractFixture().Source.Origin
				switch state {
				case "authentication-error":
					return nativeRepairOrigin{}, errors.New("independent origin authentication refused")
				case "foreign-origin":
					value.TerminalClosureSHA256 = strings.Repeat("e", 64)
				case "same-version-other-archive":
					value.Artifact.Artifact.SHA256 = strings.Repeat("e", 64)
				case "unhydrated-origin":
					value = decoded.Source.Origin
				case "missing-authenticated-descriptor":
					value.Artifact.Archive.descriptor = NativeActivationCandidate{}
				case "changed-execution":
					if err := os.WriteFile(file, append(raw, '\n'), 0600); err != nil {
						t.Fatal(err)
					}
				case "changed-file-mode":
					if err := os.Chmod(file, 0644); err != nil { // #nosec G302 -- Exact positive or adversarial permission metadata is required inside the private test fixture; changing it would invalidate the scenario.
						t.Fatal(err)
					}
				}
				return value, nil
			}
			if state == "missing-authenticator" {
				authenticate = nil
			}
			ctx := t.Context()
			if state == "cancelled" {
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			}
			actual, err := readNativeRepairExecutionWithOrigin(ctx, pinned, digest, authenticate)
			if (err == nil) != (state == "exact") {
				t.Fatal("incorrect serialized repair read admission", state, err)
			}
			if state == "exact" {
				if calls != 1 || actual.Source.Origin.Artifact.Archive.identity != plan.Source.Origin.Artifact.Archive.identity || actual.Source.Origin.Artifact.Archive.descriptor.descriptor.NativePayloadProtocol != nativeUpdateProtocol {
					t.Fatal("exact serialized read did not retain authenticated origin")
				}
				if err := validateNativeRepairExecution(actual); err != nil {
					t.Fatal(err)
				}
			}
			if state == "cancelled" && !errors.Is(err, context.Canceled) {
				t.Fatal("cancelled authentication continued", err)
			}
		})
	}
}
