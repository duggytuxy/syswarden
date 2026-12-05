//go:build linux

package system

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestNativeUpdateHookHostPreservesEveryIndependentWitness(t *testing.T) {
	for _, change := range []string{"exact", "states", "nft", "kernel", "interfaces", "foreign-membership", "different-capture"} {
		t.Run(change, func(t *testing.T) {
			host, plan, values, dropin, custody := nativeUnitCustodyFixture(t)
			stable := apkTransitionDigest([]byte("independent preserved evidence"))
			plan.Original.AdministratorSHA256 = stable
			plan.Original.PackagesSHA256 = stable
			plan.Original.ReasonsSHA256 = stable
			plan.Original.SourcePayloadSHA256 = stable
			plan.Original.PayloadMetadataSHA256 = stable
			plan.Original.NativeScriptsSHA256 = stable
			original := nativeUpdateHostWitness{map[string]string{"administrator.service": "active"}, plan.Original.ServiceDefinitions, stable, nativeInactiveKernelState{Boot: "original-boot", NetworkDevice: 1, NetworkInode: 2}, []activationHostInterface{{Index: 1, Name: "lo", Flags: 1}}}
			digest, err := original.digest()
			if err != nil {
				t.Fatal(err)
			}
			plan.Original.HostSHA256 = digest
			// Preserve the exact pre-refactor anonymous-struct wire encoding.
			wire, err := json.Marshal(struct {
				States      map[string]string
				Definitions []nativeUpdateUnitDefinition
				NFT         string
				Kernel      nativeInactiveKernelState
				Interfaces  []activationHostInterface
			}{original.States, original.Definitions, original.NFT, original.Kernel, original.Interfaces})
			if err != nil || apkTransitionDigest(wire) != digest {
				t.Fatal("host witness wire encoding changed", err)
			}
			nativeUnitCustodyReplace(t, host, dropin)
			if change == "foreign-membership" {
				if err := os.WriteFile(filepath.Join(host.root, strings.TrimPrefix(dropin, "/"))+".foreign", []byte("administrator content"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			captured := original
			captured.Definitions = []nativeUpdateUnitDefinition{captureNativeUpdateUnitFixture(t, host, plan, values)}
			current := plan.Original
			current.ServiceDefinitions = captured.Definitions
			current.HostSHA256, err = captured.digest()
			if err != nil {
				t.Fatal(err)
			}
			if change == "exact" {
				oldNormalized, err := custody.normalize(t.Context(), "post-remove", 2, current)
				if err != nil {
					t.Fatal(err)
				}
				if err := attestNativeUpdateObservation(plan.Original, oldNormalized, "inactive", true); err == nil || !strings.Contains(err.Error(), "independently retained host protection") {
					t.Fatal("old composed path did not reproduce native host hash rejection", err)
				}
			}
			switch change {
			case "states":
				captured.States = map[string]string{"administrator.service": "inactive"}
			case "nft":
				captured.NFT = apkTransitionDigest([]byte("changed firewall"))
			case "kernel":
				captured.Kernel.Boot = "different-boot"
			case "interfaces":
				captured.Interfaces = []activationHostInterface{{Index: 2, Name: "foreign", Flags: 1}}
			case "different-capture":
				captured.Definitions = original.Definitions
			}
			normalized, err := normalizeNativeUpdateHookHost(t.Context(), custody, "post-remove", 2, captured, current)
			if err == nil {
				err = attestNativeUpdateObservation(plan.Original, normalized, "inactive", true)
			}
			if change == "exact" {
				if err != nil {
					t.Fatal(err)
				}
				if normalized.HostSHA256 != digest {
					t.Fatal("proven exact host did not match original")
				}
				if reflect.DeepEqual(current.ServiceDefinitions, normalized.ServiceDefinitions) {
					t.Fatal("real backup membership was not normalized")
				}
			} else {
				expected := "independently retained host protection"
				if change == "foreign-membership" {
					expected = "service definition differs from original review"
				}
				if change == "different-capture" {
					expected = "same captured observation"
				}
				if err == nil || !strings.Contains(err.Error(), expected) {
					t.Fatalf("wrong refusal for %s: %v", change, err)
				}
			}
			if plan.Original.HostSHA256 != digest || !reflect.DeepEqual(plan.Original.ServiceDefinitions, original.Definitions) {
				t.Fatal("approved witness was mutated")
			}
		})
	}
}
