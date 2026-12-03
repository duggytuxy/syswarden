//go:build linux

package system

import (
	"strings"
	"testing"
)

// Golden inputs came from the independently verified distribution archives.
// Native guests separately compare the real files, mappings and dependency graph.
func apkRemovalProfileFixture() []apkRemovalRuntimeBinding {
	return []apkRemovalRuntimeBinding{
		{"/lib/ld-musl-x86_64.so.1", nativeActivationRuntimeFile{Identity: apkTransitionIdentity{Inode: 1, Links: 1, Size: 670312}, SHA256: "095b047c631447e4fa50401fa7ffce01f678587040d65ba18c574981dc630de5"}},
		{"/sbin/apk", nativeActivationRuntimeFile{Identity: apkTransitionIdentity{Inode: 2, Links: 1, Size: 115096}, SHA256: "80ac076736f35434f0df4a041578ec8f760eb545a71424fd6b6e1403a8a65312"}},
		{"/usr/lib/libapk.so.3.0.0", nativeActivationRuntimeFile{Identity: apkTransitionIdentity{Inode: 3, Links: 1, Size: 277184}, SHA256: "12a612195b5c7918ff48fa2aa84753025be7167f57d055353a81d338d3f1ae13"}},
		{"/usr/lib/libcrypto.so.3", nativeActivationRuntimeFile{Identity: apkTransitionIdentity{Inode: 4, Links: 1, Size: 4993808}, SHA256: "bb2d86be6845456696f90f0948b6de6369f66612b7cf3ffa755e664436fdbc88"}},
		{"/usr/lib/libssl.so.3", nativeActivationRuntimeFile{Identity: apkTransitionIdentity{Inode: 5, Links: 1, Size: 843640}, SHA256: "ed8d30405217b3904a8df9ac311002d0ae43df516e60c5b3a8a998eda68ee340"}},
		{"/usr/lib/libz.so.1.3.2", nativeActivationRuntimeFile{Identity: apkTransitionIdentity{Inode: 6, Links: 1, Size: 108376}, SHA256: "ecc8b9dfc45eb7fa29b410ffaca6257873890de53b80fe91735737b49067c5f2"}},
	}
}

func TestAPKRemovalProfileBindsIndependentRuntime(t *testing.T) {
	inputs := apkRemovalProfileFixture()
	got, err := bindAPKRemovalRuntimeProfile(inputs)
	digest, de := apkRemovalRuntimeBindingsDigest(inputs)
	if err != nil || de != nil || got.Profile != "alpine-3.24-apk-3.0.8-r0-amd64-runtime-v1" || got.InputsSHA256 != digest {
		t.Fatal(got, err, de)
	}
	// Live metadata remains host-specific and must be attested by held and mapped
	// files; provenance must not mistake one fixture inode for universal authority.
	inputs[0].File.Identity.Inode += 100
	changed, err := bindAPKRemovalRuntimeProfile(inputs)
	if err != nil || changed.InputsSHA256 == got.InputsSHA256 || changed.Profile != got.Profile {
		t.Fatal(changed, err)
	}
}

func TestAPKRemovalProfileRefusesSelfConsistentForeignBytes(t *testing.T) {
	for i := range apkRemovalProfileFixture() {
		t.Run(apkRemovalProfileFixture()[i].Path, func(t *testing.T) {
			inputs := apkRemovalProfileFixture()
			inputs[i].File.SHA256 = strings.Repeat("a", 64)
			if _, err := apkRemovalRuntimeBindingsDigest(inputs); err != nil {
				t.Fatal("control must be a structurally valid new inventory", err)
			}
			if got, err := bindAPKRemovalRuntimeProfile(inputs); err == nil || got != (apkRemovalRuntimeProfileObservation{}) {
				t.Fatal("self-reported replacement gained provenance", got, err)
			}
		})
	}
}

func TestAPKRemovalProfileRefusesIncompleteInventory(t *testing.T) {
	for _, kind := range []string{"empty", "missing", "extra", "reordered", "duplicate", "wrong-path", "wrong-size"} {
		t.Run(kind, func(t *testing.T) {
			inputs := apkRemovalProfileFixture()
			switch kind {
			case "empty":
				inputs = nil
			case "missing":
				inputs = inputs[:len(inputs)-1]
			case "extra":
				extra := inputs[len(inputs)-1]
				extra.Path = "/usr/lib/zz-unreviewed.so"
				inputs = append(inputs, extra)
			case "reordered":
				inputs[0], inputs[1] = inputs[1], inputs[0]
			case "duplicate":
				inputs[1] = inputs[0]
			case "wrong-path":
				inputs[1].Path = "/sbin/other"
			case "wrong-size":
				inputs[0].File.Identity.Size++
			}
			if got, err := bindAPKRemovalRuntimeProfile(inputs); err == nil || got != (apkRemovalRuntimeProfileObservation{}) {
				t.Fatal(kind, got, err)
			}
		})
	}
}

func TestAPKRemovalProfileBarrierRefusesMissingCustody(t *testing.T) {
	inputs := apkRemovalProfileFixture()
	profile, err := bindAPKRemovalRuntimeProfile(inputs)
	if err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"absent", "wrong-root", "foreign-inputs", "missing-plan", "missing-startup-plan", "foreign-startup-plan", "closed"} {
		t.Run(kind, func(t *testing.T) {
			plan := apkRemovalBarrierPlan{RuntimeSHA256: profile.InputsSHA256, StartupSHA256: strings.Repeat("c", 64)}
			loader := &apkRemovalLoaderCustody{root: "/", inputsSHA256: profile.InputsSHA256, closed: true, watch: -1}
			startup := &apkRemovalStartupCustody{loader: loader, proof: apkRemovalStartupObservation{Profile: profile, InputsSHA256: plan.StartupSHA256}}
			switch kind {
			case "absent":
				startup = nil
			case "wrong-root":
				loader.root = "/other"
			case "foreign-inputs":
				startup.proof.Profile.InputsSHA256 = strings.Repeat("a", 64)
			case "missing-startup-plan":
				plan.StartupSHA256 = ""
			case "foreign-startup-plan":
				plan.StartupSHA256 = strings.Repeat("d", 64)
			case "missing-plan":
				plan.RuntimeSHA256 = ""
			}
			// No channel is supplied. Every case must refuse before consuming a packet.
			if got, err := observeAPKRemovalProfileBarrier(t.Context(), "/", nil, nil, nil, plan, strings.Repeat("b", 64), inputs, startup, nil); err == nil || got != (apkRemovalProfileBarrierObservation{}) {
				t.Fatal(kind, got, err)
			}
		})
	}
}
