//go:build linux

package config

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func nativeDebtRPMFixture(t *testing.T) (string, string) {
	t.Helper()
	base := filepath.Join(t.TempDir(), "native")
	if err := os.Mkdir(base, 0700); err != nil {
		t.Fatal(err)
	}
	sum := strings.Repeat("a", 64)
	proof := nativeDebtRPMObservation{Schema: "syswarden-native-rpm-query-v4", Headers: json.RawMessage(`[]`), Packages: json.RawMessage(`[]`), Runtime: json.RawMessage(`[]`), RuntimeParents: json.RawMessage(`{}`), Source: json.RawMessage(`{}`), Absent: json.RawMessage(`{}`), SourceParents: json.RawMessage(`{}`), RuntimeSHA256: sum}
	raw, err := json.Marshal(proof)
	if err != nil {
		t.Fatal(err)
	}
	proof.ProofSHA256 = nativeDebtDigest(raw)
	raw, err = json.Marshal(proof)
	if err != nil {
		t.Fatal(err)
	}
	contract := nativeDebtRPMContract{Schema: "syswarden-rpm-execution-contract/v1", PreparationSHA256: sum, Review: raw, CoordinatorMembers: json.RawMessage(`{}`), Installer: "/usr/bin/rpm", Arguments: []string{"--upgrade", filepath.Join(nativeUpdateDebtRoot, "preparation-"+sum, "candidate", "syswarden-5.00.1-1.x86_64.rpm")}, NativeGuardRequired: true}
	wire, err := json.Marshal(contract)
	if err != nil {
		t.Fatal(err)
	}
	plan := nativeDebtExecution{RPMContract: wire, Schema: "syswarden-native-update-execution/v1", PreparationSHA256: sum, Mode: "inactive", PackageName: "syswarden", Format: "rpm", SourceContract: "source-and-candidate-bound-native-preservation-v1", Original: json.RawMessage(`{}`), SourceArtifactSHA256: sum, CandidateArtifactSHA256: strings.Repeat("b", 64), CandidateCLISHA256: strings.Repeat("c", 64), RuntimeActivationPending: true}
	_, directory := nativeDebtExecutionFixture(t, base, plan, false, false)
	identity := nativeDebtRPMIdentity{Inode: 1, Mode: 0700, UID: nativeDebtFixtureOwner(t, os.Getuid()), GID: nativeDebtFixtureOwner(t, os.Getgid())} // #nosec G115 -- Linux UID/GID values originate from the kernel uint32 identity domain; the fixture preserves those exact identities.
	receipt := nativeDebtRPMReviewCustody{"syswarden-rpm-review-custody/v1", strings.TrimPrefix(filepath.Base(directory), "execution-"), proof.ProofSHA256, identity, identity}
	wire, err = json.Marshal(receipt)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, "rpm-review-custody.json"), append(wire, '\n'), 0600); err != nil {
		t.Fatal(err)
	}
	return base, directory
}

func TestNativeRPMDebtRecognizesReviewButRefusesExecution(t *testing.T) {
	for _, name := range []string{"review", "missing-receipt", "foreign-receipt", "armed", "fabricated-closure"} {
		t.Run(name, func(t *testing.T) {
			root, directory := nativeDebtRPMFixture(t)
			switch name {
			case "missing-receipt":
				if err := os.Remove(filepath.Join(directory, "rpm-review-custody.json")); err != nil {
					t.Fatal(err)
				}
			case "foreign-receipt":
				p := filepath.Join(directory, "rpm-review-custody.json")
				raw, err := os.ReadFile(p) // #nosec G304 -- This path is confined to the test-owned temporary fixture or its deliberate replacement; it is not supplied by a running service or an administrator.
				if err != nil {
					t.Fatal(err)
				}
				var receipt nativeDebtRPMReviewCustody
				if err := json.Unmarshal(raw, &receipt); err != nil {
					t.Fatal(err)
				}
				receipt.ExecutionSHA256 = strings.Repeat("e", 64)
				raw, err = json.Marshal(receipt)
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(p, append(raw, '\n'), 0600); err != nil {
					t.Fatal(err)
				}
			case "armed":
				if err := os.WriteFile(filepath.Join(directory, "armed.json"), []byte("{}\n"), 0600); err != nil {
					t.Fatal(err)
				}
			case "fabricated-closure":
				if err := os.WriteFile(filepath.Join(directory, "terminal-closed.json"), []byte("{}\n"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			err := verifyNativeUpdateDebtAt(context.Background(), root, nativeDebtFixtureOwner(t, os.Getuid()), nativeDebtFixtureOwner(t, os.Getgid())) // #nosec G115 -- Linux UID/GID values originate from the kernel uint32 identity domain; the fixture preserves those exact identities.
			if (name == "review") != (err == nil) {
				t.Fatalf("%s: %v", name, err)
			}
		})
	}
}

func TestNativeRPMDebtProspectiveGuardNeverAddsExecutionAuthority(t *testing.T) {
	for _, name := range []string{"v2-binding", "v1-with-guard", "changed-runtime", "unknown-installer-field", "changed-startup", "missing-guard", "changed-working-directory", "missing-working-directory"} {
		t.Run(name, func(t *testing.T) {
			runtime := strings.Repeat("a", 64)
			image := nativeDebtRPMImage{Path: "/usr/bin/rpm", Identity: nativeDebtRPMIdentity{Device: 1, Inode: 10, Links: 1, Size: 4, Mode: 0755}, SHA256: strings.Repeat("b", 64)}
			startup := &nativeDebtRPMStartup{Schema: "syswarden-rpm-startup-census/v1", RuntimeSHA256: runtime, Files: map[string]nativeDebtRPMImage{"/usr/bin/rpm": image}, Absent: map[string]bool{}, Parents: map[string]nativeDebtRPMIdentity{"/usr/bin": {Device: 1, Inode: 11, Mode: 0755}}, Directories: map[string][]string{}}
			raw, err := json.Marshal(startup)
			if err != nil {
				t.Fatal(err)
			}
			startup.SHA256 = nativeDebtDigest(raw)
			guard := nativeDebtRPMGuard{Schema: "syswarden-rpm-native-guard-contract/v1", Installer: nativeDebtRPMInstaller{Identity: nativeDebtRPMProcessIdentity{Device: 1, Inode: 10, Links: 1, Size: 4, Mode: 0100755}, SHA256: image.SHA256}, LockPath: "/usr/lib/sysimage/rpm/.rpm.lock", Lock: nativeDebtRPMIdentity{Device: 1, Inode: 12, Links: 1, Mode: 0644}, RuntimeSHA256: runtime, StartupSHA256: startup.SHA256, Startup: startup, Environment: []string{"LC_ALL=C", "LANG=C", "PATH=/usr/sbin:/usr/bin:/sbin:/bin"}, WorkingDirectory: "/"}
			contract := nativeDebtRPMContract{Schema: "syswarden-rpm-execution-contract/v2"}
			if name == "v1-with-guard" {
				contract.Schema = "syswarden-rpm-execution-contract/v1"
			}
			if name == "changed-runtime" {
				guard.RuntimeSHA256 = strings.Repeat("c", 64)
			}
			if name == "changed-working-directory" {
				guard.WorkingDirectory = "/root"
			}
			if name == "missing-working-directory" {
				guard.WorkingDirectory = ""
			}
			if name == "changed-startup" {
				guard.Startup.Absent["/root/.rpmmacros"] = true
			}
			raw, err = json.Marshal(guard)
			if err != nil {
				t.Fatal(err)
			}
			if name == "unknown-installer-field" {
				raw = []byte(strings.Replace(string(raw), `"installer":{`, `"installer":{"unexpected":true,`, 1))
			}
			if name != "missing-guard" {
				contract.Guard = raw
			}
			err = verifyNativeDebtRPMGuard(contract, runtime, nil)
			if (name == "v2-binding") != (err == nil) {
				t.Fatalf("%s: %v", name, err)
			}
		})
	}
	// The existing directory-level test continues to refuse armed records and
	// fabricated closure. Recognizing a review shape never admits execution.
}

func nativeDebtRPMLoaderFixture(t *testing.T) (*nativeDebtRPMGuard, *nativeDebtRPMObservation) {
	t.Helper()
	runtime := strings.Repeat("a", 64)
	files := map[string]nativeDebtRPMImage{}
	for index, name := range []string{"/usr/bin/rpm", "/etc/ld.so.cache", "/usr/lib64/ld-linux-x86-64.so.2"} {
		files[name] = nativeDebtRPMImage{Path: name, Identity: nativeDebtRPMIdentity{Device: 1, Inode: uint64(index + 10), Links: 1, Size: 4, Mode: 0755}, SHA256: strings.Repeat("b", 64)}
	}
	parents := map[string]nativeDebtRPMIdentity{}
	for index, name := range []string{"/", "/etc", "/usr", "/usr/bin", "/usr/lib64"} {
		parents[name] = nativeDebtRPMIdentity{Device: 1, Inode: uint64(index + 30), Mode: 0755}
	}
	loader := &nativeDebtRPMLoaderContract{Schema: "syswarden-rpm-loader-contract/v1", RuntimeSHA256: runtime, Files: files, Objects: map[string]nativeDebtRPMELFInputs{"/usr/bin/rpm": {Interpreter: "/lib64/ld-linux-x86-64.so.2", Needed: []string{}}, "/usr/lib64/ld-linux-x86-64.so.2": {Needed: []string{}, SONAME: "ld-linux-x86-64.so.2"}}, Edges: []nativeDebtRPMLoaderContractEdge{{"/usr/bin/rpm", "PT_INTERP", "/lib64/ld-linux-x86-64.so.2", "/usr/lib64/ld-linux-x86-64.so.2"}}, Aliases: map[string]nativeDebtRPMLoaderContractAlias{"/lib64": {Identity: nativeDebtRPMIdentity{Device: 1, Inode: 20, Links: 1, Size: 9, Mode: 0777}, Target: "usr/lib64"}}, Parents: parents, Directories: map[string][]string{"/": {"etc", "lib64", "usr"}, "/etc": {"ld.so.cache"}, "/usr": {"bin", "lib64"}, "/usr/bin": {"rpm"}, "/usr/lib64": {"ld-linux-x86-64.so.2"}}, Absent: map[string]bool{"/etc/ld.so.preload": true, "/usr/lib64/glibc-hwcaps": true}}
	startup := &nativeDebtRPMStartup{Schema: "syswarden-rpm-startup-census/v1", RuntimeSHA256: runtime, Files: map[string]nativeDebtRPMImage{"/usr/bin/rpm": files["/usr/bin/rpm"], "/etc/ld.so.cache": files["/etc/ld.so.cache"]}, Absent: map[string]bool{}, Parents: parents, Directories: map[string][]string{}}
	raw, err := json.Marshal(startup)
	if err != nil {
		t.Fatal(err)
	}
	startup.SHA256 = nativeDebtDigest(raw)
	loader.SHA256, err = nativeDebtRPMLoaderContractDigest(loader)
	if err != nil {
		t.Fatal(err)
	}
	guard := &nativeDebtRPMGuard{Loader: loader, LoaderSHA256: loader.SHA256, Schema: "syswarden-rpm-native-guard-contract/v2", Installer: nativeDebtRPMInstaller{Identity: nativeDebtRPMProcessIdentity{Device: 1, Inode: 10, Links: 1, Size: 4, Mode: 0100755}, SHA256: files["/usr/bin/rpm"].SHA256}, LockPath: "/usr/lib/sysimage/rpm/.rpm.lock", Lock: nativeDebtRPMIdentity{Device: 1, Inode: 50, Links: 1, Mode: 0644}, RuntimeSHA256: runtime, StartupSHA256: startup.SHA256, Startup: startup, Environment: []string{"LC_ALL=C", "LANG=C", "PATH=/usr/sbin:/usr/bin:/sbin:/bin"}, WorkingDirectory: "/"}
	observation := &nativeDebtRPMObservation{RuntimeSHA256: runtime}
	observation.Runtime, err = json.Marshal([]nativeDebtRPMImage{files["/etc/ld.so.cache"], files["/usr/lib64/ld-linux-x86-64.so.2"]})
	if err != nil {
		t.Fatal(err)
	}
	observation.RuntimeParents, err = json.Marshal(parents)
	if err != nil {
		t.Fatal(err)
	}
	return guard, observation
}

func TestNativeRPMDebtLoaderBindingRemainsReadOnly(t *testing.T) {
	for _, name := range []string{"v3-review", "missing-loader", "missing-digest", "guard-downgrade", "execution-downgrade", "missing-edge", "wrong-role", "wrong-cache", "wrong-runtime", "wrong-parent", "missing-alias", "changed-alias", "unknown-loader-field", "missing-observation", "changed-startup", "extra-object"} {
		t.Run(name, func(t *testing.T) {
			guard, observation := nativeDebtRPMLoaderFixture(t)
			contract := nativeDebtRPMContract{Schema: "syswarden-rpm-execution-contract/v3"}
			switch name {
			case "missing-loader":
				guard.Loader = nil
			case "guard-downgrade":
				guard.Schema = "syswarden-rpm-native-guard-contract/v1"
			case "execution-downgrade":
				contract.Schema = "syswarden-rpm-execution-contract/v2"
			case "missing-edge":
				guard.Loader.Edges = []nativeDebtRPMLoaderContractEdge{}
			case "wrong-role":
				guard.Loader.Edges[0].From = "/usr/lib64/ld-linux-x86-64.so.2"
			case "wrong-cache":
				image := guard.Loader.Files["/etc/ld.so.cache"]
				image.Identity.Inode++
				guard.Loader.Files[image.Path] = image
			case "wrong-runtime":
				observation.Runtime = json.RawMessage(`[]`)
			case "wrong-parent":
				id := guard.Loader.Parents["/usr"]
				id.Inode++
				guard.Loader.Parents["/usr"] = id
			case "missing-alias":
				delete(guard.Loader.Aliases, "/lib64")
			case "changed-alias":
				alias := guard.Loader.Aliases["/lib64"]
				alias.Target = "usr/lib32"
				guard.Loader.Aliases["/lib64"] = alias
			case "missing-observation":
				observation = nil
			case "changed-startup":
				image := guard.Startup.Files["/usr/bin/rpm"]
				image.Identity.Inode++
				guard.Startup.Files[image.Path] = image
			case "extra-object":
				guard.Loader.Objects["/usr/lib64/unrelated.so"] = nativeDebtRPMELFInputs{Needed: []string{}, SONAME: "unrelated.so"}
			}
			if guard.Loader != nil {
				var err error
				guard.Loader.SHA256, err = nativeDebtRPMLoaderContractDigest(guard.Loader)
				if err != nil {
					t.Fatal(err)
				}
				guard.LoaderSHA256 = guard.Loader.SHA256
			}
			guard.Startup.SHA256 = ""
			startupRaw, startupErr := json.Marshal(guard.Startup)
			if startupErr != nil {
				t.Fatal(startupErr)
			}
			guard.Startup.SHA256 = nativeDebtDigest(startupRaw)
			guard.StartupSHA256 = guard.Startup.SHA256
			if name == "missing-digest" {
				guard.LoaderSHA256 = ""
			}
			raw, err := json.Marshal(guard)
			if err != nil {
				t.Fatal(err)
			}
			if name == "unknown-loader-field" {
				raw = []byte(strings.Replace(string(raw), `"loader":{`, `"loader":{"unexpected":true,`, 1))
			}
			contract.Guard = raw
			err = verifyNativeDebtRPMGuard(contract, strings.Repeat("a", 64), observation)
			if (name == "v3-review") != (err == nil) {
				t.Fatal(name, err)
			}
		})
	}
}

func TestNativeRPMDebtLoaderReviewStillRefusesArmedDirectory(t *testing.T) {
	for _, name := range []string{"review", "armed", "fabricated-closure"} {
		t.Run(name, func(t *testing.T) {
			root, old := nativeDebtRPMFixture(t)
			raw, err := os.ReadFile(filepath.Join(old, "execution-plan.json")) // #nosec G304 -- Reads the exact plan created by the private fixture immediately above.
			if err != nil {
				t.Fatal(err)
			}
			var plan nativeDebtExecution
			if err := nativeDebtJSON(raw, &plan); err != nil {
				t.Fatal(err)
			}
			var contract nativeDebtRPMContract
			if err := json.Unmarshal(plan.RPMContract, &contract); err != nil {
				t.Fatal(err)
			}
			var observation nativeDebtRPMObservation
			if err := json.Unmarshal(contract.Review, &observation); err != nil {
				t.Fatal(err)
			}
			guard, inputs := nativeDebtRPMLoaderFixture(t)
			observation.Runtime, observation.RuntimeParents = inputs.Runtime, inputs.RuntimeParents
			observation.ProofSHA256 = ""
			raw, err = json.Marshal(observation)
			if err != nil {
				t.Fatal(err)
			}
			observation.ProofSHA256 = nativeDebtDigest(raw)
			contract.Review, err = json.Marshal(observation)
			if err != nil {
				t.Fatal(err)
			}
			contract.Schema = "syswarden-rpm-execution-contract/v3"
			contract.Guard, err = json.Marshal(guard)
			if err != nil {
				t.Fatal(err)
			}
			plan.RPMContract, err = json.Marshal(contract)
			if err != nil {
				t.Fatal(err)
			}
			_, directory := nativeDebtExecutionFixture(t, root, plan, false, false)
			id := nativeDebtRPMIdentity{Inode: 1, Mode: 0700, UID: nativeDebtFixtureOwner(t, os.Getuid()), GID: nativeDebtFixtureOwner(t, os.Getgid())}
			receipt := nativeDebtRPMReviewCustody{"syswarden-rpm-review-custody/v1", strings.TrimPrefix(filepath.Base(directory), "execution-"), observation.ProofSHA256, id, id}
			raw, err = json.Marshal(receipt)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(directory, "rpm-review-custody.json"), append(raw, '\n'), 0600); err != nil {
				t.Fatal(err)
			}
			if name != "review" {
				file := "armed.json"
				if name == "fabricated-closure" {
					file = "terminal-closed.json"
				}
				if err := os.WriteFile(filepath.Join(directory, file), []byte("{}\n"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			err = verifyNativeUpdateDebtAt(t.Context(), root, nativeDebtFixtureOwner(t, os.Getuid()), nativeDebtFixtureOwner(t, os.Getgid()))
			if (name == "review") != (err == nil) {
				t.Fatal(name, err)
			}
		})
	}
}
