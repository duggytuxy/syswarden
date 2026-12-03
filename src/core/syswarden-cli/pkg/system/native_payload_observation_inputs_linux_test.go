//go:build linux

package system

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestNativeObservationInputsCopyMutableData(t *testing.T) {
	plan := nativeUpdatePairFixture()
	plan.SourceContract = nativeUpdateProtocol
	plan.Source.Archive.Scripts = []nativeUpdateScript{{Name: "postinst", Size: 1, SHA256: strings.Repeat("a", 64)}}
	plan.Source.Archive.contents = map[string][]byte{"original": []byte("source"), "nil": nil, "empty": {}}
	plan.Candidate.Archive.Scripts = []nativeUpdateScript{{Name: "postinst", Size: 2, SHA256: strings.Repeat("b", 64)}}
	plan.Candidate.Archive.contents = map[string][]byte{"candidate": []byte("candidate")}
	plan.RPMBuildIDs = &nativeUpdateBuildIDPlan{Directories: []nativeUpdateBuildIDDirectory{{Path: nativeUpdateBuildIDRoot}}}
	plan.historical = &nativeHistoricalExecutable{path: "original", original: nativeActivationRuntimeFile{SHA256: "source"}, fenced: nativeActivationRuntimeFile{SHA256: "fenced"}}
	view := nativeObservationInputsForUpdate(plan)
	want := nativeObservationInputsForUpdate(plan)
	plan.Mode, plan.SourceContract = "changed", "changed"
	plan.Source.Archive.Members[0].Path = "changed"
	plan.Source.Archive.Scripts[0].Name = "changed"
	plan.Source.Archive.contents["original"][0] = 'X'
	plan.Source.Archive.contents["new"] = []byte("new")
	plan.Candidate.Archive.Members[0].Path = "changed"
	plan.Candidate.Archive.Scripts[0].Name = "changed"
	plan.Candidate.Archive.contents["candidate"][0] = 'X'
	plan.RPMBuildIDs.Directories[0].Path = "changed"
	plan.historical.path = "changed"
	plan.historical.original.SHA256 = "changed"
	plan.historical.fenced.SHA256 = "changed"
	if !reflect.DeepEqual(view, want) {
		t.Fatal("observation inputs share mutable preparation data")
	}
	if nativeObservationInputsForUpdate(nil) != nil {
		t.Fatal("nil preparation acquired observation inputs")
	}
	empty := nativeObservationInputsForUpdate(&nativeUpdatePreparation{})
	if empty.Source.Archive.Members != nil || empty.Source.Archive.Scripts != nil || empty.Source.Archive.contents != nil || empty.RPMBuildIDs != nil || empty.historical != nil {
		t.Fatal("absent observation inputs were manufactured")
	}
	if view.Source.Archive.contents != nil || view.Candidate.Archive.contents != nil {
		t.Fatal("observation snapshot retained unused raw control bytes")
	}
}

func TestNativeObservationInputsBorrowHistoricalLifetime(t *testing.T) {
	for _, changed := range []string{"untouched", "closed-owner", "changed-path", "changed-bytes"} {
		t.Run(changed, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "source")
			if err := os.WriteFile(path, []byte("original"), 0600); err != nil {
				t.Fatal(err)
			}
			root, err := os.OpenRoot(dir)
			if err != nil {
				t.Fatal(err)
			}
			file, err := root.Open("source")
			if err != nil {
				if cleanupErr := root.Close(); cleanupErr != nil {
					t.Error("private fixture cleanup:", cleanupErr)
				}
				t.Fatal(err)
			}
			observed, err := historicalNativeFile(file)
			if err != nil {
				if cleanupErr := file.Close(); cleanupErr != nil {
					t.Error("private fixture cleanup:", cleanupErr)
				}
				if cleanupErr := root.Close(); cleanupErr != nil {
					t.Error("private fixture cleanup:", cleanupErr)
				}
				t.Fatal(err)
			}
			owner := &nativeHistoricalExecutable{root: root, file: file, path: "source", original: observed, fenced: observed}
			t.Cleanup(func() {
				if err := owner.Close(); err != nil {
					t.Error(err)
				}
			})
			view := nativeObservationInputsForUpdate(&nativeUpdatePreparation{historical: owner})
			if view.historical == owner || view.historical.file != file || view.historical.root != root {
				t.Fatal("historical data was aliased or descriptors were reacquired")
			}
			switch changed {
			case "closed-owner":
				if err := owner.Close(); err != nil {
					t.Fatal(err)
				}
			case "changed-path":
				if err := os.Rename(path, path+".old"); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte("original"), 0600); err != nil {
					t.Fatal(err)
				}
			case "changed-bytes":
				if err := os.WriteFile(path, []byte("modified"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			identity, err := normalizeNativeHistoricalPayload(view.historical, observed.Identity)
			if changed == "untouched" {
				if err != nil || identity != observed.Identity {
					t.Fatalf("live borrowed observation failed: %v", err)
				}
				if err := owner.Validate(false); err != nil {
					t.Fatalf("observation changed owner: %v", err)
				}
			} else if err == nil {
				t.Fatal("expired or changed borrowed evidence was accepted")
			}
		})
	}
}

func TestNativeObservationInputsRepairHasNoUpdateAuthority(t *testing.T) {
	for _, name := range []string{"syswarden", "syswarden-base"} {
		for _, mode := range []string{"active", "inactive"} {
			plan := nativeUpdatePairFixture()
			original := plan.Candidate
			original.Archive.contents = map[string][]byte{"postinst": []byte("authenticated raw script")}
			want := original
			want.Archive.contents = nil
			source := &nativeRepairSource{Schema: nativeRepairSourceV1, Mode: mode, PackageName: name, Format: packageFormatDEB, Origin: nativeRepairOrigin{Artifact: original}}
			view, err := nativeObservationInputsForRepair(source)
			if err != nil || view == nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(view.Source, want) || !reflect.DeepEqual(view.Candidate, want) || view.historical != nil || view.RPMBuildIDs != nil {
				t.Fatal("repair observation changed original or manufactured custody")
			}
			view.Source.Archive.Members[0].Path = "local-mutation"
			if view.Candidate.Archive.Members[0].Path != original.Archive.Members[0].Path {
				t.Fatal("repair sides alias each other or original")
			}
			plan.Source, plan.Candidate = original, original
			if validateNativeUpdatePair(plan) == nil {
				t.Fatal("read-only exact image weakened strict-newer update admission")
			}
		}
	}
	for _, invalid := range []string{"mode", "name", "format", "protocol"} {
		mode, name, format := "active", "syswarden-base", packageFormatDEB
		original := nativeUpdatePairFixture().Candidate
		switch invalid {
		case "mode":
			mode = "automatic"
		case "name":
			name = "foreign"
		case "format":
			format = packageFormatRPM
		case "protocol":
			original.Archive.descriptor.descriptor.NativePayloadProtocol = ""
		}
		source := &nativeRepairSource{Schema: nativeRepairSourceV1, Mode: mode, PackageName: name, Format: format, Origin: nativeRepairOrigin{Artifact: original}}
		if view, err := nativeObservationInputsForRepair(source); err == nil || view != nil {
			t.Fatalf("invalid repair observation accepted: %s", invalid)
		}
	}
}

func TestNativeObservationInputsPreserveEarlyRefusal(t *testing.T) {
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	for _, ctx := range []context.Context{nil, context.Background(), cancelled} {
		for _, plan := range []*nativeUpdatePreparation{nil, {}, {Format: "apk"}, {Format: packageFormatRPM, Mode: "active"}, {Format: packageFormatRPM, Mode: "inactive"}} {
			for _, after := range []bool{false, true} {
				unexpected := func(context.Context) (string, error) {
					t.Fatal("early refusal reached host protection")
					return "", errors.New("unexpected callback")
				}
				for _, nft := range []func(context.Context) (string, error){nil, unexpected} {
					want := "native update package format is unsupported"
					switch {
					case ctx == nil || plan == nil || nft == nil:
						want = "native update observation is incomplete"
					case ctx.Err() != nil:
						want = context.Canceled.Error()
					case plan.Format == packageFormatRPM:
						want = errNativeUpdateRPMUnavailable.Error()
					}
					old, oldErr := stableNativeUpdateObservation(ctx, plan, after, nft)
					current, currentErr := stableNativePayloadObservation(ctx, nativeObservationInputsForUpdate(plan), after, nft)
					if oldErr == nil || currentErr == nil || oldErr.Error() != want || currentErr.Error() != want || !reflect.DeepEqual(old, current) || !reflect.DeepEqual(current, nativeUpdateObservation{}) {
						t.Fatalf("early observation refusal changed: want=%q old=%v current=%v", want, oldErr, currentErr)
					}
					if want == context.Canceled.Error() && (!errors.Is(oldErr, context.Canceled) || !errors.Is(currentErr, context.Canceled)) {
						t.Fatal("early observation lost cancellation identity")
					}
				}
			}
		}
	}
}

func TestNativeObservationInputsPreserveDatabaseProofAndQueryOrder(t *testing.T) {
	for _, drift := range []string{"none", "source-version", "candidate-version", "trigger", "reason", "missing-proof"} {
		for _, after := range []bool{false, true} {
			t.Run(drift+map[bool]string{false: "-before", true: "-after"}[after], func(t *testing.T) {
				plan := nativeRPMConsumerInstalledFixture(t, after)
				switch drift {
				case "source-version":
					plan.Source.Version = "v5.00.2"
				case "candidate-version":
					plan.Candidate.Version = "v5.00.2"
				case "trigger":
					nativeRPMConsumerTriggerFixture(t, plan, "FILETRIGGER", "/opt/syswarden/")
				case "reason":
					plan.rpmState.Reasons = ""
					nativeRPMConsumerSeal(t, plan.rpmState)
				case "missing-proof":
					plan.rpmState = nil
				}
				view := nativeObservationInputsForUpdate(plan)
				read := func(context.Context, string, ...string) ([]byte, error) {
					t.Fatal("lossless input observer reached formatted native fallback")
					return nil, errors.New("unexpected query")
				}
				oldPackages, oldReasons, oldErr := observeNativeUpdateDatabaseWithReader(t.Context(), plan, after, read)
				packages, reasons, err := observeNativeUpdateDatabaseWithReaderInputs(t.Context(), view, after, read)
				if oldPackages != packages || oldReasons != reasons || (oldErr == nil) != (err == nil) {
					t.Fatalf("lossless observer conversion changed verdict: %v / %v", oldErr, err)
				}
				// Both authenticated role records remain bound on either observation side.
				// Changing either version invalidates its full native package association.
				if (drift != "none") != (err != nil) {
					t.Fatalf("wrong lossless drift outcome: %v", err)
				}
				if err == nil && (!validSHA256(packages) || !validSHA256(reasons)) {
					t.Fatal("positive database proof is incomplete")
				}
			})
		}
	}
}

// This performance regression is an ownership boundary: unrelated retained
// administrator paths must be rejected before copying package observation data.
func TestNativeObservationInputsUnrelatedUnitAvoidsClone(t *testing.T) {
	plan := nativeUpdatePairFixture()
	plan.Source.Archive.Scripts = []nativeUpdateScript{{Name: "postinst", Size: 1, SHA256: strings.Repeat("a", 64)}}
	plan.Candidate.Archive.Scripts = append([]nativeUpdateScript(nil), plan.Source.Archive.Scripts...)
	plan.Source.Archive.contents = map[string][]byte{"postinst": []byte("source raw script")}
	plan.Candidate.Archive.contents = map[string][]byte{"postinst": []byte("candidate raw script")}
	for _, test := range []struct{ unit, path string }{
		{"cron.service", "/etc/systemd/system/cron.service"},
		{"syswarden-core.service", "/etc/systemd/system/syswarden-core.service.d/99-administrator.conf"},
	} {
		t.Run(test.unit, func(t *testing.T) {
			allocations := testing.AllocsPerRun(20, func() {
				if nativeUpdateIdenticalUnitReplacement(plan, test.unit, test.path) {
					t.Fatal("unrelated unit path acquired package replacement authority")
				}
			})
			if allocations != 0 {
				t.Fatalf("unrelated unit path performed package snapshot allocation: %v", allocations)
			}
		})
	}
	if !nativeUpdateIdenticalUnitReplacement(plan, "syswarden-core.service", "/usr/lib/systemd/system/syswarden-core.service.d/10-syswarden-socket-ownership.conf") {
		t.Fatal("early unrelated-path refusal also rejected exact package replacement")
	}
}
