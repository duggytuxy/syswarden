//go:build linux

package system

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestInactiveAPKOperatorRefusesMissingObserverAndInvalidSelections(t *testing.T) {
	digest := strings.Repeat("a", 64)
	if _, _, err := inactiveAPKOperator(t.Context(), nil); err == nil {
		t.Fatal("missing observer accepted")
	}
	if err := PrepareInactiveAPKUpdate(t.Context(), "/private/bundle", "", nil); err == nil {
		t.Fatal("incomplete offline selection accepted")
	}
	if _, err := ReviewInactiveAPKUpdate(t.Context(), "bad", nil); err == nil {
		t.Fatal("invalid review accepted")
	}
	if err := ApplyInactiveAPKUpdate(t.Context(), "bad", nil); err == nil {
		t.Fatal("invalid execution accepted")
	}
	if _, err := RecoverInactiveAPKUpdate(t.Context(), digest, "bad", nil); err == nil {
		t.Fatal("invalid recovery accepted")
	}
	if err := PrepareInactiveAPKUpdate(context.Background(), "", "", nil); err == nil {
		t.Fatal("inactive preparation lacks an observer")
	}
}

func TestInactiveAPKExecutionReferenceCannotAdoptAnotherProposal(t *testing.T) {
	for _, mutation := range []string{"none", "bad-digest", "missing", "changed", "symlink"} {
		t.Run(mutation, func(t *testing.T) {
			f, _ := apkTerminalCompleteFixture(t)
			path := filepath.Join(f.review.Directory, "execution-plan.json")
			digest := f.review.PlanSHA256
			switch mutation {
			case "bad-digest":
				digest = "../plan"
			case "missing":
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
			case "changed":
				if err := os.WriteFile(path, []byte("{}\n"), 0600); err != nil {
					t.Fatal(err)
				}
			case "symlink":
				if err := os.Rename(path, path+".original"); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink("execution-plan.json.original", path); err != nil {
					t.Fatal(err)
				}
			}
			got, err := readAPKExecutionPreparation(f.services.root, digest)
			if mutation == "none" {
				if err != nil || got != f.preparation.PlanSHA256 {
					t.Fatal("exact preparation reference lost", err)
				}
			} else if err == nil {
				t.Fatal("unsafe execution proposal accepted")
			}
		})
	}
}

func TestInactiveAPKPreparationAdmitsOnlyExactInstalledAPKIdentity(t *testing.T) {
	for _, name := range []string{"syswarden", "syswarden-base", "foreign"} {
		for _, manager := range []string{"apk", "rpm", "dpkg-query", "unknown"} {
			for _, state := range []string{"installed", "unpacked"} {
				t.Run(name+"/"+manager+"/"+state, func(t *testing.T) {
					identity := nativeUpdateIdentity{name: name, manager: manager, state: state}
					u := &updater{nativeMode: nativeUpdateInactiveAPKPreparation, preflightNativeIdentity: func(context.Context) (nativeUpdateIdentity, error) { return identity, nil }}
					got, err := u.preflightStandardNativeIdentity(t.Context(), time.Second)
					accepted := validNativeProductPackageName(name) && manager == "apk" && state == "installed"
					if (err == nil) != accepted || accepted && got != identity {
						t.Fatal("incorrect preparation admission", got, err)
					}
					target, err := detectPackageTargetForMode("linux", "amd64", "v5.00.1", identity, testAllPackageFrontends, nativeUpdateInactiveAPKPreparation)
					if (err == nil) != accepted || accepted && (target.packageName != name || target.format != packageFormatAPK) {
						t.Fatal("incorrect preparation artifact", target, err)
					}
					if name == "syswarden-base" && identity.validate() == nil {
						t.Fatal("ordinary updater admission changed")
					}
					if identity.validateFor(nativeUpdateMode(255)) == nil {
						t.Fatal("unknown update mode accepted")
					}
				})
			}
		}
	}
}

func TestInactiveAPKPreparationNeverInstallsAfterUnexpectedPreparerSuccess(t *testing.T) {
	const version = "v5.00.1"
	for _, name := range []string{"syswarden", "syswarden-base"} {
		for _, offline := range []bool{false, true} {
			t.Run(name+"/offline="+map[bool]string{false: "false", true: "true"}[offline], func(t *testing.T) {
				fixture := newVersionedQualificationFixture(t, version)
				debName, err := packageFilename(version, packageFormatDEB, "amd64")
				if err != nil {
					t.Fatal(err)
				}
				filename, err := packageFilenameForName(version, packageFormatAPK, "amd64", name)
				if err != nil {
					t.Fatal(err)
				}
				if err := os.Rename(filepath.Join(fixture.bundle, debName), filepath.Join(fixture.bundle, filename)); err != nil {
					t.Fatal(err)
				}
				var network, installs atomic.Int32
				u, _, _ := qualificationTestUpdater(t, fixture, "v5.00.0", &network, &installs)
				u.nativeMode = nativeUpdateInactiveAPKPreparation
				u.currentVersion = "v5.00.0"
				u.metadataTimeout, u.packageTimeout = time.Second, time.Second
				u.preflightNativeIdentity = func(context.Context) (nativeUpdateIdentity, error) {
					return nativeUpdateIdentity{name: name, manager: "apk", state: "installed"}, nil
				}
				u.lookPath = testAllPackageFrontends
				prepared := 0
				u.prepareAPKTransition = func(_ context.Context, candidate authenticatedAPKCandidate) error {
					prepared++
					if candidate.target.packageName != name || candidate.target.filename != filename || candidate.version != version || candidate.offline != offline {
						t.Fatal("preparation selected another candidate")
					}
					return nil
				}
				u.installPackage = func(context.Context, packageTarget, string, func(context.Context) error) error {
					installs.Add(1)
					return nil
				}
				if !offline {
					manifest := testMarshalManifest(t, fixture.manifest)
					u.client = staticHTTPClient(func(request *http.Request) (*http.Response, error) {
						switch request.URL.Path {
						case "/latest":
							return testHTTPResponse(http.StatusOK, []byte(`{"tag_name":"`+version+`"}`)), nil
						case "/download/" + version + "/" + updateManifestAssetName:
							return testHTTPResponse(http.StatusOK, manifest), nil
						case "/download/" + version + "/" + updateManifestSignatureAssetName:
							return testHTTPResponse(http.StatusOK, testSignManifest(fixture.privateKey, manifest)), nil
						case "/download/" + version + "/" + filename:
							return testHTTPResponse(http.StatusOK, fixture.payload), nil
						default:
							return nil, errors.New("unexpected artifact request")
						}
					})
				}
				if offline {
					err = u.runQualificationBundle(t.Context(), fixture.bundle, version)
				} else {
					err = u.run(t.Context())
				}
				if err == nil || !strings.Contains(err.Error(), "preparation-only updater cannot execute") || prepared != 1 || installs.Load() != 0 || network.Load() != 0 {
					t.Fatal("preparation escaped execution refusal", err, prepared, installs.Load(), network.Load())
				}
			})
		}
	}
}
