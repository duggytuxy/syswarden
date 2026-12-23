//go:build linux

package system

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"testing/synctest"
	"time"
)

func apkReviewTestPreparation(t *testing.T) *apkExecutionTestFixture {
	t.Helper()
	candidate, services, _ := apkTransitionFixture(t)
	fixture := &apkExecutionTestFixture{candidate: candidate, services: services}
	err := prepareAPKTransition(t.Context(), candidate, services)
	if !errors.As(err, &fixture.preparation) {
		t.Fatal(err)
	}
	return fixture
}

func assertAPKReviewNoProposal(t *testing.T, fixture *apkExecutionTestFixture) {
	t.Helper()
	names, err := filepath.Glob(filepath.Join(fixture.services.root, "execution-*"))
	if err != nil || len(names) != 0 || fixture.calls != 0 {
		t.Fatal("refused review published execution or dispatched", names, err, fixture.calls)
	}
}

func TestAPKRetainedReviewAuthenticatesOnceAndKeepsFreshChecks(t *testing.T) {
	fixture := apkReviewTestPreparation(t)
	competitor := apkExecutionFactoryTestRoot(t, fixture.services.root)
	classifications, signatures, attestations, constructions := 0, 0, 0, 0
	originalActivation := fixture.services.activation
	fixture.services.activation = func(ctx context.Context, candidate authenticatedAPKCandidate) (apkTransitionActivation, error) {
		classifications++
		assertAPKExecutionFactoryLock(t, competitor, true)
		// A duplicate expensive classification would exhaust this exact context.
		// The fresh signature and live-state checks remain independent below.
		if classifications > 1 {
			<-ctx.Done()
			return nil, ctx.Err()
		}
		timer := time.NewTimer(10 * time.Millisecond)
		defer timer.Stop()
		select {
		case <-timer.C:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		return originalActivation(ctx, candidate)
	}
	fixture.services.verifyNative = func(ctx context.Context, _ authenticatedAPKCandidate) error {
		signatures++
		assertAPKExecutionFactoryLock(t, competitor, true)
		return ctx.Err()
	}
	originalAttest := fixture.candidate.attestInstalled
	fixture.candidate.attestInstalled = func(ctx context.Context, target packageTarget, uid int) (installedQualificationEvidence, error) {
		attestations++
		return originalAttest(ctx, target, uid)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	boundary := &apkExecutionFactoryTestBoundary{apkExecutionTestAuthority(), func() error {
		assertAPKExecutionFactoryLock(t, competitor, true)
		return nil
	}}
	factory := func(check context.Context, prepared *verifiedPreparedAPKTransition) (apkExecutionBoundary, error) {
		constructions++
		assertAPKExecutionFactoryLock(t, competitor, true)
		approval, err := readAPKTransitionBytes(prepared.directory, "approval.json", 1024)
		if err != nil || string(approval) != string(apkPreparationReviewBytes(prepared)) {
			t.Fatal("exact review absent at planning", err)
		}
		return boundary, check.Err()
	}
	review, err := reviewAPKTransitionExecution(ctx, fixture.preparation.PlanSHA256, fixture.candidate.keys, fixture.candidate.attestInstalled, fixture.services, factory)
	if err != nil || review == nil || classifications != 1 || signatures != 2 || attestations < 3 || constructions != 1 || boundary.launchers.commits != 0 || fixture.calls != 0 {
		t.Fatal("retained review lost fresh checks or repeated preparation", err, classifications, signatures, attestations, constructions)
	}
	assertAPKExecutionFactoryLock(t, competitor, false)
	for _, name := range []string{"execution-approval.json", "native-started.json", "completed.json"} {
		if _, err := os.Lstat(filepath.Join(review.Directory, name)); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("review gained execution authority", name, err)
		}
	}
}

func TestAPKRetainedReviewRejectsEvidenceDriftBeforeProposal(t *testing.T) {
	for _, change := range []string{"plan.json", "prepared.json", updateManifestAssetName, updateManifestSignatureAssetName, "host-snapshot.json", "native-effects.json", "approval.json", "candidate", "candidate-replacement", "plan-replacement", "foreign-member", "cancel", "host", "policy"} {
		t.Run(change, func(t *testing.T) {
			fixture := apkReviewTestPreparation(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			factory := func(_ context.Context, prepared *verifiedPreparedAPKTransition) (apkExecutionBoundary, error) {
				path := filepath.Join(prepared.path, change)
				switch change {
				case "cancel":
					cancel()
				case "host":
					path = filepath.Join(fixture.services.hostRoot, "etc/apk/world")
				case "policy":
					prepared.services.policy = func(context.Context) (apkTransitionPolicyBinding, error) { return apkTransitionPolicyBinding{}, nil }
				case "candidate":
					path = prepared.candidate.path
				case "candidate-replacement", "plan-replacement":
					path = prepared.candidate.path
					if change == "plan-replacement" {
						path = filepath.Join(prepared.path, "plan.json")
					}
					raw, err := os.ReadFile(path) // #nosec G304 -- This path is confined to the test-owned temporary fixture or its deliberate replacement; it is not supplied by a running service or an administrator.
					if err != nil {
						t.Fatal(err)
					}
					if err := os.Rename(path, path+".retained"); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(path, raw, 0600); err != nil { // #nosec G703 -- This path is confined to the test-owned temporary fixture or its deliberate replacement; it is not supplied by a running service or an administrator.
						t.Fatal(err)
					}
					// Keep membership exact so the named-inode check is the refusal.
					if err := os.Remove(path + ".retained"); err != nil {
						t.Fatal(err)
					}
				}
				if change != "cancel" && change != "policy" && !strings.HasSuffix(change, "-replacement") {
					if err := os.WriteFile(path, []byte("changed retained review evidence\n"), 0600); err != nil {
						t.Fatal(err)
					}
				}
				return apkExecutionTestAuthority(), nil
			}
			if _, err := reviewAPKTransitionExecution(ctx, fixture.preparation.PlanSHA256, fixture.candidate.keys, fixture.candidate.attestInstalled, fixture.services, factory); err == nil {
				t.Fatal("changed review succeeded")
			}
			assertAPKReviewNoProposal(t, fixture)
			assertAPKExecutionFactoryLock(t, apkExecutionFactoryTestRoot(t, fixture.services.root), false)
		})
	}
}

func TestAPKRetainedReviewRejectsChangedPriorApprovalAndFreshNativeFailure(t *testing.T) {
	for _, change := range []string{"prior-approval", "fresh-native", "deadline-in-native", "close-error"} {
		t.Run(change, func(t *testing.T) {
			fixture := apkReviewTestPreparation(t)
			sentinel := errors.New("inert fresh review failure")
			if change == "prior-approval" {
				if err := os.WriteFile(filepath.Join(fixture.preparation.Directory, "approval.json"), []byte("foreign approval\n"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			calls, factories := 0, 0
			waitedForDeadline := false
			fixture.services.verifyNative = func(check context.Context, _ authenticatedAPKCandidate) error {
				calls++
				if err := check.Err(); err != nil {
					return err
				}
				if calls == 2 && change == "fresh-native" {
					return sentinel
				}
				if calls == 2 && change == "deadline-in-native" {
					waitedForDeadline = true
					<-check.Done()
				}
				return check.Err()
			}
			boundary := apkExecutionTestAuthority()
			if change == "close-error" {
				boundary.closeErr = sentinel
			}
			factory := func(context.Context, *verifiedPreparedAPKTransition) (apkExecutionBoundary, error) {
				factories++
				return boundary, nil
			}
			review := func(ctx context.Context) error {
				_, err := reviewAPKTransitionExecution(ctx, fixture.preparation.PlanSHA256, fixture.candidate.keys, fixture.candidate.attestInstalled, fixture.services, factory)
				return err
			}
			var err error
			if change == "deadline-in-native" {
				// Only the second native check waits for expiry. Fixture I/O and
				// scheduling delays must not consume the caller's deadline.
				synctest.Test(t, func(t *testing.T) {
					ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
					defer cancel()
					err = review(ctx)
					if !errors.Is(ctx.Err(), context.DeadlineExceeded) {
						t.Fatal("caller deadline did not expire", ctx.Err())
					}
				})
			} else {
				err = review(t.Context())
			}
			if err == nil || change != "close-error" && factories != 0 || boundary.launchers.commits != 0 {
				t.Fatal("refusal or cleanup failure hidden", err, factories, boundary.launchers.commits)
			}
			if change == "prior-approval" && (calls != 1 || !strings.Contains(err.Error(), "APK retained review bytes changed")) {
				t.Fatal("prior approval missed its custody check", calls, err)
			}
			if change == "fresh-native" || change == "close-error" {
				if calls != 2 || !errors.Is(err, sentinel) {
					t.Fatal("failure identity lost", calls, err)
				}
			}
			if change == "deadline-in-native" && (!waitedForDeadline || calls != 2 || !errors.Is(err, context.DeadlineExceeded)) {
				t.Fatal("deadline missed intended fresh boundary", calls, err)
			}
			if change != "close-error" {
				assertAPKReviewNoProposal(t, fixture)
			}
			assertAPKExecutionFactoryLock(t, apkExecutionFactoryTestRoot(t, fixture.services.root), false)
		})
	}
}

func TestAPKReviewEvidenceRequiresFreshDigestAndFinalNamedIdentity(t *testing.T) {
	for _, change := range []string{"same-metadata-content", "closed-descriptor", "foreign-member", "same-bytes-replacement"} {
		t.Run(change, func(t *testing.T) {
			path := t.TempDir()
			if err := os.Chmod(path, 0700); err != nil {
				t.Fatal(err)
			} // #nosec G302 -- private fixture directory requires search permission.
			name := "source.apk"
			original := []byte("original source bytes\n")
			if err := os.WriteFile(filepath.Join(path, name), original, 0600); err != nil {
				t.Fatal(err)
			}
			directory, err := openExistingPinnedServiceDirectory(path)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := closeAPKExecutionDirectory(directory); err != nil {
					t.Error(err)
				}
			})
			proof := apkReviewDirectory{directory: directory, files: map[string]apkReviewFile{}}
			if err := proof.capture(t.Context(), name, apkTransitionDigest(original), int64(len(original)), nil); err != nil {
				t.Fatal(err)
			}
			entry := proof.files[name]
			closed := false
			t.Cleanup(func() {
				if !closed {
					if err := entry.file.Close(); err != nil {
						t.Error(err)
					}
				}
			})
			switch change {
			case "same-metadata-content":
				if err := os.WriteFile(filepath.Join(path, name), []byte("modified source bytes\n"), 0600); err != nil {
					t.Fatal(err)
				}
				// Model even a fresh metadata observation, retaining the authenticated digest.
				file, identity, err := openQualificationBundleFile(directory.root, name, int64(len(original)), os.Geteuid())
				if err != nil {
					t.Fatal(err)
				}
				if err := file.Close(); err != nil {
					t.Fatal(err)
				}
				entry.identity = identity
			case "closed-descriptor":
				if err := entry.file.Close(); err != nil {
					t.Fatal(err)
				}
				closed = true
			case "foreign-member":
				if err := os.WriteFile(filepath.Join(path, "foreign"), nil, 0600); err != nil {
					t.Fatal(err)
				}
				if proof.membership() == nil {
					t.Fatal("source membership drift accepted")
				}
				return
			case "same-bytes-replacement":
				if err := os.Remove(filepath.Join(path, name)); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(path, name), original, 0600); err != nil {
					t.Fatal(err)
				}
			}
			if proof.checkFile(t.Context(), name, entry) == nil {
				t.Fatal("source proof drift accepted")
			}
		})
	}
}

func TestAPKRetainedPreservationReviewClosesPublicationUnderPreparationLock(t *testing.T) {
	for _, active := range []bool{false, true} {
		for _, selected := range nativeProductPackageNames {
			name := "inactive/" + selected
			if active {
				name = "active/" + selected
			}
			t.Run(name, func(t *testing.T) {
				fixture, _, _, _ := apkTerminalReadyFixture(t, func(candidate *authenticatedAPKCandidate, services *apkTransitionServices) {
					if selected == baseNativePackageName {
						*candidate, *services, _ = apkTransitionFixtureForName(t, selected)
						services.root = filepath.Join(services.hostRoot, strings.TrimPrefix(apkTransitionRoot, "/"))
					}
					if active {
						apkActiveTestSource(t, services)
					} else {
						apkInactiveTestSource(t, services)
					}
				})
				var planning apkInactiveCustodyServices
				var lease **apkInactiveTestLease
				if active {
					planning, lease, _ = apkActiveCoordinatorFixtureServices(t, fixture)
				} else {
					planning, lease, _ = apkInactiveCoordinatorFixtureServices(t, fixture)
				}
				competitor := apkExecutionFactoryTestRoot(t, fixture.services.root)
				originalHold := planning.hold
				planning.hold = func(ctx context.Context, policy apkTransitionPolicyBinding) (apkInactiveLease, error) {
					retained, err := originalHold(ctx, policy)
					if err == nil {
						(*lease).afterClose = func() error { assertAPKExecutionFactoryLock(t, competitor, true); return nil }
					}
					return retained, err
				}
				review, err := reviewAPKPreservationTransitionExecution(t.Context(), fixture.preparation.PlanSHA256, fixture.candidate.keys, fixture.candidate.attestInstalled, fixture.services, planning, active)
				if err != nil || review == nil || review.PlanSHA256 != fixture.review.PlanSHA256 || review.RuntimeActivationPending != active || *lease == nil || (*lease).closes != 1 || fixture.calls != 0 {
					t.Fatal("review changed proposal or publication lifetime", err)
				}
				assertAPKExecutionFactoryLock(t, competitor, false)
				assertAPKExecutionState(t, fixture, "execution-approval", false)
			})
		}
	}
}

// Inject an already classified historical source to isolate the new reuse guard.
// The signed inert bundle and real installed-source negative observer are exercised here;
// this is not the unchanged historical archive classifier or native qualification.
func apkReviewTestHistoricalCustody(t *testing.T, prepared *verifiedPreparedAPKTransition) *apkReviewCustody {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte("signed inert historical source package\n")
	manifest := testUpdateManifest(t, "v4.10.4", payload)
	manifest.KeyID = "test-source-review-key"
	raw := testMarshalManifest(t, manifest)
	signature := testSignManifest(private, raw)
	prepared.candidate.keys[manifest.KeyID] = public
	target, err := historicalAPKSourceTarget(prepared.candidate.target.installer)
	if err != nil {
		t.Fatal(err)
	}
	artifact, err := manifest.artifactFor(target)
	if err != nil {
		t.Fatal(err)
	}
	path := historicalAPKSourcePath(prepared.directory)
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string][]byte{artifact.Filename: payload, updateManifestAssetName: raw, updateManifestSignatureAssetName: signature} {
		if err := os.WriteFile(filepath.Join(path, name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	bundle, err := openQualificationBundle(path, os.Geteuid())
	if err != nil {
		t.Fatal(err)
	}
	source := &apkHistoricalSourceAuthority{bundle: bundle, files: map[string]*os.File{}, identities: map[string]qualificationFileIdentity{}}
	prepared.candidate.historicalSource = source
	for _, name := range []string{artifact.Filename, updateManifestAssetName, updateManifestSignatureAssetName} {
		file, identity, err := openQualificationBundleFile(bundle, name, 1<<20, os.Geteuid())
		if err != nil {
			t.Fatal(err)
		}
		source.files[name], source.identities[name] = file, identity
	}
	host := t.TempDir()
	for _, directory := range []string{"lib/apk/db", "opt/syswarden/bin"} {
		if err := os.MkdirAll(filepath.Join(host, directory), 0700); err != nil {
			t.Fatal(err)
		}
	}
	cli := []byte("inert original historical CLI\n")
	cliPath := filepath.Join(host, qualificationPackageCLIPath)
	if err := os.WriteFile(cliPath, cli, 0750); err != nil {
		t.Fatal(err)
	} // #nosec G306 -- inert temporary executable fixture, never dispatched.
	if err := os.Chmod(cliPath, 0750); err != nil { // #nosec G302 -- establish exact private fixture metadata independently of umask
		t.Fatal(err)
	}
	strong := sha256.Sum256(cli)
	checksum := "Q1" + base64.StdEncoding.EncodeToString(strong[:20])
	database := "P:syswarden\nV:4.10.4\nA:x86_64\nC:" + apkRetentionFixtureChecksum + "\nf:S\nD:\nF:opt/syswarden/bin\nR:syswarden-cli\na:0:0:750\nZ:" + checksum + "\n\n"
	for name, data := range map[string][]byte{"installed": []byte(database), "scripts.tar": make([]byte, 1024)} {
		if err := os.WriteFile(filepath.Join(host, "lib/apk/db", name), data, 0644); err != nil {
			t.Fatal(err)
		} // #nosec G306 -- inert native database fixture with exact required0644 mode.
		if err := os.Chmod(filepath.Join(host, "lib/apk/db", name), 0644); err != nil { // #nosec G302 -- establish exact private fixture metadata independently of umask
			t.Fatal(err)
		}
	}
	dependencies, err := apkExecutionJSON([]string{})
	if err != nil {
		t.Fatal(err)
	}
	record := nativeUpdateArtifactRecord{Version: "v4.10.4", Artifact: artifact, ManifestSHA256: apkTransitionDigest(raw), SignatureSHA256: apkTransitionDigest(signature), Archive: nativeUpdateArchive{DependenciesSHA256: apkTransitionDigest(dependencies), Members: []nativeUpdateMember{
		{Path: "opt/syswarden/bin", Kind: "directory", Mode: 0755},
		{Path: qualificationPackageCLIPath, Kind: "file", Mode: 0750, Size: int64(len(cli)), SHA256: apkTransitionDigest(cli)},
	}}}
	source.host = host
	root, err := os.OpenRoot(host)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := root.Close(); err != nil {
			t.Error(err)
		}
	})
	installed, _, err := apkLauncherReadFile(t.Context(), root, qualificationPackageCLIPath, int64(len(cli)), syscall.S_IFREG|0750, false)
	if err != nil {
		t.Fatal(err)
	}
	payloadEvidence, err := apkExecutionJSON([]apkLauncherPayloadFile{installed})
	if err != nil {
		t.Fatal(err)
	}
	source.record = apkHistoricalSourceRecord{Contract: apkHistoricalSourceContract, Source: record, APKChecksum: apkRetentionFixtureChecksum,
		RegistrationSHA256: apkTransitionDigest([]byte(strings.TrimRight(database, "\n"))), PayloadSHA256: apkTransitionDigest(payloadEvidence), ScriptsSHA256: apkTransitionDigest(make([]byte, 1024))}
	// SELinux can attach protected metadata to every local fixture file. Keep
	// that production refusal intact. The negative below must prove changed
	// source bytes are rejected before this separate extended-metadata boundary.
	if err := source.Revalidate(t.Context(), false); err != nil {
		t.Fatal(err)
	}
	prepared.plan.HistoricalSource = &source.record
	// Bind the synthetic classified source into exact canonical retained plan bytes.
	plan, err := apkExecutionJSON(prepared.plan)
	if err != nil {
		t.Fatal(err)
	}
	prepared.digest = apkTransitionDigest(plan)
	if err := os.WriteFile(filepath.Join(prepared.path, "plan.json"), plan, 0600); err != nil {
		t.Fatal(err)
	}
	marker := []byte("{\"schema\":\"" + prepared.plan.Schema + "\",\"state\":\"prepared-only\",\"plan_sha256\":\"" + prepared.digest + "\"}\n")
	if err := os.WriteFile(filepath.Join(prepared.path, "prepared.json"), marker, 0600); err != nil {
		t.Fatal(err)
	}
	custody, err := captureAPKReviewCustody(t.Context(), prepared)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := custody.Close(); err != nil {
			t.Error(err)
		}
	})
	if err := custody.revalidateBytes(t.Context()); err != nil {
		t.Fatal("clean historical retained bytes refused", err)
	}
	return custody
}

func TestAPKRetainedReviewHistoricalSourceRefusals(t *testing.T) {
	for _, change := range []string{"source-root", "source-leaf", "source-member", "fresh-source-native", "installed-source"} {
		t.Run(change, func(t *testing.T) {
			fixture := apkReviewTestPreparation(t)
			prepared, err := openVerifiedPreparedAPKTransition(t.Context(), fixture.preparation.PlanSHA256, fixture.candidate.keys, fixture.candidate.attestInstalled, fixture.services)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := prepared.Close(); err != nil {
					t.Error(err)
				}
			})
			custody := apkReviewTestHistoricalCustody(t, prepared)
			source := prepared.candidate.historicalSource
			path := custody.source.directory.file.Name()
			sentinel := errors.New("fresh historical native signature refused")
			sourceVerifications, nativeVerifications := 0, 0
			prepared.services.verifyNative = func(ctx context.Context, candidate authenticatedAPKCandidate) error {
				nativeVerifications++
				if candidate.version == "v4.10.4" {
					sourceVerifications++
					if change == "fresh-source-native" {
						return sentinel
					}
				}
				return ctx.Err()
			}
			switch change {
			case "source-root":
				if err := os.Rename(path, path+".retained"); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(path, 0700); err != nil {
					t.Fatal(err)
				}
				for name, file := range source.files {
					raw := make([]byte, source.identities[name].size)
					if _, err := file.ReadAt(raw, 0); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(filepath.Join(path, name), raw, 0600); err != nil {
						t.Fatal(err)
					}
				}
				// Move the original aside outside custody, leaving exact membership.
				if err := os.Rename(path+".retained", filepath.Join(t.TempDir(), "source")); err != nil {
					t.Fatal(err)
				}
			case "source-leaf":
				name := filepath.Join(path, source.record.Source.Artifact.Filename)
				raw, err := os.ReadFile(name) // #nosec G304 -- This path is confined to the test-owned temporary fixture or its deliberate replacement; it is not supplied by a running service or an administrator.
				if err != nil {
					t.Fatal(err)
				}
				if err := os.Remove(name); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(name, raw, 0600); err != nil { // #nosec G703 -- This path is confined to the test-owned temporary fixture or its deliberate replacement; it is not supplied by a running service or an administrator.
					t.Fatal(err)
				}
			case "source-member":
				if err := os.WriteFile(filepath.Join(path, "foreign"), nil, 0600); err != nil {
					t.Fatal(err)
				}
			case "installed-source":
				if err := os.WriteFile(filepath.Join(source.host, qualificationPackageCLIPath), []byte("changed historical CLI bytes\n"), 0750); err != nil {
					t.Fatal(err)
				} // #nosec G306 -- inert executable fixture, never dispatched.
			}
			err = custody.revalidateAuthority(t.Context())
			if err == nil {
				t.Fatal("changed historical source passed review")
			}
			if strings.HasPrefix(change, "source-") {
				want := "APK retained review membership changed"
				if change == "source-root" {
					want = "runtime retirement parent changed identity: " + path
				}
				if change == "source-leaf" {
					want = "qualification bundle file \"" + source.record.Source.Artifact.Filename + "\" changed while being consumed"
				}
				if nativeVerifications != 0 || !strings.Contains(err.Error(), want) {
					t.Fatal("source custody drift missed its intended boundary", err, nativeVerifications)
				}
			}
			if change == "fresh-source-native" && (!errors.Is(err, sentinel) || sourceVerifications != 1 || nativeVerifications != 2) {
				t.Fatal("fresh source verification was skipped", err, sourceVerifications)
			}
			if change == "installed-source" && (sourceVerifications != 1 || nativeVerifications != 2 || !strings.Contains(err.Error(), "historical APK immutable source bytes differ")) {
				t.Fatal("installed-source check was not reached", err)
			}
			assertAPKReviewNoProposal(t, fixture)
		})
	}
}

type apkReviewHashContext struct {
	context.Context
	calls  int
	during func()
}

func (ctx *apkReviewHashContext) Err() error {
	ctx.calls++
	if ctx.calls == 2 {
		ctx.during()
	}
	return ctx.Context.Err()
}

func TestAPKRetainedReviewRechecksParentAfterHashing(t *testing.T) {
	fixture := apkReviewTestPreparation(t)
	prepared, err := openVerifiedPreparedAPKTransition(t.Context(), fixture.preparation.PlanSHA256, fixture.candidate.keys, fixture.candidate.attestInstalled, fixture.services)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := prepared.Close(); err != nil {
			t.Error(err)
		}
	})
	custody, err := captureAPKReviewCustody(t.Context(), prepared)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := custody.Close(); err != nil {
			t.Error(err)
		}
	})
	ctx := &apkReviewHashContext{Context: t.Context(), during: func() {
		root := prepared.services.root
		if err := os.Rename(root, root+".retained"); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(root, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(filepath.Join(root+".retained", prepared.digest), prepared.path); err != nil {
			t.Fatal(err)
		}
	}}
	err = custody.revalidateBytes(ctx)
	if err == nil || ctx.calls < 3 || !strings.Contains(err.Error(), "runtime retirement parent changed identity: "+prepared.services.root) {
		t.Fatal("final digest sweep ignored replaced locked parent", ctx.calls, err)
	}
	assertAPKReviewNoProposal(t, fixture)
}
