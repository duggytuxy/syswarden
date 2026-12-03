//go:build linux

package integration

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func testCompletionApprovedPlan(t *testing.T, review LegacyBashCompletionReview) ([]byte, string) {
	t.Helper()
	raw, err := json.Marshal(struct {
		Schema, Operation string
		LegacyCompletion  LegacyBashCompletionReview
	}{"syswarden-command-activation-plan-v2", "install", review})
	if err != nil {
		t.Fatal(err)
	}
	return raw, fmt.Sprintf("%x", sha256.Sum256(raw))
}

func TestReviewedLegacyCompletionRecoveryUsesOriginalPlanAndMovedGeneration(t *testing.T) {
	for _, state := range []string{"intent-durable", "move-durable", "withdrawn-durable", "existing-private", "unsealed-ticket", "repopulated", "replaced-private", "unverified-intent", "other-approval", "authority-refused", "replaced-parent", "native-enrolled", "older-native-enrollment", "older-native-barrier"} {
		t.Run(state, func(t *testing.T) {
			parent, _, uid, gid := newOwnedArtifactRemovalFixture(t)
			root, err := os.OpenRoot(parent)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := root.Close(); err != nil {
					t.Error(err)
				}
			})
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			const directory = legacyCompletionDirectoryName
			const canonical = directory + "/" + legacyCompletionName
			exact := []byte("historical completion fixture\n")
			want := exactContentExpectation("test completion", legacyCompletionName, exact, 0600)
			must(root.Mkdir(directory, 0700))
			must(root.WriteFile(canonical, exact, 0600))
			review, err := legacyBashCompletionAt(completionPaths{parent, parent + "/managed.d"}, uid, gid, want)
			must(err)
			raw, digest := testCompletionApprovedPlan(t, review)
			receipt, privateName := completionPrivateNames(digest)
			receipt, privateName = "managed.d/"+receipt, directory+"/"+privateName
			normal := defaultExactOwnedArtifactRemovalOptions()
			guard := func() error { return nil }
			barrier := func() error { return nil }
			enrolled := false
			held := func(resume bool) func() error {
				return func() error {
					return checkCompletionLifecycle(resume, guard, barrier, func() error {
						if enrolled {
							return errors.New("native removal has enrolled")
						}
						return nil
					})
				}
			}
			start := func(ops exactOwnedArtifactRemovalOptions) error {
				return runLegacyCompletionTransaction(completionPaths{parent, parent + "/managed.d"}, uid, gid, want, review, raw, digest, false, held(false), ops)
			}
			resume := func(hash string) error {
				return runLegacyCompletionTransaction(completionPaths{parent, parent + "/managed.d"}, uid, gid, want, LegacyBashCompletionReview{}, nil, hash, true, held(true), normal)
			}
			assertBytes := func(name string, expected []byte) {
				t.Helper()
				content, err := root.ReadFile(name)
				if err != nil || string(content) != string(expected) {
					t.Fatal("unrelated bytes changed", name, err)
				}
			}
			assertAbsent := func(name string) {
				t.Helper()
				if _, err := root.Lstat(name); !errors.Is(err, os.ErrNotExist) {
					t.Fatal("unresolved name", name, err)
				}
			}
			if state == "unsealed-ticket" {
				must(root.WriteFile(receipt, raw, 0600))
				if err := start(normal); err == nil {
					t.Fatal("preexisting intent authorized retirement")
				}
				if err := resume(digest); err == nil {
					t.Fatal("copied plan authorized recovery without original publication")
				}
				assertBytes(canonical, exact)
				assertBytes(receipt, raw)
				assertAbsent(privateName)
				return
			}
			if state == "native-enrolled" {
				enrolled = true
				if err := start(normal); err == nil {
					t.Fatal("new intent created after native removal enrollment")
				}
				assertBytes(canonical, exact)
				assertAbsent(privateName)
				assertAbsent(receipt)
				if err := resume(digest); err == nil {
					t.Fatal("recovery created authority without the original intent")
				}
				return
			}
			if state == "existing-private" {
				must(root.WriteFile(privateName, exact, 0600))
				if err := start(normal); err == nil {
					t.Fatal("initial run adopted an existing private file")
				}
				if err := resume(digest); err == nil {
					t.Fatal("private file authorized recovery without intent")
				}
				assertBytes(privateName, exact)
				assertBytes(canonical, exact)
				assertAbsent(receipt)
				return
			}
			cut := state
			switch state {
			case "repopulated", "replaced-private", "unverified-intent", "other-approval", "authority-refused", "replaced-parent", "older-native-enrollment", "older-native-barrier":
				cut = "move-durable"
			}
			interrupted := errors.New("synthetic interruption")
			ops := normal
			ops.faultPoint = func(point string) {
				if point == cut {
					panic(interrupted)
				}
			}
			func() {
				defer func() {
					if result := recover(); result != interrupted {
						t.Fatalf("missing interruption at %s: %v", cut, result)
					}
				}()
				t.Fatal("transaction completed before interruption", start(ops))
			}()
			assertBytes(receipt, raw)
			enrolled = state == "older-native-enrollment"
			switch state {
			case "older-native-barrier":
				enrolled = true
				barrier = func() error { return errors.New("original removal barrier is active") }
				if err := resume(digest); err == nil {
					t.Fatal("existing removal barrier allowed a completion recovery")
				}
				assertBytes(privateName, exact)
				assertBytes(receipt, raw)
			case "repopulated":
				must(root.WriteFile(canonical, []byte("administrator"), 0600))
				if err := resume(digest); err == nil {
					t.Fatal("repopulated public slot did not require a decision")
				}
				assertBytes(privateName, exact)
				assertBytes(canonical, []byte("administrator"))
			case "replaced-private":
				must(root.Rename(privateName, privateName+".preserved"))
				must(root.WriteFile(privateName, exact, 0600))
				if err := resume(digest); err == nil {
					t.Fatal("new private inode with identical data was adopted")
				}
				assertBytes(privateName, exact)
				assertAbsent(canonical)
			case "replaced-parent":
				must(root.Rename(directory, directory+".saved"))
				must(root.Mkdir(directory, 0700))
				if err := resume(digest); err == nil {
					t.Fatal("different Bash parent substituted for the original parent")
				}
				assertBytes(receipt, raw)
				assertBytes(directory+".saved/"+privateName[len(directory)+1:], exact)
			case "unverified-intent":
				must(root.WriteFile(receipt, []byte("{}"), 0600))
				if err := resume(digest); err == nil {
					t.Fatal("unverified intent authorized retirement")
				}
				assertBytes(privateName, exact)
			case "other-approval":
				if err := resume(fmt.Sprintf("%x", sha256.Sum256([]byte("other approval")))); err == nil {
					t.Fatal("other plan authorized private retirement")
				}
				assertBytes(privateName, exact)
			case "authority-refused":
				guard = func() error { return errors.New("authority changed") }
				if err := resume(digest); err == nil {
					t.Fatal("invalid approval authorized retirement")
				}
				assertBytes(privateName, exact)
			default:
				must(resume(digest))
				assertAbsent(privateName)
				assertAbsent(canonical)
				assertAbsent(receipt)
			}
		})
	}
}

func TestDeclaredCompletionReservationAcrossFirstActivation(t *testing.T) {
	parent, _, uid, gid := newOwnedArtifactRemovalFixture(t)
	root, err := os.OpenRoot(parent)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	const hooks = "etc/bash_completion.d"
	const state = "var/lib/syswarden"
	for _, dir := range []string{hooks, "var/lib/dpkg"} {
		must(root.MkdirAll(dir, 0700))
	}
	const declaration = divertedCompletion + "\n/etc/site-completion.distrib\n:\n"
	const admin = "complete -W 'red blue' unrelated-command\n"
	must(root.WriteFile("var/lib/dpkg/diversions", []byte(declaration), 0600))
	must(root.WriteFile(hooks+"/"+legacyCompletionName, []byte(admin), 0600))
	review, err := declaredCompletionAt(parent, uid, gid)
	must(err)
	if review.Disposition != "retain-operator" {
		t.Fatal("fixture lacks an independent administrator declaration")
	}
	paths := completionPaths{filepath.Join(parent, "etc"), filepath.Join(parent, state)}
	_, digest := testCompletionApprovedPlan(t, review)
	ticket, stage := completionPrivateNames(digest)
	check := func(r LegacyBashCompletionReview, wantOK bool) {
		t.Helper()
		if err := r.checkReservationAt(paths, digest, uid, gid); (err == nil) != wantOK {
			t.Fatalf("reservation for %s with expected success %v returned %v", r.Disposition, wantOK, err)
		}
	}
	check(review, true)
	check(LegacyBashCompletionReview{Disposition: "remove"}, false)
	if _, err := root.Lstat(state); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("read-only reservation changed the state directory: %v", err)
	}
	must(root.WriteFile(hooks+"/"+stage, []byte("occupied stage"), 0600))
	check(review, false)
	must(root.Remove(hooks + "/" + stage))
	must(root.Symlink("dpkg", state))
	check(review, false)
	must(root.Remove(state))
	must(root.WriteFile(state, []byte("unrelated state"), 0600))
	check(review, false)
	must(root.Remove(state))
	must(root.Mkdir(state, 0700))
	check(review, true)
	must(root.WriteFile(state+"/"+ticket, []byte("occupied intent"), 0600))
	check(review, false)
	if content, err := root.ReadFile(state + "/" + ticket); err != nil || string(content) != "occupied intent" {
		t.Fatal("reservation changed the occupied intent", err)
	}
	again, err := declaredCompletionAt(parent, uid, gid)
	if err != nil || again != review {
		t.Fatal("reservation changed the original administrator declaration", err)
	}
	missingParent := completionPaths{paths.hooks, filepath.Join(parent, "var", "missing", "syswarden")}
	if err := review.checkReservationAt(missingParent, digest, uid, gid); err == nil {
		t.Fatal("missing trusted parent authorized retention reservation")
	}
}
