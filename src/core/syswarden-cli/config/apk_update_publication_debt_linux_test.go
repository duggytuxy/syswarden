//go:build linux

package config

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func apkDebtTestRetainedOriginal(t *testing.T, path string, plan apkDebtExecutionPlan) {
	t.Helper()
	var proposal apkDebtOriginalPayload
	if err := nativeDebtJSON(append(bytes.Clone(plan.OriginalPayload), '\n'), &proposal); err != nil {
		t.Fatal(err)
	}
	saved := filepath.Join(path, "original-runtime")
	if err := os.Mkdir(saved, 0750); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(saved, "bin"), 0750); err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{saved, filepath.Join(saved, "bin")} {
		if err := os.Chmod(dir, 0750); err != nil { // #nosec G302 -- Exact positive or adversarial permission metadata is required inside the private test fixture; changing it would invalidate the scenario.
			t.Fatal(err)
		}
	}
	record := apkDebtOriginalRecord{Schema: "syswarden-apk-original-runtime/v1", ProposalSHA256: plan.OriginalPayloadSHA256, PayloadSHA256: proposal.PayloadSHA256}
	for _, entry := range proposal.Files {
		mode := os.FileMode(0750)
		if entry.Path == "signatures.json" {
			mode = 0640
		}
		file := filepath.Join(saved, entry.Path)
		raw := []byte("synthetic authenticated input")
		if nativeDebtDigest(raw) != entry.SHA256 {
			t.Fatal("retained original fixture differs from proposal")
		}
		if err := os.WriteFile(file, raw, mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(file, mode); err != nil {
			t.Fatal(err)
		}
		info, err := os.Lstat(file)
		if err != nil {
			t.Fatal(err)
		}
		identity, err := apkDebtIdentity(info)
		if err != nil {
			t.Fatal(err)
		}
		record.Files = append(record.Files, apkDebtOriginalEntry{entry.Path, identity, entry.SHA256})
	}
	info, err := os.Lstat(saved)
	if err != nil {
		t.Fatal(err)
	}
	record.Parent, err = apkDebtIdentity(info)
	if err != nil {
		t.Fatal(err)
	}
	apkDebtTestWrite(t, path, "original-runtime.json", apkDebtTestJSON(t, record))
}
func apkDebtTestPreExclusion(t *testing.T, retireDispatcher, retireHook, handoff bool) (string, string) {
	t.Helper()
	path, digest := apkDebtTestFixturePublication(t, true, true)
	raw, err := os.ReadFile(filepath.Join(path, "execution-plan.json")) // #nosec G304 -- This path is confined to the test-owned temporary fixture or its deliberate replacement; it is not supplied by a running service or an administrator.
	if err != nil {
		t.Fatal(err)
	}
	var plan apkDebtExecutionPlan
	if err := nativeDebtJSON(raw, &plan); err != nil {
		t.Fatal(err)
	}
	publicationRaw, err := os.ReadFile(filepath.Join(path, "native-gate-publication.json")) // #nosec G304 -- This path is confined to the test-owned temporary fixture or its deliberate replacement; it is not supplied by a running service or an administrator.
	if err != nil {
		t.Fatal(err)
	}
	var publication apkDebtGatePublicationIntent
	if err := nativeDebtJSON(publicationRaw, &publication); err != nil {
		t.Fatal(err)
	}
	retirements := map[string][]byte{}
	for _, suffix := range []string{"dispatcher", "gate"} {
		raw, err := os.ReadFile(filepath.Join(path, "terminal-retire-"+suffix+".json")) // #nosec G304 -- This path is confined to the test-owned temporary fixture or its deliberate replacement; it is not supplied by a running service or an administrator.
		if err != nil {
			t.Fatal(err)
		}
		retirements[suffix] = raw
	}
	keep := map[string]bool{}
	for _, name := range strings.Fields("candidate-helper execution-plan.json execution-approval.json native-gate-intent.json native-gate-publication.json original-runtime.json original-runtime") {
		keep[name] = true
	}
	if handoff {
		keep["native-handoff.json"] = true
	}
	entries, err := os.ReadDir(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if !keep[entry.Name()] {
			if err := os.Remove(filepath.Join(path, entry.Name())); err != nil {
				t.Fatal(err)
			}
		}
	}
	evidence := map[string]string{}
	for name := range keep {
		if name == "original-runtime" {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(path, name)) // #nosec G304 -- This path is confined to the test-owned temporary fixture or its deliberate replacement; it is not supplied by a running service or an administrator.
		if err != nil {
			t.Fatal(err)
		}
		evidence[name] = nativeDebtDigest(raw)
	}
	original, err := apkDebtOriginal(plan)
	if err != nil {
		t.Fatal(err)
	}
	reviewRaw := apkDebtTestJSON(t, apkDebtRestorationReview{apkDebtPublicationSchema, digest, plan.PreparationSHA256, apkDebtPreExclusionAction, original, evidence, apkDebtTestReviewIdentities(t, path, evidence)})
	apkDebtTestWrite(t, path, "pre-exclusion-approval.json", reviewRaw)
	closed := nativeDebtSourceRestoreClosed{Schema: apkDebtPublicationSchema, ExecutionSHA256: digest, Action: apkDebtPreExclusionAction, Records: map[string]string{}}
	for name, sum := range evidence {
		closed.Records[name] = sum
	}
	closed.Records["pre-exclusion-approval.json"] = nativeDebtDigest(reviewRaw)
	for _, gate := range []struct {
		suffix      string
		publication apkDebtGatePublication
		retire      bool
	}{{"dispatcher", publication.Dispatcher, retireDispatcher}, {"gate", publication.Hook, retireHook}} {
		name := "pre-exclusion-absent-" + gate.suffix + ".json"
		raw := apkDebtTestJSON(t, apkDebtAbsentGate{apkDebtPublicationSchema, nativeDebtDigest(publicationRaw), gate.publication.Name})
		if gate.retire {
			name = "pre-exclusion-retire-" + gate.suffix + ".json"
			raw = retirements[gate.suffix]
		}
		apkDebtTestWrite(t, path, name, raw)
		closed.Records[name] = nativeDebtDigest(raw)
	}
	apkDebtTestWrite(t, path, "pre-exclusion-closed.json", apkDebtTestJSON(t, closed))
	return path, digest
}
func TestAPKDebtPublicationPreExclusionOutcomesAndOptionalHandoff(t *testing.T) {
	for _, dispatcher := range []bool{false, true} {
		for _, hook := range []bool{false, true} {
			for _, handoff := range []bool{false, true} {
				name := "absent-dispatcher"
				if dispatcher {
					name = "retired-dispatcher"
				}
				if hook {
					name += "/retired-hook"
				} else {
					name += "/absent-hook"
				}
				if handoff {
					name += "/handoff"
				} else {
					name += "/no-handoff"
				}
				t.Run(name, func(t *testing.T) {
					path, digest := apkDebtTestPreExclusion(t, dispatcher, hook, handoff)
					if err := apkDebtTestVerify(t, path, digest); err != nil {
						t.Fatal(err)
					}
				})
			}
		}
	}
}
func TestAPKDebtPublicationCompletedAndHistoricalCompatibility(t *testing.T) {
	for _, publication := range []bool{false, true} {
		path, digest := apkDebtTestFixturePublication(t, true, publication)
		if err := apkDebtTestVerify(t, path, digest); err != nil {
			t.Fatalf("completed publication=%v: %v", publication, err)
		}
		for _, witness := range []bool{false, true} {
			path, digest := apkDebtTestRestorationPublication(t, witness, publication)
			if err := apkDebtTestVerify(t, path, digest); err != nil {
				t.Fatalf("restoration publication=%v witness=%v: %v", publication, witness, err)
			}
		}
	}
}
func TestAPKDebtPublicationRejectsUnknownPendingContradictoryAndAttempted(t *testing.T) {
	for _, name := range strings.Fields("native-started.json native-child.json source-fence-intent.json source-restored.json armed.json native-result.json unknown.json pre-exclusion-closed.json.pending pre-exclusion-closed.json.unresolved pre-exclusion-retire-dispatcher.json") {
		t.Run(name, func(t *testing.T) {
			path, digest := apkDebtTestPreExclusion(t, false, true, false)
			apkDebtTestWrite(t, path, name, []byte("{}\n"))
			if err := apkDebtTestVerify(t, path, digest); err == nil {
				t.Fatal("pending, contradictory, cross-phase or attempted evidence authorized startup")
			}
		})
	}
	for _, name := range []string{"pre-exclusion-approval.json", "pre-exclusion-absent-dispatcher.json", "pre-exclusion-retire-gate.json", "native-gate-publication.json", "candidate-helper"} {
		t.Run("missing/"+name, func(t *testing.T) {
			path, digest := apkDebtTestPreExclusion(t, false, true, true)
			if err := os.Remove(filepath.Join(path, name)); err != nil {
				t.Fatal(err)
			}
			if err := apkDebtTestVerify(t, path, digest); err == nil {
				t.Fatal("missing positive authority authorized startup")
			}
		})
	}
}
func TestAPKDebtPublicationRejectsRehashedSemanticChanges(t *testing.T) {
	for _, mutation := range []string{"publication-action", "approval", "helper", "coordinator", "parent", "anonymous", "birth", "absence", "review", "closure"} {
		t.Run(mutation, func(t *testing.T) {
			path, digest := apkDebtTestPreExclusion(t, false, true, true)
			name := "native-gate-publication.json"
			if mutation == "absence" {
				name = "pre-exclusion-absent-dispatcher.json"
			}
			if mutation == "review" {
				name = "pre-exclusion-approval.json"
			}
			if mutation == "closure" {
				name = "pre-exclusion-closed.json"
			}
			apkDebtTestPublicationRehash(t, path, name, func(object map[string]any) {
				switch mutation {
				case "publication-action":
					object["schema"] = "unknown/v1"
				case "approval":
					object["approval_sha256"] = strings.Repeat("f", 64)
				case "helper":
					object["helper"].(map[string]any)["sha256"] = strings.Repeat("f", 64)
				case "coordinator":
					object["coordinator"].(map[string]any)["pid"] = float64(1)
				case "parent":
					object["hook"].(map[string]any)["parent"].(map[string]any)["inode"] = float64(888)
				case "anonymous":
					object["dispatcher"].(map[string]any)["anonymous"].(map[string]any)["identity"].(map[string]any)["links"] = float64(1)
				case "birth":
					object["hook"].(map[string]any)["birth"].(map[string]any)["seconds"] = float64(0)
				case "absence":
					object["publication_sha256"] = strings.Repeat("f", 64)
				case "review":
					object["action"] = "unreviewed-action"
				case "closure":
					object["action"] = "native-completed"
				}
			})
			if err := apkDebtTestVerify(t, path, digest); err == nil {
				t.Fatal("rehashed publication semantic change authorized startup")
			}
		})
	}
}
func TestAPKDebtPublicationPinsRetainedOriginalSubtree(t *testing.T) {
	for _, mutation := range []string{"replace-file", "foreign-file", "replace-directory", "socket-as-file", "directory-as-file"} {
		t.Run(mutation, func(t *testing.T) {
			path, digest := apkDebtTestPreExclusion(t, false, false, false)
			saved := filepath.Join(path, "original-runtime")
			switch mutation {
			case "replace-file":
				target := filepath.Join(saved, "bin/syswarden-cli")
				raw, err := os.ReadFile(target) // #nosec G304 -- This path is confined to the test-owned temporary fixture or its deliberate replacement; it is not supplied by a running service or an administrator.
				if err != nil {
					t.Fatal(err)
				}
				replacement := filepath.Join(t.TempDir(), "replacement")
				if err := os.WriteFile(replacement, raw, 0750); err != nil { // #nosec G306 G703 -- Exact positive or adversarial permission metadata is required inside the private test fixture; changing it would invalidate the scenario. This path is confined to the test-owned temporary fixture or its deliberate replacement; it is not supplied by a running service or an administrator.
					t.Fatal(err)
				}
				if err := os.Rename(replacement, target); err != nil {
					t.Fatal(err)
				}
			case "foreign-file":
				apkDebtTestWrite(t, saved, "foreign", []byte("retained\n"))
			case "replace-directory":
				detached := filepath.Join(t.TempDir(), "detached")
				if err := os.Rename(saved, detached); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(saved, 0750); err != nil {
					t.Fatal(err)
				}
			case "socket-as-file":
				apkDebtTestWrite(t, path, "native-handoff.sock", []byte("{}\n"))
			case "directory-as-file":
				if err := os.Rename(saved, filepath.Join(t.TempDir(), "detached")); err != nil {
					t.Fatal(err)
				}
				apkDebtTestWrite(t, path, "original-runtime", []byte("{}\n"))
			}
			if err := apkDebtTestVerify(t, path, digest); err == nil {
				t.Fatal("changed retained payload or excluded type authorized startup")
			}
		})
	}
}

// Ensure the separately typed producer mirror keeps canonical review ordering.
func TestAPKDebtPublicationReviewCanonicalFields(t *testing.T) {
	value := apkDebtRestorationReview{Schema: apkDebtPublicationSchema, Action: apkDebtPreExclusionAction}
	raw := apkDebtTestJSON(t, value)
	var decoded apkDebtRestorationReview
	if err := nativeDebtJSON(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	var generic map[string]json.RawMessage
	if err := json.Unmarshal(raw, &generic); err != nil || len(generic) != 6 {
		t.Fatal("pre-exclusion review wire shape changed", err)
	}
}

// Decode modified nested values back into the exact typed wire record before
// rehashing every dependent reference. Canonical JSON is preserved, so refusal
// must come from the changed protocol semantics rather than key ordering.
func apkDebtTestPublicationRehash(t *testing.T, path, name string, change func(map[string]any)) {
	t.Helper()
	old, err := os.ReadFile(filepath.Join(path, name)) // #nosec G304 -- This path is confined to the test-owned temporary fixture or its deliberate replacement; it is not supplied by a running service or an administrator.
	if err != nil {
		t.Fatal(err)
	}
	var object map[string]any
	if err := json.Unmarshal(old, &object); err != nil {
		t.Fatal(err)
	}
	change(object)
	changed, err := json.Marshal(object)
	if err != nil {
		t.Fatal(err)
	}
	var value any
	switch name {
	case "native-gate-publication.json":
		value = &apkDebtGatePublicationIntent{}
	case "pre-exclusion-absent-dispatcher.json":
		value = &apkDebtAbsentGate{}
	case "pre-exclusion-approval.json":
		value = &apkDebtRestorationReview{}
	case "pre-exclusion-closed.json":
		value = &nativeDebtSourceRestoreClosed{}
	default:
		t.Fatal("unsupported typed publication mutation")
	}
	if err := json.Unmarshal(changed, value); err != nil {
		t.Fatal(err)
	}
	raw := apkDebtTestJSON(t, value)
	if bytes.Equal(old, raw) {
		t.Fatal("typed publication mutation did not change its record")
	}
	if err := nativeDebtJSON(raw, value); err != nil {
		t.Fatal("mutation lost canonical wire encoding", err)
	}
	apkDebtTestWrite(t, path, name, raw)
	queue := [][2]string{{nativeDebtDigest(old), nativeDebtDigest(raw)}}
	for len(queue) > 0 {
		pair := queue[0]
		queue = queue[1:]
		entries, err := os.ReadDir(path)
		if err != nil {
			t.Fatal(err)
		}
		for _, entry := range entries {
			if !entry.Type().IsRegular() {
				continue
			}
			old, err := os.ReadFile(filepath.Join(path, entry.Name())) // #nosec G304 -- This path is confined to the test-owned temporary fixture or its deliberate replacement; it is not supplied by a running service or an administrator.
			if err != nil {
				t.Fatal(err)
			}
			next := bytes.ReplaceAll(old, []byte(pair[0]), []byte(pair[1]))
			if !bytes.Equal(old, next) {
				apkDebtTestWrite(t, path, entry.Name(), next)
				queue = append(queue, [2]string{nativeDebtDigest(old), nativeDebtDigest(next)})
			}
		}
	}
	// Refresh the independently reviewed identities after controlled fixture
	// mutation, so these cases test typed semantics with all hashes rebound.
	reviewRaw, err := os.ReadFile(filepath.Join(path, "pre-exclusion-approval.json")) // #nosec G304 -- This path is confined to the test-owned temporary fixture or its deliberate replacement; it is not supplied by a running service or an administrator.
	if err != nil {
		t.Fatal(err)
	}
	var review apkDebtRestorationReview
	if err := nativeDebtJSON(reviewRaw, &review); err != nil {
		t.Fatal(err)
	}
	review.EvidenceIdentities = apkDebtTestReviewIdentities(t, path, review.Evidence)
	reviewRaw = apkDebtTestJSON(t, review)
	apkDebtTestWrite(t, path, "pre-exclusion-approval.json", reviewRaw)
	closedRaw, err := os.ReadFile(filepath.Join(path, "pre-exclusion-closed.json")) // #nosec G304 -- This path is confined to the test-owned temporary fixture or its deliberate replacement; it is not supplied by a running service or an administrator.
	if err != nil {
		t.Fatal(err)
	}
	var closed nativeDebtSourceRestoreClosed
	if err := nativeDebtJSON(closedRaw, &closed); err != nil {
		t.Fatal(err)
	}
	closed.Records["pre-exclusion-approval.json"] = nativeDebtDigest(reviewRaw)
	apkDebtTestWrite(t, path, "pre-exclusion-closed.json", apkDebtTestJSON(t, closed))

}

func apkDebtTestReviewIdentities(t *testing.T, path string, evidence map[string]string) map[string]nativeDebtFileIdentity {
	t.Helper()
	result := map[string]nativeDebtFileIdentity{}
	for name := range evidence {
		info, err := os.Lstat(filepath.Join(path, name))
		if err != nil {
			t.Fatal(err)
		}
		identity, err := apkDebtIdentity(info)
		if err != nil {
			t.Fatal(err)
		}
		result[name] = identity
	}
	for _, name := range []string{"original-runtime", "native-handoff.sock"} {
		info, err := os.Lstat(filepath.Join(path, name))
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		identity, err := apkDebtIdentity(info)
		if err != nil {
			t.Fatal(err)
		}
		result[name] = identity
	}
	return result
}
func TestAPKDebtPublicationRefusesSameBytesAfterSeparateReview(t *testing.T) {
	for _, name := range []string{"candidate-helper", "execution-plan.json", "native-gate-publication.json", "original-runtime.json"} {
		t.Run(name, func(t *testing.T) {
			path, digest := apkDebtTestPreExclusion(t, false, true, true)
			target := filepath.Join(path, name)
			raw, err := os.ReadFile(target) // #nosec G304 -- This path is confined to the test-owned temporary fixture or its deliberate replacement; it is not supplied by a running service or an administrator.
			if err != nil {
				t.Fatal(err)
			}
			mode := os.FileMode(0600)
			if name == "candidate-helper" {
				mode = 0700
			}
			replacement := filepath.Join(t.TempDir(), "replacement")
			if err := os.WriteFile(replacement, raw, mode); err != nil { // #nosec G703 -- This path is confined to the test-owned temporary fixture or its deliberate replacement; it is not supplied by a running service or an administrator.
				t.Fatal(err)
			}
			if err := os.Rename(replacement, target); err != nil {
				t.Fatal(err)
			}
			if err := apkDebtTestVerify(t, path, digest); err == nil {
				t.Fatal("same-byte replacement reused an earlier independent recovery approval")
			}
		})
	}
}

func TestAPKDebtPublicationRechecksOrdinaryNamesAfterFinalOriginalHash(t *testing.T) {
	path, digest := apkDebtTestPreExclusion(t, false, true, true)
	root, err := os.OpenRoot(path)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	calls := 0
	err = verifyAPKDebtExecutionUsing(root, digest, uint32(os.Geteuid()), uint32(os.Getegid()), func() { // #nosec G115 -- Linux UID/GID values originate from the kernel uint32 identity domain; the fixture preserves those exact identities.
		calls++
		if calls != 2 {
			return
		}
		target := filepath.Join(path, "execution-approval.json")
		raw, err := os.ReadFile(target) // #nosec G304 -- This path is confined to the test-owned temporary fixture or its deliberate replacement; it is not supplied by a running service or an administrator.
		if err != nil {
			t.Fatal(err)
		}
		replacement := filepath.Join(t.TempDir(), "replacement")
		if err := os.WriteFile(replacement, raw, 0600); err != nil { // #nosec G703 -- This path is confined to the test-owned temporary fixture or its deliberate replacement; it is not supplied by a running service or an administrator.
			t.Fatal(err)
		}
		if err := os.Rename(replacement, target); err != nil {
			t.Fatal(err)
		}
	})
	if calls != 2 {
		t.Fatalf("did not reach final retained subtree hashing: %d", calls)
	}
	if err == nil {
		t.Fatal("ordinary evidence replaced during final subtree hashing authorized startup")
	}
}
