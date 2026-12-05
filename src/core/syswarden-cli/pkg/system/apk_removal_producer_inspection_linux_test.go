//go:build linux && amd64

package system

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func apkProducerInspectionFixture(t *testing.T) (host, path, digest string) {
	t.Helper()
	store, receipt, source := apkArchivalProducerFixture(t)
	p, err := beginAPKRemovalArchivalProducer(t.Context(), store, receipt, source.recordRaw, source.manager)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.retainOriginal(t.Context(), source); err != nil {
		t.Fatal(err)
	}
	if err := p.recordPrepared(t.Context()); err != nil {
		t.Fatal(err)
	}
	host, path, digest = source.host, p.metadata.path, p.binding.CandidateSHA256
	if err := p.Close(); err != nil {
		t.Fatal(err)
	}
	if err := source.manager.Close(); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	return
}
func apkProducerInspectionReplace(t *testing.T, directory, name string, raw []byte) {
	t.Helper()
	if err := changeSystemTestRoot(directory, func(root *os.Root) error {
		if err := root.Remove(name); err != nil {
			return err
		}
		return root.WriteFile(name, raw, 0400)
	}); err != nil {
		t.Fatal(err)
	}
}
func TestAPKRemovalProducerInspectionRecordedPrefixes(t *testing.T) {
	for _, state := range []string{"producer-directory-only", "intent-only", "original-directory-only", "original-prefix", "original-retained", "prepared-recorded"} {
		t.Run(state, func(t *testing.T) {
			host, path, digest := apkProducerInspectionFixture(t)
			remove := func(name string) {
				t.Helper()
				if err := os.RemoveAll(filepath.Join(path, name)); err != nil {
					t.Fatal(err)
				}
			}
			if state != "prepared-recorded" {
				remove("prepared.json")
			}
			switch state {
			case "producer-directory-only":
				remove("intent.json")
				remove("original")
			case "intent-only":
				remove("original")
			case "original-directory-only", "original-prefix":
				entries, err := os.ReadDir(filepath.Join(path, "original"))
				if err != nil {
					t.Fatal(err)
				}
				for _, e := range entries {
					if state == "original-prefix" && (e.Name() == apkRemovalArchivalOnlyLeaf || e.Name() == "original.snapshot") {
						continue
					}
					remove(filepath.Join("original", e.Name()))
				}
			}
			before, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}
			r, err := inspectAPKRemovalArchivalProducerAt(t.Context(), host, digest)
			if err != nil {
				t.Fatal(err)
			}
			if r.State != state || r.CandidateSHA256 != digest || !r.RecoveryRequired || r.TailIndependentlyAuthenticated || r.OriginalReleaseAuthenticated || r.LiveCustody || r.ConsumerExclusion || r.ActionableJournal || r.RecoveryAuthorized || r.MutationAuthorized || r.HookAcknowledgmentAuthorized {
				t.Fatal("archive observation gained authority", r)
			}
			after, err := os.Stat(path)
			if err != nil || !os.SameFile(before, after) {
				t.Fatal("inspection replaced archival debt", err)
			}
			if old, err := inspectAPKRemovalManagerPreparationAt(t.Context(), host, digest); err == nil || old != nil {
				t.Fatal("old manager selector accepted producer", err)
			}
			if old, err := inspectAPKRemovalRecoveryAt(t.Context(), host, digest); err == nil || old != nil {
				t.Fatal("old original selector accepted producer", err)
			}
		})
	}
}
func TestAPKRemovalProducerInspectionRefusesMalformedSubstitutedAndPendingBytes(t *testing.T) {
	for _, kind := range []string{"unknown", "pending", "gap", "marker-removed", "intent-unknown-field", "intent-authority", "prefix-hash", "prepared-hash", "prepared-authority", "snapshot", "payload-gap", "payload-unknown", "symlink", "hardlink", "writable", "wrong-selector"} {
		t.Run(kind, func(t *testing.T) {
			host, path, digest := apkProducerInspectionFixture(t)
			target := "intent.json"
			raw, err := readSystemTestFileAt(path, target)
			if err != nil {
				t.Fatal(err)
			}
			switch kind {
			case "unknown", "pending":
				name := "unexpected"
				if kind == "pending" {
					name = ".prepared.json.pending"
				}
				err = os.WriteFile(filepath.Join(path, name), []byte("{}"), 0400)
			case "gap":
				err = os.Remove(filepath.Join(path, "original", apkRemovalHostLeaf))
			case "marker-removed":
				err = os.Remove(filepath.Join(path, "original", apkRemovalArchivalOnlyLeaf))
			case "intent-unknown-field":
				apkProducerInspectionReplace(t, path, target, bytes.Replace(raw, []byte(`"schema":`), []byte(`"unexpected":true,"schema":`), 1))
			case "intent-authority":
				apkProducerInspectionReplace(t, path, target, bytes.Replace(raw, []byte(`"consumer_exclusion":false`), []byte(`"consumer_exclusion":true`), 1))
			case "prefix-hash":
				var value apkRemovalArchivalProducerIntent
				if e := decodeAPKTransitionJSON(raw, &value); e != nil {
					t.Fatal(e)
				}
				value.ManagerReceipts.Leaves[2].SHA256 = strings.Repeat("f", 64)
				changed, e := apkExecutionJSON(value)
				if e != nil {
					t.Fatal(e)
				}
				apkProducerInspectionReplace(t, path, target, changed)
			case "prepared-hash", "prepared-authority":
				target = "prepared.json"
				raw, err = readSystemTestFileAt(path, target)
				if err != nil {
					t.Fatal(err)
				}
				var value apkRemovalArchivalProducerPrepared
				if e := decodeAPKTransitionJSON(raw, &value); e != nil {
					t.Fatal(e)
				}
				if kind == "prepared-hash" {
					value.OriginalLeaves[0].SHA256 = strings.Repeat("f", 64)
				} else {
					value.HookAcknowledgmentAuthorized = true
				}
				changed, e := apkExecutionJSON(value)
				if e != nil {
					t.Fatal(e)
				}
				apkProducerInspectionReplace(t, path, target, changed)
			case "snapshot":
				apkProducerInspectionReplace(t, path, "original/original.snapshot", []byte("foreign snapshot"))
			case "payload-gap":
				err = os.Remove(filepath.Join(path, "original", apkRemovalKeeperPayloadDirectory, "original-runtime.json"))
			case "payload-unknown":
				err = os.WriteFile(filepath.Join(path, "original", apkRemovalKeeperPayloadDirectory, "unexpected"), []byte("{}"), 0400)
			case "symlink":
				err = os.Remove(filepath.Join(path, target))
				if err == nil {
					err = os.Symlink(filepath.Join(path, "prepared.json"), filepath.Join(path, target))
				}
			case "hardlink":
				err = os.Link(filepath.Join(path, target), filepath.Join(t.TempDir(), "alias"))
			case "writable":
				err = chmodSystemTestPathAt(path, target, 0600)
			case "wrong-selector":
				digest = strings.Repeat("f", 64)
			}
			if err != nil {
				t.Fatal(err)
			}
			if r, err := inspectAPKRemovalArchivalProducerAt(t.Context(), host, digest); err == nil || r != nil {
				t.Fatal("unsafe archival bytes were accepted", kind, r, err)
			}
		})
	}
}
func TestAPKRemovalProducerInspectionRetainsDescriptorsAndUnrelatedDebt(t *testing.T) {
	for _, kind := range []string{"leaf-replacement", "directory-replacement", "new-entry", "canceled", "unrelated"} {
		t.Run(kind, func(t *testing.T) {
			host, path, digest := apkProducerInspectionFixture(t)
			sibling := filepath.Join(filepath.Dir(path), "producer-"+strings.Repeat("e", 64))
			if err := os.Mkdir(sibling, 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(sibling, "unknown"), []byte("private unrelated debt"), 0400); err != nil {
				t.Fatal(err)
			}
			before, err := readSystemTestFileAt(sibling, "unknown")
			if err != nil {
				t.Fatal(err)
			}
			if kind == "unrelated" {
				if _, err := inspectAPKRemovalArchivalProducerAt(t.Context(), host, digest); err != nil {
					t.Fatal(err)
				}
				after, e := readSystemTestFileAt(sibling, "unknown")
				if e != nil || !reflect.DeepEqual(before, after) {
					t.Fatal("unrelated debt changed", e)
				}
				return
			}
			store, err := openAPKRemovalStore(t.Context(), host, false)
			if err != nil {
				t.Fatal(err)
			}
			v := &apkProducerInspection{store: store}
			defer v.close()
			j, _, err := v.open(t.Context(), store.paths[3], store.directories[3], filepath.Base(path))
			if err != nil {
				t.Fatal(err)
			}
			raw, err := captureAPKRemovalProducerInspectionLeaf(t.Context(), j, "intent.json")
			if err != nil {
				t.Fatal(err)
			}
			ctx := t.Context()
			switch kind {
			case "leaf-replacement":
				apkProducerInspectionReplace(t, path, "intent.json", raw)
			case "directory-replacement":
				err = os.Rename(path, path+".retained")
				if err == nil {
					err = os.Mkdir(path, 0700)
				}
			case "new-entry":
				err = os.WriteFile(filepath.Join(path, ".intent.json.pending"), raw, 0400)
			case "canceled":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			}
			if err != nil {
				t.Fatal(err)
			}
			if err := v.check(ctx); err == nil {
				t.Fatal("changed retained observation survived", kind)
			}
		})
	}
}

func TestAPKRemovalProducerInspectionJoinsPayloadToOriginalParent(t *testing.T) {
	for _, kind := range []string{"unchanged", "original-parent-substitution", "payload-child-substitution", "wrong-mount"} {
		t.Run(kind, func(t *testing.T) {
			host, path, _ := apkProducerInspectionFixture(t)
			store, err := openAPKRemovalStore(t.Context(), host, false)
			if err != nil {
				t.Fatal(err)
			}
			v := &apkProducerInspection{store: store}
			defer v.close()
			meta, _, err := v.open(t.Context(), store.paths[3], store.directories[3], filepath.Base(path))
			if err != nil {
				t.Fatal(err)
			}
			original, _, err := v.open(t.Context(), meta.path, meta.directory, "original")
			if err != nil {
				t.Fatal(err)
			}
			raw, err := os.ReadFile(filepath.Join(original.path, "original.json"))
			if err != nil {
				t.Fatal(err)
			}
			if err := decodeAPKTransitionJSON(raw, &original.record); err != nil {
				t.Fatal(err)
			}
			join, err := retainAPKProducerInspectionPayloadJoin(t.Context(), original)
			if err != nil {
				t.Fatal(err)
			}
			v.payloadJoins = append(v.payloadJoins, join)
			execution := filepath.Join(original.path, apkRemovalKeeperPayloadDirectory)
			switch kind {
			case "original-parent-substitution":
				retained := original.path + ".retained"
				if err := os.Rename(original.path, retained); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(original.path, 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.Rename(filepath.Join(retained, apkRemovalKeeperPayloadDirectory), execution); err != nil {
					t.Fatal(err)
				}
			case "payload-child-substitution":
				retained := execution + ".retained"
				if err := os.Rename(execution, retained); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(execution, 0700); err != nil {
					t.Fatal(err)
				}
				for _, name := range []string{"original-runtime", "original-runtime.json"} {
					if err := os.Rename(filepath.Join(retained, name), filepath.Join(execution, name)); err != nil {
						t.Fatal(err)
					}
				}

				// Moving the saved directory changes its ctime. The unchanged
				// old receipt correctly refuses that move. Construct this
				// replacement tree's own unauthenticated receipt so that the
				// independent reader can succeed, without changing the original
				// candidate/proposal or the already retained parent-child join.
				receiptPath := filepath.Join(execution, "original-runtime.json")
				receiptRaw, err := readSystemTestFileAt(execution, "original-runtime.json")
				if err != nil {
					t.Fatal(err)
				}
				var receipt apkOriginalPayloadRecord
				if err := decodeAPKTransitionJSON(receiptRaw, &receipt); err != nil {
					t.Fatal(err)
				}
				current, err := os.Stat(filepath.Join(execution, "original-runtime"))
				if err != nil {
					t.Fatal(err)
				}
				identity, err := exactRemovalArtifactIdentity(current)
				if err != nil {
					t.Fatal(err)
				}
				receipt.Parent = apkOriginalIdentity(identity)
				replacement, err := apkExecutionJSON(receipt)
				if err != nil {
					t.Fatal(err)
				}
				info, err := os.Stat(receiptPath)
				if err != nil {
					t.Fatal(err)
				}
				if err := os.Remove(receiptPath); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(receiptPath, replacement, info.Mode().Perm()); err != nil {
					t.Fatal(err)
				}
			case "wrong-mount":
				join.mount++
			}
			// This independent read remains internally valid even after the two
			// namespace moves. It must not be enough to join the original observation.
			original.payload, err = reopenAPKOriginalPayloadAt(t.Context(), host, execution, original.record.OriginalPayload, original.record.OriginalPayloadSHA256)
			if err != nil {
				t.Fatal("control payload must remain independently valid", err)
			}
			err = join.check(t.Context())
			if (err == nil) != (kind == "unchanged") {
				t.Fatal("payload parent join outcome differs", kind, err)
			}
		})
	}
}
