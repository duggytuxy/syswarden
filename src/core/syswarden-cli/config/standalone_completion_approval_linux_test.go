//go:build linux

package config

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestStandaloneCompletionBarrierPreservesTheOriginalAppliedDecision(t *testing.T) {
	policy, store, request := activationApprovalFixture(t)
	plan, request := retentionFixture(t, policy, request)
	// A real plan can be much larger than an ext4 inline attribute budget.
	// Use independent hashes so compression cannot hide the size regression.
	for i := range 512 {
		plan.HostSummary = append(plan.HostSummary, activationDigest([]byte(strconv.Itoa(i))))
	}
	request = retentionRequest(t, plan, request)
	if len(request.LegacyCompletionPlan) < 32<<10 {
		t.Fatal("large approval fixture is incomplete")
	}
	b, err := os.CreateTemp(t.TempDir(), "original-barrier")
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	generation := APKHookFileGeneration{HandleSHA256: strings.Repeat("6", 64), BirthSeconds: 1}
	gen := func(*os.File) (APKHookFileGeneration, error) { return generation, nil }
	expected := *plan.LegacyCompletion
	observation := expected
	observe := func() (LegacyCompletionDecision, error) { return observation, nil }
	guard := func() error { return nil }
	run := func(issue bool) (*LegacyCompletionDecision, error) {
		return standaloneCompletionOnBarrierAt(t.Context(), store, policy.root, b, issue, observe, guard, gen)
	}
	if x, e := run(false); x != nil || e != nil {
		t.Fatal("ordinary barrier acquired retention", e)
	}
	a := approveActivationFixture(t, policy, store, request)
	if _, e := run(true); e == nil {
		t.Fatal("pending approval was archived as applied")
	}
	if err := a.MarkApplied(t.Context()); err != nil {
		t.Fatal(err)
	}
	observation.OwnershipSHA256 = observation.DirectorySHA256
	if _, e := run(true); e == nil {
		t.Fatal("different diversion was archived")
	}
	observation = expected
	guard = func() error { return errors.New("package registered") }
	if _, e := run(true); e == nil {
		t.Fatal("native-owned installation issued a standalone archive")
	}
	guard = func() error { return nil }
	if x, e := run(true); e != nil || x == nil || *x != expected {
		t.Fatal("archive original applied approval", e)
	}
	size, err := unix.Fgetxattr(int(b.Fd()), standaloneCompletionAttribute, nil)
	if err != nil {
		t.Fatal(err)
	}
	wire := make([]byte, size)
	if _, err = unix.Fgetxattr(int(b.Fd()), standaloneCompletionAttribute, wire); err != nil {
		t.Fatal(err)
	}
	t.Logf("Fixture archive occupied %d bytes on the original barrier", size)
	restored, err := readStandaloneCompletionWire(wire, generation, policy.root)
	if err != nil || restored.Decision != expected || size > 1024 {
		t.Fatal(err)
	}
	live, err := readActivationState(store)
	if err != nil {
		t.Fatal(err)
	}
	source, err := standaloneCompletionSource(live.directory, live.identity, live.appliedIdentity)
	if err != nil || restored.SourceSHA256 != source || restored.ApprovalSHA256 != activationDigest(live.raw) ||
		restored.ApplicationSHA256 != activationDigest(live.appliedRaw) || restored.PlanSHA256 != live.record.PlanSHA256 {
		t.Fatal("receipt lost the original authority", err)
	}
	removal, err := inspectActivationStateRemovalAt(store)
	if err != nil {
		t.Fatal(err)
	}
	// Model the documented durable cut after the retirement intent and the
	// first receipt unlink. Use the actual recovery API on this remaining state.
	intent, err := activationCanonical(removal.record)
	if err != nil {
		t.Fatal(err)
	}
	if err := removal.Close(); err != nil {
		t.Fatal(err)
	}
	parent := filepath.Dir(store.path)
	if err := replaceSecureConfigFile(parent, activationRetirementName, intent, nil, nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(store.path, activationApprovedName)); err != nil {
		t.Fatal(err)
	}
	if x, e := run(false); e != nil || x == nil || *x != expected {
		t.Fatal("could not resume the original partially retired approval", e)
	}
	removal, err = inspectActivationStateRemovalAt(store)
	if err != nil {
		t.Fatal(err)
	}
	if err := removal.Retire(); err != nil {
		t.Fatal(err)
	}
	if err := removal.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(store.path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("live approval was not retired", err)
	}
	if x, e := run(false); e != nil || x == nil || *x != expected {
		t.Fatal("retired original not recovered from barrier", e)
	}
	observation.GenerationSHA256 = observation.DirectorySHA256
	if _, e := run(false); e == nil {
		t.Fatal("different administrator file after interruption accepted")
	}
	observation = expected
	generation.BirthSeconds++
	if _, e := run(false); e == nil {
		t.Fatal("copied approval accepted on another barrier")
	}
	generation.BirthSeconds--
	guard = func() error { return errors.New("changed authority") }
	if _, e := run(false); e == nil {
		t.Fatal("lost standalone authority accepted")
	}
	guard = func() error { return nil }
	restored.ApprovalSHA256 = strings.Repeat("3", 64)
	bad, err := activationCanonical(restored)
	if err != nil {
		t.Fatal(err)
	}
	if err := unix.Fsetxattr(int(b.Fd()), standaloneCompletionAttribute, bad, unix.XATTR_REPLACE); err != nil {
		t.Fatal(err)
	}
	if _, e := run(false); e == nil {
		t.Fatal("different original applied receipt accepted")
	}
	if err := unix.Fremovexattr(int(b.Fd()), standaloneCompletionAttribute); err != nil {
		t.Fatal(err)
	}
	if x, e := run(true); x != nil || e != nil {
		t.Fatal("reconstructed original authority after both sources vanished", e)
	}
	if _, e := os.Stat(filepath.Join(store.path, activationAppliedName)); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("live application receipt recreated", e)
	}
}
