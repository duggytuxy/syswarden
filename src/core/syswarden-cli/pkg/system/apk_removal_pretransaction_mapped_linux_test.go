//go:build linux && amd64

package system

import (
	"bytes"
	"context"
	"os"
	"reflect"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestAPKRemovalMappedRuntimeRetainsDirectChildBoundary(t *testing.T) {
	for _, value := range []struct {
		name   string
		ctx    context.Context
		native apkNativeProcess
	}{
		{"nil-context", nil, apkNativeProcess{PID: os.Getpid() + 1, ParentPID: os.Getpid()}},
		{"outside-observer", t.Context(), apkNativeProcess{PID: os.Getpid() + 3, ParentPID: os.Getpid() + 2}},
		{"self", t.Context(), apkNativeProcess{PID: os.Getpid(), ParentPID: os.Getpid()}},
		{"absent", t.Context(), apkNativeProcess{PID: 1, ParentPID: os.Getpid()}},
	} {
		t.Run(value.name, func(t *testing.T) {
			observed, err := observeAPKRemovalMappedRuntime(value.ctx, value.native, nil)
			if err == nil || err.Error() != "APK mapped runtime requires the original child" || observed != (apkRemovalMappedRuntimeObservation{}) {
				t.Fatal("direct-child entry admitted a foreign caller or partial observation", observed, err)
			}
		})
	}
}

func TestAPKRemovalPreparationMappedRuntimeRequiresRetainedLineage(t *testing.T) {
	// Canonical signed component evidence is deliberately paired with counterfeit
	// role descriptors. Evidence bytes alone must never admit live mapped reads.
	// The positive four-role topology remains a separately guarded native case.
	host, record, snapshot, evidence, original := apkDormantServicesFixture(t, "syswarden-base")
	witness, record := apkDormantServicesCapture(t, host, record, evidence)
	inputs := apkRemovalProfileFixture()
	var err error
	record.Plan.RuntimeSHA256, err = apkRemovalRuntimeBindingsDigest(inputs)
	if err != nil {
		t.Fatal(err)
	}
	record.Keeper.ParentPID = os.Getpid()
	witness.PlanSHA256, err = apkRemovalBarrierPlanDigest(record.Plan)
	if err != nil {
		t.Fatal(err)
	}
	hostRaw, err := apkExecutionJSON(evidence)
	if err != nil {
		t.Fatal(err)
	}
	dormantRaw, err := apkExecutionJSON(witness)
	if err != nil {
		t.Fatal(err)
	}
	record.OriginalDormantServicesSHA256 = apkTransitionDigest(dormantRaw)
	recordRaw, err := apkExecutionJSON(record)
	if err != nil {
		t.Fatal(err)
	}
	if err := validateAPKRemovalKeeperJournalRecord(record); err != nil {
		t.Fatal("format/lineage control is not structurally valid", err)
	}
	regular, err := os.CreateTemp(t.TempDir(), "not-an-original-pidfd")
	if err != nil {
		t.Fatal(err)
	}
	defer regular.Close()
	fd, err := unix.PidfdOpen(os.Getpid(), 0)
	if err != nil {
		t.Fatal(err)
	}
	wrongProcess := os.NewFile(uintptr(fd), "actual-foreign-process")
	defer wrongProcess.Close()
	for _, kind := range []string{"regular-descriptors", "foreign-live-pidfd", "nil-owner", "nil-context", "cancelled", "closed", "failed", "missing-archive", "missing-roles", "closed-roles", "failed-roles", "missing-handle", "missing-snapshot", "changed-plan", "foreign-host", "foreign-observer", "changed-record", "wrong-runtime", "old-v4"} {
		t.Run(kind, func(t *testing.T) {
			var immutable apkRemovalKeeperJournalRecord
			if err := decodeAPKTransitionJSON(recordRaw, &immutable); err != nil {
				t.Fatal(err)
			}
			p := &apkRemovalDormantPreparation{host: host, archive: original.file, recordRaw: bytes.Clone(recordRaw), recordSHA256: apkTransitionDigest(recordRaw), hostRaw: bytes.Clone(hostRaw), dormantRaw: bytes.Clone(dormantRaw)}
			p.roles = &apkRemovalKeeperRecovery{host: host, plan: immutable.Plan, snapshot: snapshot, handles: []*os.File{regular, regular, regular, regular}}
			ctx, observedInputs := t.Context(), append([]apkRemovalRuntimeBinding(nil), inputs...)
			switch kind {
			case "foreign-live-pidfd":
				p.roles.handles[0] = wrongProcess
			case "nil-owner":
				p = nil
			case "nil-context":
				ctx = nil
			case "cancelled":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			case "closed":
				p.closed = true
			case "failed":
				p.failed = true
			case "missing-archive":
				p.archive = nil
			case "missing-roles":
				p.roles = nil
			case "closed-roles":
				p.roles.closed = true
			case "failed-roles":
				p.roles.failed = true
			case "missing-handle":
				p.roles.handles = p.roles.handles[:3]
			case "missing-snapshot":
				p.roles.snapshot = nil
			case "changed-plan":
				p.roles.plan.Warnings = append(p.roles.plan.Warnings, "unbound original plan")
			case "foreign-host":
				p.roles.host = "/other"
			case "foreign-observer":
				immutable.Keeper.ParentPID = os.Getpid() + 1
				p.recordRaw, err = apkExecutionJSON(immutable)
				if err != nil {
					t.Fatal(err)
				}
				p.recordSHA256 = apkTransitionDigest(p.recordRaw)
			case "changed-record":
				p.recordSHA256 = strings.Repeat("f", 64)
			case "wrong-runtime":
				observedInputs[0].File.Identity.Inode++
			case "old-v4":
				immutable.Schema = apkRemovalKeeperReleaseJournalSchema
				p.recordRaw, err = apkExecutionJSON(immutable)
				if err != nil {
					t.Fatal(err)
				}
				p.recordSHA256 = apkTransitionDigest(p.recordRaw)
			}
			err := p.observePretransactionInputs(ctx, observedInputs)
			if err == nil || p != nil && !p.failed {
				t.Fatal("unretained lineage admitted live mapped observation", kind, err)
			}
			if kind == "regular-descriptors" || kind == "foreign-live-pidfd" {
				if !strings.Contains(err.Error(), "original process handle target differs") {
					t.Fatal("control did not reach actual pidfd target refusal", err)
				}
			}
			if p != nil {
				if err := p.observePretransactionInputs(t.Context(), inputs); err == nil {
					t.Fatal("failed typed observation was reused")
				}
			}
			for _, file := range []*os.File{regular, wrongProcess, original.file, snapshot} {
				if _, err := unix.FcntlInt(file.Fd(), unix.F_GETFD, 0); err != nil {
					t.Fatal("read-only refusal closed a caller descriptor", err)
				}
			}
		})
	}
	after, err := captureAPKRemovalHostAttributes(t.Context(), host)
	if err != nil || !reflect.DeepEqual(after, evidence) {
		t.Fatal("read-only lineage refusals changed host evidence", err)
	}
}
