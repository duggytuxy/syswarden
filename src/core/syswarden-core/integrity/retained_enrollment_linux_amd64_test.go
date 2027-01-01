package integrity

import (
	"context"
	"encoding/json"
	"slices"
	"strconv"
	"testing"
	"time"
)

func TestRetainedEnrollmentChecksBothGenerationsBeforeRotation(t *testing.T) {
	f := retainedReplacementUntil(t, 3, time.Minute)
	// This fixture rewrites one inode in place. Reconstruct the earlier
	// reference from the known original content and unchanged metadata.
	const original = "synthetic-content"
	f.policy.ApprovalFiles = f.referenceFiles(t)
	f.last.ApprovalFiles = slices.Clone(f.policy.ApprovalFiles)
	earlier := slices.Clone(f.policy.ApprovalFiles)
	earlier[0].SHA256 = fingerprint([]byte(original))
	earlier[0].Size = strconv.Itoa(len(original))
	f.first.ApprovalFiles = slices.Clone(earlier)
	f.review(t)
	if b, err := json.Marshal(f.first); err != nil || string(b) != "{}" {
		t.Fatal("serialized a private enrollment", err)
	}
	f.first.ApprovalFiles = []File{}
	f.refuse(t, ErrApproval)
	f.first.ApprovalFiles = f.last.ApprovalFiles
	f.refuse(t, ErrApproval)
	f.first.ApprovalFiles = slices.Clone(earlier)
	f.last.ApprovalFiles[0].Inode = "0"
	f.refuse(t, ErrApproval)
	f.last.ApprovalFiles = slices.Clone(f.policy.ApprovalFiles)

	plan := f.restartPlan()
	resolve := plan.Resolve
	plan.Resolve = func(ctx context.Context) (Head, Authority, error) {
		f.first.ApprovalFiles[0].Mode = "256"
		return resolve(ctx)
	}
	f.refuseRestart(t, plan, 2, ErrAudit)
	f.first.ApprovalFiles = earlier
	f.restartWithPlan(t, f.restartPlan())
}

func TestRetainedEnrollmentChecksEveryRestartPublication(t *testing.T) {
	f := committedTimeline(t)
	for i := range f.plan.Successors {
		f.plan.Successors[i].ApprovalFiles = slices.Clone(f.policy.ApprovalFiles)
	}
	if rows, err := f.read(); err != nil || len(rows) != 4 {
		t.Fatal("could not reopen independently enrolled publications", err)
	}
	last := f.plan.Successors[2].ApprovalFiles
	last[0].XAttrsSHA256 = fingerprint([]byte("disputed"))
	f.deny(t)
	last[0] = f.policy.ApprovalFiles[0]
	f.custody.Custody = afterCustody{f.custody.Custody, func() {
		last[0].UID = "invalid"
	}}
	f.deny(t)
}
