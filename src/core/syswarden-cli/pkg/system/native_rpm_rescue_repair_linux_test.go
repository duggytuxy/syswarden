//go:build linux

package system

import (
	"strings"
	"testing"
)

func TestRPMRescueRepairJournalAllowsOnlyBoundOrigin(t *testing.T) {
	a := &rpmRescueRepairAuthority{OriginExecution: strings.Repeat("a", 64), OriginPreparation: strings.Repeat("b", 64)}
	execution, preparation := "execution-"+a.OriginExecution, "preparation-"+a.OriginPreparation
	if !a.acceptsJournalNames([]string{preparation, execution}) || !(*rpmRescueRepairAuthority)(nil).acceptsJournalNames(nil) {
		t.Fatal("expected journal inventory refused")
	}
	for _, names := range [][]string{nil, {execution}, {preparation}, {execution, execution}, {execution, "preparation-" + a.OriginExecution}, {preparation, execution, "active-hook"}} {
		if a.acceptsJournalNames(names) {
			t.Fatalf("unexpected repair journal accepted: %v", names)
		}
	}
	if (*rpmRescueRepairAuthority)(nil).acceptsJournalNames([]string{execution, preparation}) {
		t.Fatal("upgrade accepted an earlier installation journal")
	}
}
