package cmd

import (
	"github.com/spf13/cobra"
	"testing"
)

func TestErasedAPKBarrierAdmissionIsCommandAndDigestBound(t *testing.T) {
	for _, tc := range []struct {
		flags []string
		ok    bool
	}{
		{nil, true}, {[]string{"--approve", ""}, false}, {[]string{"--approve", "wrong"}, false},
		{[]string{"--approve", "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}, true},
	} {
		cmd := newErasedAPKBarrierCommand()
		if err := cmd.ParseFlags(tc.flags); err != nil {
			t.Fatal(err)
		}
		if exactErasedAPKBarrierCommand(cmd) {
			t.Fatal("unregistered command admitted")
		}
		func() {
			prior := erasedAPKBarrierCommand
			erasedAPKBarrierCommand = cmd
			defer func() { erasedAPKBarrierCommand = prior }()
			if got := exactErasedAPKBarrierCommand(cmd); got != tc.ok {
				t.Fatalf("admission %v for %v", got, tc.flags)
			}
			cmd.Flags().Bool("another-action", false, "test-only conflicting action")
			if err := cmd.Flags().Set("another-action", "true"); err != nil {
				t.Fatal(err)
			}
			if exactErasedAPKBarrierCommand(cmd) {
				t.Fatal("competing action admitted")
			}
			if exactErasedAPKBarrierCommand(&cobra.Command{}) {
				t.Fatal("another command admitted")
			}
		}()
	}
}
