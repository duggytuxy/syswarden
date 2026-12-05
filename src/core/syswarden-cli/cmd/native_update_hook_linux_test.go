//go:build linux

package cmd

import (
	"context"
	"errors"
	"github.com/spf13/cobra"
	"strings"
	"testing"
)

func TestInternalNativeUpdateHookDispatchIsStrictAndPropagatesRefusal(t *testing.T) {
	original := runInternalNativeUpdateHook
	defer func() { runInternalNativeUpdateHook = original }()
	for _, test := range []struct {
		name, digest, phase string
		cancel, valid       bool
	}{
		{"pre", strings.Repeat("a", 64), "pre-install", false, true},
		{"post", strings.Repeat("b", 64), "post-install", false, true},
		{"pre-remove", strings.Repeat("c", 64), "pre-remove", false, true},
		{"post-remove", strings.Repeat("d", 64), "post-remove", false, true},
		{"missing", "", "pre-install", false, false},
		{"uppercase", strings.Repeat("A", 64), "pre-install", false, false},
		{"path", "../../plan", "pre-install", false, false},
		{"activation", strings.Repeat("a", 64), "install", false, false},
		{"empty-phase", strings.Repeat("a", 64), "", false, false},
		{"cancel", strings.Repeat("a", 64), "pre-install", true, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			called := false
			refused := errors.New("no live authenticated coordinator")
			runInternalNativeUpdateHook = func(ctx context.Context, digest, phase string) error {
				called = true
				if digest != test.digest || phase != test.phase {
					t.Fatal("wrong dispatch")
				}
				return refused
			}
			command := &cobra.Command{}
			command.Flags().String("execution-plan", test.digest, "")
			command.Flags().String("phase", test.phase, "")
			ctx := t.Context()
			if test.cancel {
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			}
			command.SetContext(ctx)
			err := internalNativeUpdateHookCmd.RunE(command, nil)
			if err == nil || called != test.valid {
				t.Fatalf("unexpected authority: called=%v, err=%v", called, err)
			}
			if test.valid && !errors.Is(err, refused) {
				t.Fatal("lost coordinator refusal")
			}
		})
	}
	if !internalNativeUpdateHookCmd.Hidden {
		t.Fatal("internal command exposed as normal operator entry")
	}
	if err := internalNativeUpdateHookCmd.Args(internalNativeUpdateHookCmd, []string{"unexpected"}); err == nil {
		t.Fatal("accepted positional arguments")
	}
}
