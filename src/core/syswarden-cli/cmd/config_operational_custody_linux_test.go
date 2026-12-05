//go:build linux

package cmd

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/spf13/cobra"
	"golang.org/x/sys/unix"
)

// These command-lifetime fixtures use real local flocks. The config package's
// separate regression exercises the actual approved-use owner and namespace.
type operationalCustodyFixture struct {
	file   *os.File
	path   string
	info   os.FileInfo
	closed int
}

func newOperationalCustodyFixture(t *testing.T) *operationalCustodyFixture {
	t.Helper()
	directory := t.TempDir()
	name := filepath.Join(directory, "existing-policy-lock")
	if err := os.WriteFile(name, nil, 0600); err != nil {
		t.Fatal(err)
	}
	file, err := os.OpenInRoot(directory, "existing-policy-lock")
	if err != nil {
		t.Fatal(err)
	}
	info, err := file.Stat()
	if err != nil {
		t.Fatal(err)
	}
	if err := unix.Flock(int(file.Fd()), unix.LOCK_SH|unix.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	owner := &operationalCustodyFixture{file: file, path: name, info: info}
	t.Cleanup(func() {
		if owner.closed == 0 {
			_ = owner.Close()
		}
	})
	return owner
}

func (owner *operationalCustodyFixture) Revalidate(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if owner.closed != 0 {
		return os.ErrClosed
	}
	named, err := os.Lstat(owner.path)
	if err != nil || !os.SameFile(named, owner.info) || named.Mode() != owner.info.Mode() {
		return errors.Join(errors.New("original command lock namespace changed"), err)
	}
	return nil
}

func (owner *operationalCustodyFixture) Close() error {
	owner.closed++
	return owner.file.Close()
}

func (owner *operationalCustodyFixture) assertExclusive(t *testing.T, blocked bool) {
	t.Helper()
	other, err := os.Open(owner.path)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	err = unix.Flock(int(other.Fd()), unix.LOCK_EX|unix.LOCK_NB)
	if blocked && !errors.Is(err, unix.EWOULDBLOCK) || !blocked && err != nil {
		t.Fatal("unexpected competing exclusive acquisition", blocked, err)
	}
}

func TestOperationalCustodySpansCommandAndEveryReturn(t *testing.T) {
	for _, outcome := range []string{"success", "preparation-error", "command-error", "post-run-error", "cancel"} {
		t.Run(outcome, func(t *testing.T) {
			owner := newOperationalCustodyFixture(t)
			failure := errors.New("operational command failure")
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			root := &cobra.Command{Use: "custody-test", SilenceUsage: true, SilenceErrors: true}
			root.SetOut(io.Discard)
			root.SetErr(io.Discard)
			root.SetContext(ctx)
			consumed, ran, post := false, false, false
			command := &cobra.Command{Use: "operate"}
			root.PersistentPreRunE = func(cmd *cobra.Command, _ []string) error {
				if err := retainOperationalConfiguration(cmd, owner, func(context.Context) error {
					consumed = true
					owner.assertExclusive(t, true)
					return nil
				}); err != nil {
					return err
				}
				if outcome == "preparation-error" {
					return failure
				}
				return nil
			}
			command.RunE = func(*cobra.Command, []string) error {
				ran = true
				owner.assertExclusive(t, true)
				if outcome == "cancel" {
					cancel()
					// A canceled command still holds exclusion until it returns.
					owner.assertExclusive(t, true)
				}
				if outcome == "command-error" {
					return failure
				}
				return nil
			}
			command.PostRunE = func(*cobra.Command, []string) error {
				post = true
				owner.assertExclusive(t, true)
				if outcome == "post-run-error" {
					return failure
				}
				return nil
			}
			root.AddCommand(command)
			root.SetArgs([]string{"operate"})
			err := executeWithConfigurationCustody(root)
			if outcome == "success" && err != nil || outcome == "cancel" && !errors.Is(err, context.Canceled) || outcome != "success" && outcome != "cancel" && !errors.Is(err, failure) {
				t.Fatal("command outcome was lost", outcome, err)
			}
			if !consumed || ran != (outcome != "preparation-error") || post != (outcome != "preparation-error" && outcome != "command-error") || owner.closed != 1 {
				t.Fatal("command lifetime or closure differs", consumed, ran, post, owner.closed)
			}
			owner.assertExclusive(t, false)
			if err := closeConfigurationActivation(command, nil); err != nil || owner.closed != 1 {
				t.Fatal("repeated closure repeated release", err, owner.closed)
			}
		})
	}
}

func TestOperationalCustodyRefusesChangedNamespaceBeforeConsumptionCompletes(t *testing.T) {
	owner := newOperationalCustodyFixture(t)
	command := &cobra.Command{Use: "operate"}
	command.SetContext(t.Context())
	err := retainOperationalConfiguration(command, owner, func(context.Context) error {
		if err := os.Rename(owner.path, owner.path+".original"); err != nil {
			return err
		}
		return os.WriteFile(owner.path, []byte("administrator replacement\n"), 0600)
	})
	if err == nil || owner.closed != 1 {
		t.Fatal("changed namespace retained command authority", err, owner.closed)
	}
	if execution, _ := command.Context().Value(operationalConfigurationKey{}).(*operationalConfigurationExecution); execution != nil {
		t.Fatal("failed consumption published command custody")
	}
	raw, err := os.ReadFile(owner.path)
	if err != nil || string(raw) != "administrator replacement\n" {
		t.Fatal("refusal changed administrator replacement", err)
	}
}

func TestOperationalCustodyFailedConsumptionAndBorrowedContext(t *testing.T) {
	owner := newOperationalCustodyFixture(t)
	command := &cobra.Command{Use: "operate"}
	command.SetContext(t.Context())
	failure := errors.New("policy consumption failed")
	if err := retainOperationalConfiguration(command, owner, func(context.Context) error { return failure }); !errors.Is(err, failure) || owner.closed != 1 {
		t.Fatal("failed preparation retained custody or lost cause", err)
	}
	owner.assertExclusive(t, false)

	retained := newOperationalCustodyFixture(t)
	if err := retainOperationalConfiguration(command, retained, func(context.Context) error { return nil }); err != nil {
		t.Fatal(err)
	}
	nested := &cobra.Command{Use: "nested"}
	nested.SetContext(command.Context())
	if err := closeConfigurationActivation(nested, failure); !errors.Is(err, failure) || retained.closed != 0 {
		t.Fatal("borrowed context released another command's owner", err)
	}
	retained.assertExclusive(t, true)
	if err := closeConfigurationActivation(command, nil); err != nil || retained.closed != 1 {
		t.Fatal(err)
	}
}
