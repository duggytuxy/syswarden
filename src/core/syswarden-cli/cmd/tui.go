package cmd

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"syswarden-cli/config"
	"syswarden-cli/pkg/firewall"
	"syswarden-cli/pkg/platformpaths"
	"time"

	"github.com/rivo/tview"
	"github.com/spf13/cobra"
	"golang.org/x/term"
)

var tuiCmd = &cobra.Command{
	Use:   "tui",
	Short: "Launch the local SYSwarden terminal dashboard",
	RunE: func(cmd *cobra.Command, args []string) error {
		ctx, stop := alertSignalContext(cmd.Context())
		defer stop()
		for ctx.Err() == nil {
			source, err := launchDashboard(ctx)
			if err != nil || source == "" || ctx.Err() != nil {
				return err
			}
			if err := dashboardTransition(cmd, dashboardTerminal); err != nil {
				return err
			}
			back, err := runAlertsViewer(ctx, tview.NewApplication(), StreamKernelLogs, streamWAF, firewall.ObserveConfiguredFirewallStructure, source)
			if err != nil || !back || ctx.Err() != nil {
				return err
			}
			if err := dashboardTransition(cmd, dashboardTerminal); err != nil {
				return err
			}
			flushStdin()
		}
		return nil
	},
}

// Recheck barriers after either full-screen application exits. Never
// silently select the broader text output when a terminal is lost.
func dashboardTransition(cmd *cobra.Command, terminal func() bool) error {
	if cmd == nil || cmd.Context() == nil || terminal == nil || !terminal() {
		return errors.New("local dashboard terminal unavailable")
	}
	ctx := cmd.Context()
	owner, _ := ctx.Value(operationalConfigurationKey{}).(*operationalConfigurationExecution)
	if owner == nil || owner.command != cmd || owner.custody == nil {
		return errors.New("dashboard configuration custody unavailable")
	}
	// Revalidate the original TOML inventory, approval and held lock.
	// Reloading a new configuration could bypass the command's approval.
	if err := owner.custody.Revalidate(ctx); err != nil {
		return err
	}
	if err := enforceNativeUpdateDebt(cmd); err != nil {
		return err
	}
	if err := enforceRemovalState(cmd); err != nil {
		return err
	}
	if err := preflightWireGuardPolicyTransition(); err != nil {
		return err
	}
	if err := refusePendingFirewallTransactionHook(); err != nil {
		return err
	}
	if err := enforceValidatedConfiguration(cmd); err != nil {
		return err
	}
	if err := config.ReattestOperatorPolicySource(config.GlobalConfig); err != nil {
		return err
	}
	if err := owner.custody.Revalidate(ctx); err != nil {
		return err
	}
	if !terminal() {
		return errors.New("local dashboard terminal unavailable")
	}
	return ctx.Err()
}

func dashboardTerminal() bool {
	return term.IsTerminal(int(os.Stdin.Fd())) && term.IsTerminal(int(os.Stdout.Fd())) &&
		os.Getuid() == os.Geteuid() && os.Getgid() == os.Getegid()
}

func launchDashboard(ctx context.Context) (string, error) {
	child := platformpaths.TUICommand()
	child.Stdin, child.Stdout, child.Stderr = os.Stdin, os.Stdout, os.Stderr
	var read, write *os.File
	if dashboardTerminal() {
		var err error
		read, write, err = os.Pipe()
		if err != nil {
			return "", err
		}
		defer read.Close()
		child.ExtraFiles = []*os.File{write}
		child.Env = append(os.Environ(), "SYSWARDEN_TUI_NAVIGATION=alerts-v1")
	}
	err := runDashboardChild(ctx, child)
	if write != nil {
		_ = write.Close()
	}
	// Release mouse tracking and clear any trailing mouse input before
	// entering another terminal app, even after an abnormal child exit.
	fmt.Print("\033[?1000l\033[?1002l\033[?1003l\033[?1006l\033[?25h")
	time.Sleep(50 * time.Millisecond)
	flushStdin()
	if err != nil {
		return "", fmt.Errorf("TUI exited abnormally: %w", err)
	}
	if read == nil || ctx.Err() != nil {
		return "", nil
	}
	return dashboardSelection(read)
}

func runDashboardChild(ctx context.Context, child *exec.Cmd) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := child.Start(); err != nil {
		return err
	}
	stop := context.AfterFunc(ctx, func() { _ = child.Process.Signal(os.Interrupt) })
	defer stop()
	return child.Wait()
}

// Only one cleanly terminated, versioned choice can open the shared viewer.
// The pipe carries neither event fields nor arbitrary command arguments.
func dashboardSelection(read *os.File) (string, error) {
	if err := read.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		return "", err
	}
	// The longest choice with NEXT+ is 46 bytes. Read beyond it to reject extra
	// bytes even when another choice or a long suffix follows.
	body, err := io.ReadAll(io.LimitReader(read, 48))
	if err == nil {
		if len(body) == 0 {
			return "", nil
		}
		text, prefix := strings.CutPrefix(string(body), "syswarden.alerts.v1 ")
		choice, suffix := strings.CutSuffix(text, "\n")
		if _, _, valid := dashboardFilter(choice); prefix && suffix && valid {
			return choice, nil
		}
	}
	return "", errors.New("invalid local alert selection")
}

func init() { rootCmd.AddCommand(tuiCmd) }
