//go:build linux

package system

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestNativeHistoricalProcessInventoryCannotGrantExecution(t *testing.T) {
	host, cli, original, _ := historicalObservationFixture(t)
	owner, err := acquireHistoricalNativeExecutable(t.Context(), host, qualificationPackageCLIPath, original, func(nativeHistoricalExecutableIntent) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close()
	if err := validateResolvedFirewallExecutable(cli); err == nil {
		t.Fatal("ordinary executable validator admitted fenced CLI")
	}
	ordinary := historicalNativeProcessInventoryValidator(t.Context(), validateResolvedFirewallExecutable)
	if err := ordinary(cli); err == nil {
		t.Fatal("inventory without live source capability admitted fence")
	}
	ctx := withHistoricalNativeObservation(t.Context(), owner)
	inspect := historicalNativeProcessInventoryValidator(ctx, validateResolvedFirewallExecutable)
	if err := inspect(cli); err != nil {
		t.Fatal("exact held source was not inspectable", err)
	}
	tui := filepath.Join(filepath.Dir(cli), "syswarden-tui")
	if err := os.Chmod(tui, 0640); err != nil { // #nosec G302 -- Exact positive or adversarial permission metadata is required inside the private test fixture; changing it would invalidate the scenario.
		t.Fatal(err)
	}
	if err := inspect(tui); err == nil {
		t.Fatal("source capability relaxed another executable")
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if err := historicalNativeProcessInventoryValidator(cancelled, validateResolvedFirewallExecutable)(cli); !errors.Is(err, context.Canceled) {
		t.Fatal("cancelled inventory capability survived", err)
	}
	raw, err := os.ReadFile(cli) // #nosec G304 -- This path is confined to the test-owned temporary fixture or its deliberate replacement; it is not supplied by a running service or an administrator.
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(cli, cli+".saved"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cli, raw, 0640); err != nil { // #nosec G306 G703 -- Exact positive or adversarial permission metadata is required inside the private test fixture; changing it would invalidate the scenario. This path is confined to the test-owned temporary fixture or its deliberate replacement; it is not supplied by a running service or an administrator.
		t.Fatal(err)
	}
	if err := inspect(cli); err == nil {
		t.Fatal("inventory adopted a late source inode replacement")
	}
	if err := validateResolvedFirewallExecutable(cli + ".saved"); err == nil {
		t.Fatal("process inventory changed ordinary execution authority")
	}
}
