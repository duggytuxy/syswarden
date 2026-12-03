//go:build linux && amd64

package preparationdebt

import (
	"context"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestHeldCatalogInspectionBorrowsWithoutUnlockOrClose(t *testing.T) {
	host, _ := inspectionFixture(t)
	parent, err := os.OpenRoot(filepath.Join(host, "var/backups"))
	if err != nil {
		t.Fatal(err)
	}
	defer parent.Close()
	catalog, err := parent.OpenRoot(filepath.Base(CatalogRoot))
	if err != nil {
		t.Fatal(err)
	}
	defer catalog.Close()
	file, err := catalog.Open(".")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	if err := syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	directoryFixture(t, filepath.Join(host, ActiveRoot))
	got, err := inspectHeld(context.Background(), host, fixtureOwnerID(os.Geteuid()), fixtureOwnerID(os.Getegid()), parent, catalog, file)
	if err != nil || got.Entries != 1 || got.LastCommitSHA256 == "" || len(got.HeadRaw) == 0 {
		t.Fatal("Original descriptor inspection failed", err)
	}
	if _, err := file.Stat(); err != nil {
		t.Fatal("Inspection closed the borrowed descriptor", err)
	}
	if _, err := catalog.Stat("."); err != nil {
		t.Fatal("Inspection closed the borrowed root", err)
	}
	probe, err := catalog.Open(".")
	if err != nil {
		t.Fatal(err)
	}
	defer probe.Close()
	if err := syscall.Flock(int(probe.Fd()), syscall.LOCK_SH|syscall.LOCK_NB); err != syscall.EWOULDBLOCK {
		t.Fatal("Inspection released original exclusive custody", err)
	}
	if err := inspectFixture(host); err == nil {
		t.Fatal("Historical observation bypassed ordinary active debt refusal")
	}
	got.HeadRaw[0] ^= 1
	again, err := inspectHeld(context.Background(), host, fixtureOwnerID(os.Geteuid()), fixtureOwnerID(os.Getegid()), parent, catalog, file)
	if err != nil || again.HeadRaw[0] == got.HeadRaw[0] {
		t.Fatal("Caller mutation changed retained catalog bytes", err)
	}
}

func TestHeldCatalogInspectionRefusesForeignOrClosedDescriptors(t *testing.T) {
	host, _ := inspectionFixture(t)
	parent, err := os.OpenRoot(filepath.Join(host, "var/backups"))
	if err != nil {
		t.Fatal(err)
	}
	defer parent.Close()
	catalog, err := parent.OpenRoot(filepath.Base(CatalogRoot))
	if err != nil {
		t.Fatal(err)
	}
	defer catalog.Close()
	foreign, err := parent.Open(".")
	if err != nil {
		t.Fatal(err)
	}
	defer foreign.Close()
	if _, err := inspectHeld(context.Background(), host, fixtureOwnerID(os.Geteuid()), fixtureOwnerID(os.Getegid()), parent, catalog, foreign); err == nil {
		t.Fatal("Foreign directory became original catalog")
	}
	file, err := catalog.Open(".")
	if err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := inspectHeld(context.Background(), host, fixtureOwnerID(os.Geteuid()), fixtureOwnerID(os.Getegid()), parent, catalog, file); err == nil {
		t.Fatal("Closed descriptor was accepted")
	}
	if _, err := InspectHeldCatalog(nil, parent, catalog, foreign); err == nil { //nolint:staticcheck // SA1012: The missing caller context must be refused.
		t.Fatal("Nil context was accepted")
	}
}
