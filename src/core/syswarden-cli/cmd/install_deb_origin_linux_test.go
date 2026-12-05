//go:build linux

package cmd

import (
	"strings"
	"testing"
)

func TestDEBInstallOriginIsAnExplicitNonrecursiveInstallRoute(t *testing.T) {
	parent, _, err := rootCmd.Find([]string{"install"})
	if err != nil || parent != installCmd {
		t.Fatal("ordinary install route changed", err)
	}
	leaf, _, err := rootCmd.Find([]string{"install", "native-deb"})
	if err != nil || leaf.Parent() != installCmd || leaf.Name() != "native-deb" || leaf.PersistentPreRunE == nil {
		t.Fatal("missing separate authenticated enrollment", err)
	}
	if leaf.Args(leaf, []string{"unexpected"}) == nil || leaf.ValidateRequiredFlags() == nil {
		t.Fatal("incomplete explicit enrollment accepted")
	}
	for _, name := range []string{"bundle", "version", "package"} {
		if leaf.Flags().Lookup(name) == nil {
			t.Fatal(name)
		}
	}
}

func TestDEBInstallOriginSuppliedFDIsOptionalAndNeverFallsBack(t *testing.T) {
	command := newDEBInstallOriginCommand()
	flag := command.Flags().Lookup("archive-fd")
	if flag == nil || flag.Changed || flag.DefValue != "-1" {
		t.Fatal("fresh installation should use its original bundle unless a descriptor is submitted")
	}
	for _, name := range []string{"bundle", "version", "package"} {
		if err := command.Flags().Set(name, "unused"); err != nil {
			t.Fatal(err)
		}
	}
	if err := command.ValidateRequiredFlags(); err != nil {
		t.Fatalf("the existing enrollment now requires an archive descriptor: %v", err)
	}
	if err := command.Flags().Set("archive-fd", "-1"); err != nil {
		t.Fatal(err)
	}
	if err := command.RunE(command, nil); err == nil || !strings.Contains(err.Error(), "inherited archive descriptor") {
		t.Fatalf("an explicit invalid descriptor fell back to bundle installation: %v", err)
	}
}
