package config

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/viper"
)

func TestThreatListRuntimeKeepsPreviousPolicyOnRetiredOrAmbiguousSelection(t *testing.T) {
	t.Cleanup(viper.Reset)
	digest := strings.Repeat("b", 64)
	old := validMaster("schema_version = 1")
	root := writeConfigFixture(t, old, map[string]string{"99-user.toml": ""})
	override := filepath.Join(root, "modules", "99-user.toml")
	write := func(body string) {
		t.Helper()
		if err := os.WriteFile(override, []byte("[network.blocklists]\n"+body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	check := func(want string, retired bool) {
		t.Helper()
		before := viper.GetString("network.blocklists.list_choice")
		_, err := LoadConfigDirectory(root)
		got := viper.GetString("network.blocklists.list_choice")
		if (err == nil) != (want != "") || errors.Is(err, ErrRetiredCriticalList) != retired || want == "" && got != before || want != "" && got != want {
			t.Fatalf("want %q, retired=%v, before=%q, got %q, error=%v", want, retired, before, got, err)
		}
	}
	const pins = "custom_url_ipv6='https://fixture.invalid/v6'\n"
	write("list_choice='3'\n" + pins + "custom_hash_ipv6='" + digest + "'\n")
	check(ThreatListCustom, false)
	if viper.GetString("network.blocklists.custom_hash_ipv6") != digest {
		t.Fatal("lost custom pin")
	}
	write("list_choice='2'\n")
	check("", true)
	write("selector_version=2\nlist_choice='3'\n")
	check(ThreatListNone, false)
	if err := os.WriteFile(filepath.Join(root, "config.toml"), []byte(strings.Replace(old, "schema_version = 1", "schema_version = 2", 1)), 0600); err != nil {
		t.Fatal(err)
	}
	write("list_choice='3'\n" + pins + "custom_hash_ipv6='" + digest + "'\n")
	check("", false)
	write("selector_version=2\nlist_choice='2'\n" + pins + "custom_hash_ipv6='" + digest + "'\n")
	check(ThreatListCustom, false)
}
