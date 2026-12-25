package config

import (
	"strings"
	"testing"

	"github.com/spf13/viper"
)

func TestCoreDeclaredReservationParity(t *testing.T) {
	for _, tc := range []struct {
		name, module string
		port         string
		conflict     bool
	}{
		{"ssh", "[core]\nssh_port = \"8443\"\n", "8443", true},
		{"honey", "[security]\nhoneyports = [\"8443\"]\n[security.l2]\nlan_mode = true\n", "8443", true},
		{"reserved", "", "62026", true}, {"retired", "", "62027", true},
		{"other transport", "[core]\nssh_port = \"51820\"\n", "8443", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Cleanup(viper.Reset)
			root := writeConfigFixture(t, validMaster("schema_version = 1"), map[string]string{
				operatorPolicyModuleName: tc.module + "[network]\npolicy_mode = \"declared\"\n" + strings.Replace(validCoreTransportOperatorPolicyModule, "8443", tc.port, 1),
			})
			_, err := LoadConfigDirectory(root)
			if tc.conflict && (err == nil || !strings.Contains(err.Error(), "reserved service")) || !tc.conflict && err != nil {
				t.Fatalf("reservation verdict: %v", err)
			}
		})
	}
}
