package config

import (
	"strings"
	"testing"

	"github.com/spf13/viper"
)

func TestCoreDeclaredPolicyRequiresExplicitTransport(t *testing.T) {
	for _, rules := range []string{"", validCoreOperatorPolicyModule, validCoreTransportOperatorPolicyModule} {
		t.Run("load", func(t *testing.T) {
			t.Cleanup(viper.Reset)
			root := writeConfigFixture(t, validMaster("schema_version = 1"), map[string]string{
				operatorPolicyModuleName: "[network]\npolicy_mode = \"declared\"\n" + rules,
			})
			_, err := LoadConfigDirectory(root)
			if rules == validCoreTransportOperatorPolicyModule {
				if err != nil || viper.GetString("network.policy_mode") != DeclaredPolicyMode {
					t.Fatalf("declared load: %v", err)
				}
			} else if err == nil || !strings.Contains(err.Error(), "explicit TCP or UDP") {
				t.Fatalf("missing transport: %v", err)
			}
		})
	}
}
