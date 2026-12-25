package config

import (
	"strings"
	"testing"
)

func TestDeclaredReviewStopsConflictingReservations(t *testing.T) {
	preserveOperatorPolicyGlobals(t)
	policy := strings.Replace(validTransportOperatorPolicyModule, `"host"`, `"declared"`, 1)
	for _, tc := range []struct {
		name, extra string
		port        string
		conflict    bool
	}{
		{"ssh", "[core]\nssh_port = \"8443\"\n", "8443", true},
		{"honey", "[security]\nhoneyports = [\"8443\"]\n[security.l2]\nlan_mode = true\n", "8443", true},
		{"reserved", "", "62026", true}, {"retired", "", "62027", true},
		{"other transport", "[core]\nssh_port = \"51820\"\n", "8443", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := operatorPolicyFixture(t, tc.extra+strings.Replace(policy, "8443", tc.port, 1))
			before := GlobalConfig
			_, err := PreviewConfiguration(t.Context(), root)
			if GlobalConfig != before {
				t.Fatal("preview changed runtime")
			}
			for _, got := range []error{err, loadModularConfig(root)} {
				if tc.conflict && (got == nil || !strings.Contains(got.Error(), "reserved service")) || !tc.conflict && got != nil {
					t.Fatalf("reservation verdict: %v", got)
				}
			}
			if tc.conflict && GlobalConfig != before {
				t.Fatal("invalid configuration replaced active state")
			}
		})
	}
}
