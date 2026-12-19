//go:build linux && amd64

package sshpolicy

import (
	"reflect"
	"strings"
	"testing"
)

func TestEffectivePrintedNames(t *testing.T) {
	const lower = "port 22\nport 2222\naddressfamily any\nkexalgorithms mlkem768x25519-sha256,curve25519-sha256\nx11forwarding no\nforcecommand /opt/LocalTool\n"
	const display = "Port 22\nPort 2222\nAddressFamily any\nKexAlgorithms mlkem768x25519-sha256,curve25519-sha256\nX11Forwarding no\nForceCommand /opt/LocalTool\n"
	a, err := parseEffective([]byte(lower))
	if err != nil {
		t.Fatal(err)
	}
	b, err := parseEffective([]byte(display))
	if err != nil || compareEffective(a, b, nil) != nil || !reflect.DeepEqual(b["port"], []string{"22", "2222"}) || b["forcecommand"][0] != "/opt/LocalTool" {
		t.Fatal("directive spelling changed effective values", err)
	}
	for _, bad := range []string{"Port 22\n", strings.TrimSuffix(display, "\n"), display + "port 80\n", display + "PORT 80\n",
		display + "KexAlgorithms other\n", display + "Host-Key value\n", display + "\u212aey private\n", lower + "UsePAM yes\n",
		strings.Replace(display, "AddressFamily any", "AddressFamily ", 1), strings.Replace(display, "KexAlgorithms", "KEXALGORITHMS", 1)} {
		if _, err := parseEffective([]byte(bad)); err == nil {
			t.Fatal("ambiguous parser output accepted")
		}
	}
	for _, change := range []string{strings.Replace(display, "LocalTool", "localtool", 1), strings.Replace(display, "Port 22\nPort 2222", "Port 2222\nPort 22", 1), strings.Replace(display, "mlkem768x25519-sha256,", "", 1)} {
		c, err := parseEffective([]byte(change))
		if err != nil || compareEffective(a, c, nil) == nil {
			t.Fatal("effective change lost in normalization", err)
		}
	}
	if !oracleHasSetting([]byte(display), "forcecommand /opt/LocalTool\n") || oracleHasSetting([]byte(display), "forcecommand /opt/localtool\n") || oracleHasSetting([]byte(display), "port 22\n") {
		t.Fatal("independent oracle changed values or multiplicity")
	}
}
