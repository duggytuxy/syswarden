package config

import (
	"reflect"
	"strings"
	"testing"
)

func TestTrustedSyslogProducerPolicyRequiresExactExecutableAndUID(t *testing.T) {
	raw := "/usr/sbin/sshd=0 /usr/lib/openssh/sshd-session=0 /usr/bin/application=1001"
	got, err := ParseTrustedSyslogProducers(raw)
	if err != nil || !reflect.DeepEqual(got, map[string]uint32{"/usr/sbin/sshd": 0, "/usr/lib/openssh/sshd-session": 0, "/usr/bin/application": 1001}) {
		t.Fatalf("grants=%v err=%v", got, err)
	}
	for _, raw := range []string{" ", "/a=0 ", " /a=0", "/a=0  /b=1", "/a=0\t/b=1", "/a=0\n", "relative=0", "/=0", "/a/../b=0", "/a*=0", "/a?=0", "/a[0]=0", "/a\\b=0", "/a=65534", "/a=4294967295", "/a=4294967296", "/a=-1", "/a=+0", "/a=00", "/a=0=1", "/a=0 /a=1", strings.Repeat("x", 16385)} {
		if grants, err := ParseTrustedSyslogProducers(raw); err == nil || grants != nil {
			t.Errorf("accepted %q", raw)
		}
	}
	if grants, err := ParseTrustedSyslogProducers(""); err != nil || len(grants) != 0 {
		t.Fatal("implicit source trust", grants, err)
	}
}

func FuzzTrustedSyslogProducers(f *testing.F) {
	for _, raw := range []string{"", "/usr/sbin/sshd=0", "/a=65534", "/a=1 /b=2"} {
		f.Add(raw)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		grants, err := ParseTrustedSyslogProducers(raw)
		if err != nil {
			return
		}
		if len(grants) > 32 {
			t.Fatal("unbounded grants")
		}
		for executable, uid := range grants {
			if executable == "" || uid == 65534 || uid == ^uint32(0) {
				t.Fatal("invalid source")
			}
		}
	})
}
