//go:build linux

package integration

import (
	"os"
	"strings"
	"testing"
)

func TestOriginalProducerBridgeDoesNotPromoteAggregateInputs(t *testing.T) {
	for _, grants := range []string{"", "/usr/sbin/sshd=0"} {
		rendered, _, err := renderOriginalProducerBridge("", false, "", grants)
		if err != nil {
			t.Fatal(err)
		}
		for _, forbidden := range []string{`input(type="imfile"`, `name="programname"`, `name="syslogtag"`, `parse_json`, `load="imuxsock"`, `load="imjournal"`} {
			if strings.Contains(rendered, forbidden) {
				t.Fatal("unowned source or configuration", forbidden)
			}
		}
		if strings.Contains(rendered, originalSyslogTemplates) != (grants != "") {
			t.Fatal("implicit syslog enrollment")
		}
		if grants != "" {
			for _, required := range []string{`$inputname == "imjournal"`, `$inputname == "imuxsock"`, `name="$!_EXE"`, `name="$!uid"`, `dateFormat="unixtimestamp"`, `option.jsonf="on"`} {
				if !strings.Contains(rendered, required) {
					t.Fatal("missing trust boundary", required)
				}
			}
		}
	}
	if _, _, err := renderOriginalProducerBridge("", false, "", "/usr/*=0"); err == nil {
		t.Fatal("accepted executable wildcard")
	}
}

// Export the actual renderer output for a separate isolated native collector
// test. This is a test-only artifact operation, never product activation.
func TestOriginalProducerBridgeNativeExport(t *testing.T) {
	directory := os.Getenv("SYSWARDEN_ORIGINAL_SYSLOG_EXPORT")
	if directory == "" {
		t.Skip("explicit private native fixture export only")
	}
	root, err := os.OpenRoot(directory)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	info, err := root.Stat(".")
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0700 {
		t.Fatal("native fixture export directory must be private", err)
	}
	rendered, _, err := renderOriginalProducerBridge("", false, "", "/usr/sbin/sshd=0")
	if err != nil {
		t.Fatal(err)
	}
	file, err := root.OpenFile("original-bridge.conf", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := file.WriteString(rendered); err != nil {
		_ = file.Close()
		t.Fatal(err)
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
}
