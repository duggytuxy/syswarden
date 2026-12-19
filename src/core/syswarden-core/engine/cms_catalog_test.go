package engine

import (
	"fmt"
	"net/netip"
	"testing"
)

func TestCMSDirectoryBoundaries(t *testing.T) {
	detector := newProductionTestEngine(t)
	for _, host := range []string{"192.0.2.41", "2001:db8::41"} {
		for _, site := range []string{"joomla", "magento"} {
			id := "cms-" + site
			for _, suffix := range []string{"", "/", "/index", "4/", "-5.1/", "_3/", "?page=2", "%2Findex"} {
				line := fmt.Sprintf("%s GET /guide/%s%s HTTP/1.1", host, site, suffix)
				got := detector.Scan(line)
				if got == nil || got.RuleID != id || got.Action != "ban" || got.Host != netip.MustParseAddr(host) || got.RiskCategory != "reconnaissance" {
					t.Fatalf("lost directory case %s %s", id, suffix)
				}
			}
			for _, suffix := range []string{"-guide", "_faq", "%2Dhelp", "community", "2manual"} {
				if got := detector.Scan(fmt.Sprintf("%s GET /guide/%s%s HTTP/1.1", host, site, suffix)); got != nil {
					t.Errorf("unrelated slug %s matched %s", suffix, got.RuleID)
				}
			}
			if got := detector.Scan(host + " GET /" + site + "-docs/" + site + "/ HTTP/1.1"); got == nil || got.RuleID != id {
				t.Fatal("benign prefix hid a later directory")
			}
		}
		for literal, id := range map[string]string{"/administrator/index.php": "cms-joomla", "Joomla!": "cms-joomla", "/downloader/index.php": "cms-magento"} {
			if got := detector.Scan(host + " " + literal); got == nil || got.RuleID != id || got.Action != "ban" {
				t.Fatal("lost alternate literal", id)
			}
		}
	}
}
