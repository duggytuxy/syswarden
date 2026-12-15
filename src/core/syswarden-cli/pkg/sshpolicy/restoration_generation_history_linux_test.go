//go:build linux

package sshpolicy

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"
)

func TestSSHRestorationGenerationRejectsMalformedHistoricalExchange(t *testing.T) {
	parallelSSHFixture(t)
	for _, scenario := range []string{"issuance-json", "issuance-domain", "issuance-plan", "request-observation", "receipt-image", "receipt-payload", "terminal-history", "terminal-key"} {
		t.Run(scenario, func(t *testing.T) {
			occupied := "issuance"
			if strings.HasPrefix(scenario, "receipt-") {
				occupied = "receipt"
			}
			if strings.HasPrefix(scenario, "terminal-") {
				occupied = "terminal"
			}
			x, s, _ := restorationGenerationFixture(t, occupied)
			name := sshRestoredAccessIssuanceName
			if occupied == "receipt" {
				name = sshRestoredAccessEvidenceName
			}
			if occupied == "terminal" {
				name = sshRestorationAcceptedName
			}
			image, err := readSSHPrivateChild(x.journal.directory, name, x.journal.uid, maxSSHJournalBytes)
			if err != nil {
				t.Fatal(err)
			}
			wire := image.data
			switch occupied {
			case "issuance":
				var value sshRestoredAccessIssuance
				if err := json.Unmarshal(wire, &value); err != nil {
					t.Fatal(err)
				}
				switch scenario {
				case "issuance-domain":
					value.Domain = sshAccessIssuanceDomain
				case "issuance-plan":
					value.Plan = strings.Repeat("f", 64)
				case "request-observation":
					var request sshObservedRestoredAccessRequest
					if err := json.Unmarshal(value.Request, &request); err != nil {
						t.Fatal(err)
					}
					request.ReloadObservationImage = strings.Repeat("f", 64)
					value.Request, err = json.Marshal(request)
					if err != nil {
						t.Fatal(err)
					}
				}
				wire, err = json.Marshal(value)
				if scenario == "issuance-json" {
					wire = []byte("{}")
				}
			case "receipt":
				var value sshRestoredAccessEvidence
				if err := json.Unmarshal(wire, &value); err != nil {
					t.Fatal(err)
				}
				if scenario == "receipt-image" {
					value.Issuance = strings.Repeat("f", 64)
				} else {
					value.Receipt = []byte("{}")
				}
				wire, err = json.Marshal(value)
			case "terminal":
				var value sshRestorationAccepted
				if err := json.Unmarshal(wire, &value); err != nil {
					t.Fatal(err)
				}
				if scenario == "terminal-history" {
					value.History = strings.Repeat("f", 64)
				} else {
					value.ControllerPublic = bytes.Repeat([]byte{7}, 32)
					value.Controller = digestBytes(value.ControllerPublic)
				}
				wire, err = json.Marshal(value)
			}
			if err != nil {
				t.Fatal(err)
			}
			x.f.write(sshJournalDirectory+"/"+name, string(wire))
			if _, err := restorationGenerationInspect(t, x, s, "", false); err == nil {
				t.Fatal("malformed historical exchange became rollover authority")
			}
			after, err := os.ReadFile(x.f.path(sshJournalDirectory + "/" + name))
			if err != nil || !bytes.Equal(after, wire) {
				t.Fatal("malformed evidence was changed", err)
			}
			if err := sshChildAbsent(x.journal.directory, sshRestorationGenerationName(1, "intent")); err != nil {
				t.Fatal("malformed history created a generation", err)
			}
		})
	}
}

func TestSSHRestorationGenerationAllowsHistoricalEnrollmentRotation(t *testing.T) {
	x, s, _ := restorationGenerationFixture(t, "terminal")
	before, _, err := readSSHRestorationGenerationHistory(x.journal)
	if err != nil {
		t.Fatal(err)
	}
	var doc sshRestoredAccessAuthorityDocument
	if err := json.Unmarshal(x.authority.image.data, &doc); err != nil {
		t.Fatal(err)
	}
	public, key := receiptController(t)
	defer clear(key)
	doc.Controller, doc.NotBefore, doc.ExpiresAt = public, x.now.Add(-time.Minute).Unix(), x.now.Add(time.Hour).Unix()
	wire, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	if err := x.authority.Close(); err != nil {
		t.Fatal(err)
	}
	x.f.write(sshRestoredAccessAuthorityPath, string(wire))
	x.authority, err = openSSHRestoredAccessAuthority(x.f.root, os.Geteuid(), x.plan.summary.PlanSHA256, x.recovery, digestBytes(wire), func() time.Time { return x.now })
	if err != nil {
		t.Fatal(err)
	}
	s.authority = x.authority
	preview, err := restorationGenerationInspect(t, x, s, "", false)
	if err != nil || preview.Generation != 1 {
		t.Fatal("historical enrollment incorrectly required current authority", preview, err)
	}
	for name, expected := range before {
		image, err := readSSHPrivateChild(x.journal.directory, name, x.journal.uid, maxSSHJournalBytes)
		if err != nil || sshImageDigest(image) != expected {
			t.Fatal("rotation changed historical evidence", name, err)
		}
	}
}
