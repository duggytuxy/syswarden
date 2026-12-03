//go:build linux

package firewall

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
)

type nftListReadbackFixtureRunner struct {
	nftCommandRunner
	observe func([]string, []byte) error
}

func (runner nftListReadbackFixtureRunner) Run(ctx context.Context, input []byte, args ...string) ([]byte, error) {
	out, err := runner.nftCommandRunner.Run(ctx, input, args...)
	if err == nil {
		err = runner.observe(args, out)
	}
	return out, err
}

// Called only in the attested disposable namespace after its packet controls.
// A real kernel edit is made between the original observation and its final
// generation check. Exercise both live failure handling and journal reopening.
func runListPolicyReadbackDrift(t *testing.T, ctx context.Context, runner nftCommandRunner, nft func([]byte, ...string) []byte, base []byte, populations []nftSetPopulation, verification nftVerificationPlan) {
	t.Helper()
	legacy := strings.Contains(string(nft(nil, "--version")), "v1.0.9 ")
	readRules := func() []byte { return nft(nil, "-j", "list", "ruleset") }
	admin := nft(nil, "-j", "list", "table", "inet", "operator_fixture")
	for _, control := range []string{"element-after-full-json", "same-handle-after-inet-read", "lost-apply-reply"} {
		t.Run(control, func(t *testing.T) {
			nft(nil, "delete", "table", "inet", "syswarden")
			nft(nil, "delete", "table", "netdev", "syswarden_hw_drop")
			state := t.TempDir()
			previous := make(map[string][]byte)
			if control == "same-handle-after-inet-read" {
				if _, err := applyNftablesTransaction(ctx, runner, state, string(base), populations, verification); err != nil {
					t.Fatal(err)
				}
				for _, path := range []string{filepath.Base(nftStateFile), nftPolicyOwnershipName} {
					content, err := readRootedNFTFile(filepath.Join(state, path))
					if err != nil {
						t.Fatal(err)
					}
					previous[path] = content
				}
			}
			applied := false
			reads := 0
			var original, changed []byte
			inject := func() {
				t.Helper()
				if len(changed) != 0 {
					t.Fatal("duplicate fixture mutation")
				}
				switch control {
				case "same-handle-after-inet-read":
					originalRule := listReadbackFixtureRule(t, original, 0)
					nft(nil, "replace", "rule", "inet", "syswarden", "stateful_protect", "handle", strconv.FormatUint(originalRule.Handle, 10), "counter", "accept")
					changed = readRules()
					actual := listReadbackFixtureRule(t, changed, originalRule.Handle)
					if reflect.DeepEqual(originalRule.Expressions, actual.Expressions) {
						t.Fatal("same-handle rule did not change")
					}
				default:
					// Keep the total population unchanged. A fresh count from the
					// kernel would not distinguish the original and new members.
					nft([]byte("delete element inet syswarden syswarden_blacklist { 198.51.100.91 }\nadd element inet syswarden syswarden_blacklist { 192.0.2.48 }\n"), "-f", "-")
					changed = readRules()
					if !bytes.Contains(changed, []byte("192.0.2.48")) {
						t.Fatal("administrator element missing")
					}
				}
			}
			observed := nftListReadbackFixtureRunner{runner, func(args []string, out []byte) error {
				if len(args) == 2 && args[0] == "-f" && filepath.Base(args[1]) == "candidate.nft" {
					applied = true
					if control == "lost-apply-reply" {
						inject()
						return fmt.Errorf("fixture lost the acknowledged apply reply")
					}
				}
				if !applied {
					return nil
				}
				if slices.Equal(args, []string{"-j", "list", "ruleset"}) {
					original = bytes.Clone(out)
					if control == "element-after-full-json" || !legacy {
						inject()
					}
				}
				if len(args) == 5 && args[0] == "-ta" {
					reads++
					if control == "same-handle-after-inet-read" && args[3] == "inet" {
						inject()
					}
				}
				return nil
			}}
			_, err := applyNftablesTransaction(ctx, observed, state, string(base), populations, verification)
			if !errors.Is(err, errNFTListReadbackIndeterminate) || len(changed) == 0 {
				t.Fatalf("changed kernel generation did not retain the transaction: %v", err)
			}
			if control != "lost-apply-reply" && (len(original) == 0 || legacy && reads != 2) {
				t.Fatalf("incomplete list readback: %d supplemental reads", reads)
			}
			journal, err := readNFTTransactionJournal(state)
			if err != nil || journal.ListReadback == nil {
				t.Fatalf("missing durable list-only generation: %v", err)
			}
			phase := nftTransactionApplied
			if control == "lost-apply-reply" {
				phase = nftTransactionPrepared
			}
			if journal.Phase != phase {
				t.Fatalf("unexpected retained phase %s", journal.Phase)
			}
			journalPath := nftTransactionJournalPath(state)
			journalBefore, err := readRootedNFTFile(journalPath)
			if err != nil {
				t.Fatal(err)
			}
			check := func() {
				t.Helper()
				if !bytes.Equal(changed, readRules()) || !bytes.Equal(admin, nft(nil, "-j", "list", "table", "inet", "operator_fixture")) {
					t.Fatal("administrator state changed during refusal")
				}
				for _, path := range []string{filepath.Base(nftStateFile), nftPolicyOwnershipName} {
					current, err := readRootedNFTFile(filepath.Join(state, path))
					if prior, exists := previous[path]; exists {
						if err != nil || !bytes.Equal(prior, current) {
							t.Fatalf("previous %s changed: %v", path, err)
						}
					} else if !errors.Is(err, os.ErrNotExist) {
						t.Fatalf("candidate %s was published: %v", path, err)
					}
				}
				after, err := readRootedNFTFile(journalPath)
				if err != nil || !bytes.Equal(journalBefore, after) {
					t.Fatal("pending journal changed")
				}
			}
			check()
			if err := recoverPendingNftablesTransaction(ctx, fixtureNativeNFTCommandRunner(t), state); !errors.Is(err, errNFTListReadbackIndeterminate) {
				t.Fatalf("cold recovery accepted a changed generation: %v", err)
			}
			check()
		})
	}
}

func listReadbackFixtureRule(t *testing.T, raw []byte, handle uint64) *nftJSONRule {
	t.Helper()
	document, err := decodeNFTJSON(raw)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range document.NFTables {
		rule := entry.Rule
		if rule != nil && rule.Family == "inet" && rule.Table == "syswarden" && rule.Chain == "stateful_protect" && rule.Handle != 0 && (handle == 0 || rule.Handle == handle) {
			return rule
		}
	}
	t.Fatal("native fixture rule not found")
	return nil
}
