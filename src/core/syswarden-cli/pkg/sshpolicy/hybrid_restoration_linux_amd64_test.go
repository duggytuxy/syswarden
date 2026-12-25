//go:build linux && amd64

package sshpolicy

import (
	"bytes"
	"context"
	"errors"
	"net/netip"
	"os"
	"reflect"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

type hybridRestorationFixture struct {
	*restoredAccessFixtureState
	pins    HybridRestoredAccessPins
	receipt []byte
	hops    []HybridAccessHop
}

func addHybridFixtureOutput(x *sshIssuanceFixture) {
	run := x.run
	x.run = func(ctx context.Context, image *parserImage, mode, access string) ([]byte, error) {
		out, err := run(ctx, image, mode, access)
		if mode == "effective" && err == nil {
			out = append(out, []byte("kexalgorithms "+testMLKEM+"\n")...)
		}
		return out, err
	}
}

// Use real protected journal and enrollment checks in a disposable tree.
// Daemon output, transport observations and the signed batch are synthetic.
func newHybridRestorationFixture(t *testing.T, jumpKEX string, retry bool) *hybridRestorationFixture {
	t.Helper()
	target, jump := hybridFixturePeers(t)
	x, _ := restoredAccessBaseWithPeers(t, false, target, jump)
	addHybridFixtureOutput(x.sshIssuanceFixture)
	observeRestoredAccessFixture(t, x, true)
	var generation string
	if retry {
		if _, err := x.issue(t.Context(), digestBytes(x.request)); err != nil {
			t.Fatal(err)
		}
		x.reopen(t)
		x.now = x.now.Add(2 * time.Minute)
		s := issuanceSession(x.sshIssuanceFixture, x.journal.Close)
		preview, err := restorationGenerationInspect(t, x, s, "", false)
		if err != nil {
			t.Fatal(err)
		}
		generation = preview.GenerationSHA256
		if _, err := restorationGenerationInspect(t, x, s, generation, true); err != nil {
			t.Fatal(err)
		}
		restorationGenerationSelect(t, x, generation)
		x.prepareRequest(t, x.authority.pins)
	}
	issued, err := x.issue(t.Context(), digestBytes(x.request))
	if err != nil || !issued.IssuanceDurable {
		t.Fatal("restoration issuance failed", err)
	}
	x.reopen(t)
	pins := HybridRestoredAccessPins{
		HybridAccessPins: HybridAccessPins{PlanSHA256: x.plan.summary.PlanSHA256, RecoverySHA256: x.recovery,
			EnrollmentSHA256: x.authority.digest, RequestSHA256: digestBytes(issued.Request), ChallengeSHA256: digestBytes(issued.Challenge)},
		IssuanceSHA256: issued.IssuanceSHA256, IssuanceImageSHA256: issued.IssuanceImageSHA256, GenerationSHA256: generation,
	}
	request, err := normalizedSSHRestoredAccessRequest(x.request, pins.RequestSHA256)
	if err != nil {
		t.Fatal(err)
	}
	receipt, hops := hybridIssuedFixtureReceipt(t, x.sshIssuanceFixture, request, pins.HybridAccessPins, jumpKEX)
	pins.ReceiptSHA256 = digestBytes(receipt)
	return &hybridRestorationFixture{x, pins, receipt, hops}
}

func hybridIssuedFixtureReceipt(t *testing.T, x *sshIssuanceFixture, request sshAccessRequest, pins HybridAccessPins, jumpKEX string) ([]byte, []HybridAccessHop) {
	t.Helper()
	var hops []HybridAccessHop
	for _, route := range request.Routes {
		add := func(pin sshAccessPin, jump bool, kex string, config []byte) {
			auth := HybridServerAuthentication{digestBytes([]byte(route.Access.ID + pin.Address)), kex, ssh.KeyAlgoED25519,
				digestBytes(pin.ClientKey), ssh.KeyAlgoED25519}
			hops = append(hops, HybridAccessHop{ContextID: route.Access.ID, Jump: jump, HostKeySHA256: digestBytes(pin.HostKey),
				ClientOffer: hybridControllerLists(nil).Effective, Server: hybridLists(kex), ServerConfig: config, Authentication: auth})
		}
		if route.Jump != nil {
			add(*route.Jump, true, jumpKEX, []byte("port 22\naddressfamily inet\nkexalgorithms "+jumpKEX+"\n"))
		}
		config, err := x.run(t.Context(), nil, "effective", route.Access.sshdArgument())
		if err != nil {
			t.Fatal(err)
		}
		add(route.Target, false, testMLKEM, config)
	}
	receipt := signHybridFixtureReceipt(t, request, pins, x.key, x.now,
		hops[0].Authentication, hops[1].Authentication, hops[2].Authentication)
	return receipt, hops
}

func (x *hybridRestorationFixture) review(t *testing.T, mode HybridMode, change func(*sshAccessSession)) ([]HybridHopReview, error) {
	t.Helper()
	open := func(context.Context, string, string, string) (*sshAccessSession, error) {
		x.reopen(t)
		s := issuanceSession(x.sshIssuanceFixture, x.journal.Close)
		if change != nil {
			change(s)
		}
		return s, nil
	}
	return assessSystemdHybridRestoredAccess(t.Context(), mode, x.pins, x.receipt, x.hops, open)
}

func TestHybridRestorationPreservesUnansweredIssuance(t *testing.T) {
	for _, retry := range []bool{false, true} {
		x := newHybridRestorationFixture(t, testMLKEM, retry)
		before, _, err := readSSHRestorationGenerationHistory(x.journal)
		if err != nil {
			t.Fatal(err)
		}
		got, err := x.review(t, HybridRequireKEX, nil)
		if err != nil || len(got) != 3 {
			t.Fatal("current signed restoration exchange refused", err)
		}
		x.reopen(t)
		after, _, err := readSSHRestorationGenerationHistory(x.journal)
		if err != nil || !reflect.DeepEqual(before, after) {
			t.Fatal("read-only review changed the exchange", err)
		}
		if retry {
			generation := x.pins.GenerationSHA256
			x.pins.GenerationSHA256 = ""
			if got, err := x.review(t, HybridRequireKEX, nil); err == nil || got != nil {
				t.Fatal("retry accepted without generation approval")
			}
			x.pins.GenerationSHA256 = generation
			restorationGenerationSelect(t, x.restoredAccessFixtureState, generation)
		}
		stored, err := x.record(t.Context(), x.pins.IssuanceSHA256, x.receipt)
		if err != nil || !stored.RecordDurable {
			t.Fatal("review blocked the original recording path", err)
		}
		if got, err := x.review(t, HybridRequireKEX, nil); err == nil || got != nil {
			t.Fatal("occupied receipt slot accepted")
		}
	}
}

func TestHybridRestorationRequiresExactCurrentConfiguration(t *testing.T) {
	x := newHybridRestorationFixture(t, testMLKEM, false)
	for _, index := range []int{0, 2} {
		original := x.hops[index].ServerConfig
		x.hops[index].ServerConfig = bytes.Replace(original, []byte("allowtcpforwarding yes"), []byte("allowtcpforwarding no"), 1)
		if got, err := x.review(t, HybridRequireKEX, nil); !errors.Is(err, ErrHybridEvidence) || got != nil {
			t.Fatal("different administrator settings accepted despite matching exchange", err)
		}
		x.hops[index].ServerConfig = original
	}
	if got, err := x.review(t, HybridRequireKEX, nil); err != nil || len(got) != 3 {
		t.Fatal("matching restored contexts refused", err)
	}
}

func TestHybridRestorationReportsBastionFallback(t *testing.T) {
	x := newHybridRestorationFixture(t, testClassical, false)
	got, err := x.review(t, HybridRequireKEX, nil)
	if err != ErrHybridKEXPolicy || len(got) != 3 || got[1].KEX != KEXClassical {
		t.Fatal("required review lost classical jump refusal", err)
	}
	got, err = x.review(t, HybridPreferKEX, nil)
	if err != nil || len(got) != 3 || got[1].KEX != KEXClassicalFallback || got[2].KEX != KEXHybrid ||
		got[2].ClientAuthentication != HybridAuthClassical || got[2].ServerAuthentication != HybridAuthClassical {
		t.Fatal("preference review conflated authentication and key exchange", err)
	}
	if string(hybridFixtureWire(t, x.pins)) != "{}" {
		t.Fatal("restoration pins became exportable")
	}
	if got, err := AssessSystemdHybridRestoredAccess(t.Context(), HybridDisabled, HybridRestoredAccessPins{}, nil, nil); got != nil || err != nil {
		t.Fatal("disabled review required protected resources")
	}
}

func TestHybridRestorationBindsAuthorityAcrossReopen(t *testing.T) {
	x := newHybridRestorationFixture(t, testMLKEM, false)
	for _, pin := range []*string{&x.pins.RequestSHA256, &x.pins.ChallengeSHA256, &x.pins.IssuanceSHA256, &x.pins.IssuanceImageSHA256} {
		saved := *pin
		*pin = digestBytes([]byte("different approval"))
		if got, err := x.review(t, HybridRequireKEX, nil); !errors.Is(err, ErrHybridEvidence) || got != nil {
			t.Fatal("different approval accepted", err)
		}
		*pin = saved
	}

	// Reopening the exact same enrollment bytes on a different inode
	// satisfies the content pin alone. The issued image must still match.
	x.f.write("/replacement", string(x.authority.image.data))
	if err := os.Rename(x.f.path("/replacement"), x.f.path(sshRestoredAccessAuthorityPath)); err != nil {
		t.Fatal(err)
	}
	fresh, err := openSSHRestoredAccessAuthority(x.f.root, os.Geteuid(), x.pins.PlanSHA256, x.recovery,
		x.pins.EnrollmentSHA256, func() time.Time { return x.now })
	if err != nil {
		t.Fatal(err)
	}
	defer fresh.Close()
	got, err := x.review(t, HybridRequireKEX, func(s *sshAccessSession) { s.authority = fresh })
	if !errors.Is(err, ErrHybridEvidence) || got != nil {
		t.Fatal("replaced enrollment accepted an old issuance", err)
	}
}

func TestHybridRestorationDiscardsResultsAfterTampering(t *testing.T) {
	for _, scenario := range []string{"enrollment", "issuance", "listeners", "expired", "close"} {
		t.Run(scenario, func(t *testing.T) {
			x := newHybridRestorationFixture(t, testClassical, false)
			observations := 0
			got, err := x.review(t, HybridRequireKEX, func(s *sshAccessSession) {
				if scenario == "close" {
					closeSession := s.close
					s.close = func() error { return errors.Join(closeSession(), ErrInventoryChanged) }
				}
				observe := s.observe
				s.observe = func(ctx context.Context, expected []netip.AddrPort, guard func() error) (ListenerSummary, error) {
					result, err := observe(ctx, expected, guard)
					observations++
					if observations == 2 {
						name := sshRestoredAccessAuthorityPath
						switch scenario {
						case "enrollment", "issuance":
							if scenario == "issuance" {
								name = sshJournalDirectory + "/" + sshRestoredAccessIssuanceName
							}
							data, err := os.ReadFile(x.f.path(name))
							if err != nil {
								t.Fatal(err)
							}
							x.f.write("/replacement", string(data))
							if err := os.Rename(x.f.path("/replacement"), x.f.path(name)); err != nil {
								t.Fatal(err)
							}
						case "listeners":
							result.SocketsSHA256 = digestBytes([]byte("other listeners"))
						case "expired":
							x.now = x.now.Add(time.Minute)
						}
					}
					return result, err
				}
			})
			if observations < 2 || err == nil || errors.Is(err, ErrHybridKEXPolicy) || got != nil {
				t.Fatal("late uncertainty returned policy diagnostics", observations, err)
			}
		})
	}
}
