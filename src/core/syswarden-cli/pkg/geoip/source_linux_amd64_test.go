package geoip

import (
	"crypto/sha256"
	"net/netip"
	"os"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestMaxMindCountryLocalSourceReview(t *testing.T) {
	for _, edition := range []string{"GeoLite2-Country", "GeoIP2-Country"} {
		data := syntheticCountryFile(edition, 1_800_000_000)
		for _, cause := range []string{"private", "read only", "missing", "damaged", "empty", "oversize", "link", "alias",
			"fifo", "shared", "shared directory", "replacement", "late edit", "late permission", "bad pin",
			"late directory permission", "closed directory", "late directory timestamp",
			"wrong generation", "changed preview", "expired before read", "expired after read", "rollback", "freshness"} {
			t.Run(edition+"/"+cause, func(t *testing.T) {
				must := func(err error) {
					t.Helper()
					if err != nil {
						t.Fatal(err)
					}
				}
				r := t.TempDir()
				root, err := os.OpenRoot(r)
				must(err)
				defer func() { _ = root.Close() }()
				dir, err := root.Open(".")
				must(err)
				defer func() { _ = dir.Close() }()
				must(dir.Chmod(0700)) // #nosec G302 -- [0700] Establish the private read-write directory baseline for local database review.
				name := edition + ".mmdb"
				g, policy := syntheticMaxMind(t, edition)
				review := syntheticMaxMindReview(t, g, policy)
				at := review.ReviewedAt
				limit := MaxMindRetentionLimit{policy.GenerationSHA256, at + 10}
				switch cause {
				case "missing":
				case "link":
					must(root.WriteFile("original", []byte(data), 0600))
					must(root.Symlink("original", name))
				case "fifo":
					must(unix.Mkfifoat(int(dir.Fd()), name, 0600))
				default:
					must(root.WriteFile(name, []byte(data), 0600))
				}
				switch cause {
				case "read only":
					must(root.Chmod(name, 0400))
					must(dir.Chmod(0500))                    // #nosec G302 -- [0500] Allow owner traversal but no writes for the accepted read-only directory case.
					defer func() { must(dir.Chmod(0700)) }() // #nosec G302 -- [0700] Restore owner writes and traversal so the read-only directory can be cleaned up.
				case "damaged":
					must(root.WriteFile(name, []byte("synthetic country sourcE"), 0600))
				case "empty":
					must(root.WriteFile(name, nil, 0600))
				case "oversize":
					file, err := root.OpenFile(name, os.O_WRONLY, 0)
					must(err)
					must(file.Truncate(maxMindSourceBytes + 1))
					must(file.Close())
				case "alias":
					must(root.Link(name, "alias"))
				case "shared":
					must(root.Chmod(name, 0640)) // #nosec G302 -- [0640] Grant group read access to test rejection of a shared database file.
				case "shared directory":
					must(dir.Chmod(0750)) // #nosec G302 -- [0750] Grant group traversal to test rejection of a shared database directory.
				case "bad pin":
					limit.GenerationSHA256[0] ^= 1
				case "wrong generation":
					review.Generation.DatabaseSHA256[0] ^= 1
				case "changed preview":
					review.Preview.Allow.IPv6[0] = ""
				case "freshness":
					limit.DeleteBy = g.BuildEpoch + policy.MaxAgeSeconds + 1
				}
				samples := 0
				clock := func() int64 {
					samples++
					if samples == 2 && cause == "expired before read" {
						return limit.DeleteBy
					}
					if samples == 3 {
						switch cause {
						case "replacement":
							must(root.WriteFile("next", []byte(data), 0600))
							must(root.Rename("next", name))
						case "late edit":
							must(root.WriteFile(name, []byte("changed"), 0600))
						case "late permission":
							must(root.Chmod(name, 0400))
						case "late directory permission":
							must(dir.Chmod(0500)) // #nosec G302 -- [0500] Remove directory write access during review to test late permission drift.
						case "late directory timestamp":
							must(unix.Futimes(int(dir.Fd()), []unix.Timeval{{Sec: 1}, {Sec: 2}}))
						case "closed directory":
							must(dir.Close())
							reopened, err := root.Open(".")
							must(err)
							t.Cleanup(func() { _ = reopened.Close() })
						case "expired after read":
							return limit.DeleteBy
						case "rollback":
							return at
						case "freshness":
							return g.BuildEpoch + policy.MaxAgeSeconds
						}
					}
					return at + int64(samples-1)
				}
				got, err := CheckLocalMaxMindSource(dir, review, limit, clock)
				if cause == "late directory permission" {
					must(dir.Chmod(0700)) // #nosec G302 -- [0700] Restore owner writes and traversal after the late permission mutation.
				}
				if cause == "private" || cause == "read only" {
					want := MaxMindLocalSource{g.DatabaseSHA256, review.Preview.PolicySHA256, int64(len(data)), 8}
					if err != nil || got != want {
						t.Fatal("review did not bind the source to both country selections", err)
					}
					content, err := root.ReadFile(name)
					if err != nil || string(content) != data {
						t.Fatal("source changed during review")
					}
				} else if err == nil || got != (MaxMindLocalSource{}) || strings.Contains(err.Error(), name) {
					t.Fatal("unsafe or stale source yielded a result or disclosed its path")
				}
			})
		}
	}
}

func TestLocalMaxMindAccessBindsProtectedScope(t *testing.T) {
	for _, edition := range []string{"GeoLite2-Country", "GeoIP2-Country"} {
		data := syntheticCountryFile(edition, 1_800_000_000)
		t.Run(edition, func(t *testing.T) {
			review, changed := syntheticMaxMindRefresh(t, edition)
			g := review.Generation
			start := changed.ReviewedAt
			limit := MaxMindRetentionLimit{review.Policy.GenerationSHA256, start + 10}
			required := []netip.Prefix{g.Networks[0].Network, g.Networks[4].Network}
			approved, err := CheckMaxMindProtectedAccess(review, limit, required, start)
			if err != nil {
				t.Fatal(err)
			}
			root, err := os.OpenRoot(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = root.Close() }()
			dir, err := root.Open(".")
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = dir.Close() }()
			if err := dir.Chmod(0700); err != nil { // #nosec G302 -- [0700] Provide the private local database directory required for protected scope checks.
				t.Fatal(err)
			}
			name := edition + ".mmdb"
			write := func(content string) {
				t.Helper()
				if err := root.WriteFile(name, []byte(content), 0600); err != nil {
					t.Fatal(err)
				}
			}
			write(data)
			for _, cause := range []string{"valid", "omitted family", "missing pin", "wrong pin", "blocked", "expired", "rollback", "changed bytes"} {
				t.Run(cause, func(t *testing.T) {
					scope, pin := required, approved.RequiredSHA256
					target, retention := review, limit
					switch cause {
					case "valid":
						scope = []netip.Prefix{required[1], required[0]}
					case "omitted family":
						scope = required[:1]
					case "missing pin":
						pin = [32]byte{}
					case "wrong pin":
						pin[0] ^= 1
					case "blocked":
						// A valid new generation now blocks an approved IPv4 network.
						target = changed
						retention.GenerationSHA256 = changed.Policy.GenerationSHA256
						write(syntheticCountryFile(edition, changed.Generation.BuildEpoch))
						defer write(data)
					case "changed bytes":
						write("other synthetic country source")
						defer write(data)
					}
					calls := 0
					clock := func() int64 {
						calls++
						if calls == 3 && cause == "expired" {
							return limit.DeleteBy
						}
						if calls == 3 && cause == "rollback" {
							return start
						}
						return start + int64(calls-1)
					}
					got, err := CheckLocalMaxMindAccess(dir, target, retention, scope, pin, clock)
					if cause == "valid" {
						want := MaxMindLocalSource{g.DatabaseSHA256, review.Preview.PolicySHA256, int64(len(data)), 8}
						if err != nil || got.Source != want || got.RequiredSHA256 != pin {
							t.Fatal("local review lost source, policy, scope or lifetime", err)
						}
					} else if err == nil || got != (MaxMindLocalAccess{}) {
						t.Fatal("partial local review survived a failed check")
					}
				})
			}
		})
	}
}

func TestLocalMaxMindSwitchRequiresSameReviewedInputs(t *testing.T) {
	allow, err := Select("fr")
	if err != nil {
		t.Fatal(err)
	}
	block, err := Select("de")
	if err != nil {
		t.Fatal(err)
	}
	for _, edition := range []string{"GeoLite2-Country", "GeoIP2-Country"} {
		t.Run(edition, func(t *testing.T) {
			root, err := os.OpenRoot(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = root.Close() }()
			dir, err := root.Open(".")
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = dir.Close() }()
			if err := dir.Chmod(0700); err != nil { // #nosec G302 -- [0700] Keep reviewed input files in a private traversable directory for source switching.
				t.Fatal(err)
			}
			data := syntheticCountryFile(edition, 1_800_000_000)
			name := edition + ".mmdb"
			if err := root.WriteFile(name, []byte(data), 0600); err != nil {
				t.Fatal(err)
			}
			g, policy := syntheticMaxMind(t, edition)
			review := syntheticMaxMindReview(t, g, policy)
			start := review.ReviewedAt
			limit := MaxMindRetentionLimit{review.Policy.GenerationSHA256, start + 10}
			required := []netip.Prefix{g.Networks[0].Network, g.Networks[4].Network}
			access, err := CheckMaxMindProtectedAccess(review, limit, required, start)
			if err != nil {
				t.Fatal(err)
			}
			want, err := CompareEmbeddedMaxMind(allow, block, review, limit, start+2)
			if err != nil {
				t.Fatal(err)
			}
			for _, cause := range []string{"valid", "embedded allow", "embedded block", "missing pin", "new policy", "partial scope", "expired", "rollback", "replaced file"} {
				t.Run(cause, func(t *testing.T) {
					plan := MaxMindSwitchPlan{
						Allow: allow, Block: block, TargetPolicy: access.PolicySHA256, RequiredSHA256: access.RequiredSHA256,
						TargetReviewedAt: review.ReviewedAt, TargetDeleteBy: limit.DeleteBy,
					}
					target, scope := review, required
					switch cause {
					case "embedded allow":
						plan.Allow.IPv4 = nil
					case "embedded block":
						plan.Block.IPv6 = nil
					case "missing pin":
						plan.TargetPolicy = [32]byte{}
					case "new policy":
						// Same file, country selections and access, different approved lifetime.
						other := policy
						other.MaxAgeSeconds++
						target = syntheticMaxMindReview(t, g, other)
					case "partial scope":
						scope = required[:1]
					}
					calls := 0
					clock := func() int64 {
						calls++
						if calls == 3 {
							switch cause {
							case "expired":
								return limit.DeleteBy
							case "rollback":
								return start
							case "replaced file":
								if err := root.WriteFile("replacement", []byte(data), 0600); err != nil {
									t.Fatal(err)
								}
								if err := root.Rename("replacement", name); err != nil {
									t.Fatal(err)
								}
							}
						}
						return start + int64(calls-1)
					}
					local, change, err := plan.CheckLocal(dir, target, limit, scope, clock)
					if cause == "valid" {
						if err != nil || change != want || local.RequiredSHA256 != access.RequiredSHA256 ||
							local.Source.DatabaseSHA256 != g.DatabaseSHA256 || local.Source.PolicySHA256 != change.TargetPolicy ||
							local.Source.RemainingSeconds != 8 || change.TargetRemainingSeconds != 8 {
							t.Fatal("local switch lost reviewed coverage, source identity or elapsed time", err)
						}
					} else if err == nil || local != (MaxMindLocalAccess{}) || change != (MaxMindSwitch{}) {
						t.Fatal("refusal returned partial switch evidence")
					}
				})
			}
		})
	}
}

func TestMaxMindCountryLocalRecoveryWindow(t *testing.T) {
	for _, edition := range []string{"GeoLite2-Country", "GeoIP2-Country"} {
		for _, mode := range []string{"replace_expired", "rollback"} {
			t.Run(edition+"/"+mode, func(t *testing.T) {
				previous, target := syntheticMaxMindRefresh(t, edition)
				at := previous.Generation.BuildEpoch + previous.Policy.MaxAgeSeconds
				if mode == "rollback" {
					previous, target = target, previous
					at = previous.ReviewedAt + 1
				}
				data := syntheticCountryFile(edition, target.Generation.BuildEpoch)
				plan := recoveryPlan(mode, previous, target, at)
				plan.ValidUntil = at + 3
				old := MaxMindRetentionLimit{previous.Policy.GenerationSHA256, at + 5}
				next := MaxMindRetentionLimit{target.Policy.GenerationSHA256, at + 8}
				plan.PreviousDeleteBy, plan.TargetDeleteBy = old.DeleteBy, next.DeleteBy
				required := []netip.Prefix{target.Generation.Networks[0].Network, target.Generation.Networks[6].Network}
				access, err := CheckMaxMindProtectedAccess(target, next, required, at)
				if err != nil {
					t.Fatal(err)
				}
				want, err := CompareRetainedMaxMindRecovery(previous, target, plan, old, next, at+2)
				if err != nil {
					t.Fatal(err)
				}
				root, err := os.OpenRoot(t.TempDir())
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = root.Close() }()
				dir, err := root.Open(".")
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = dir.Close() }()
				if err := dir.Chmod(0700); err != nil { // #nosec G302 -- [0700] Set private access on the local source directory for recovery window checks.
					t.Fatal(err)
				}
				name := edition + ".mmdb"
				if err := root.WriteFile(name, []byte(data), 0600); err != nil {
					t.Fatal(err)
				}
				for _, fault := range []string{"baseline", "scope", "blocked", "expired before read", "expired after read", "clock", "replaced", "valid"} {
					t.Run(fault, func(t *testing.T) {
						scope, retained := required, old
						switch fault {
						case "baseline":
							retained.DeleteBy = plan.ValidUntil - 1
						case "scope":
							scope = required[:1]
						case "blocked":
							scope = []netip.Prefix{target.Generation.Networks[1].Network}
						}
						calls := 0
						clock := func() int64 {
							calls++
							if calls == 2 && fault == "expired before read" {
								return plan.ValidUntil
							}
							if calls == 3 {
								switch fault {
								case "expired after read":
									return plan.ValidUntil
								case "clock":
									return at
								case "replaced":
									if err := root.WriteFile("next", []byte(data), 0600); err != nil {
										t.Fatal(err)
									}
									if err := root.Rename("next", name); err != nil {
										t.Fatal(err)
									}
								}
							}
							return at + int64(calls-1)
						}
						local, got, err := plan.CheckLocal(dir, previous, target, retained, next, scope, access.RequiredSHA256, clock)
						if fault == "valid" {
							if err != nil || got != want || local.Source.RemainingSeconds != 6 || local.Source.DatabaseSHA256 != target.Generation.DatabaseSHA256 ||
								local.RequiredSHA256 != access.RequiredSHA256 || local.Source.PolicySHA256 != plan.NextPolicy {
								t.Fatal("local recovery lost the source, coverage or independent deadlines", err)
							}
						} else if err == nil || got != (MaxMindRecovery{}) || local != (MaxMindLocalAccess{}) {
							t.Fatal("invalid recovery exposed a comparison or source")
						}
					})
				}
			})
		}
	}
}

func TestMaxMindLocalRefreshKeepsBothReviewWindows(t *testing.T) {
	for _, edition := range []string{"GeoLite2-Country", "GeoIP2-Country"} {
		data := syntheticCountryFile(edition, 1_800_000_060)
		t.Run(edition, func(t *testing.T) {
			previous, next := syntheticMaxMindRefresh(t, edition)
			at := next.ReviewedAt
			old := MaxMindRetentionLimit{previous.Policy.GenerationSHA256, at + 5}
			target := MaxMindRetentionLimit{next.Policy.GenerationSHA256, at + 8}
			required := []netip.Prefix{next.Generation.Networks[0].Network, next.Generation.Networks[6].Network}
			access, err := CheckMaxMindProtectedAccess(next, target, required, at)
			if err != nil {
				t.Fatal(err)
			}
			want, err := CompareRetainedMaxMindRefresh(previous, next, old, target, at+2)
			if err != nil {
				t.Fatal(err)
			}
			root, err := os.OpenRoot(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = root.Close() }()
			dir, err := root.Open(".")
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = dir.Close() }()
			if err := dir.Chmod(0700); err != nil { // #nosec G302 -- [0700] Set private access on the local source directory for both refresh reviews.
				t.Fatal(err)
			}
			name := edition + ".mmdb"
			if err := root.WriteFile(name, []byte(data), 0600); err != nil {
				t.Fatal(err)
			}
			for _, fault := range []string{"valid", "old policy", "new policy", "review time", "omitted", "now blocked", "old expiry", "new expiry", "clock", "replaced"} {
				t.Run(fault, func(t *testing.T) {
					plan := MaxMindRefreshPlan{
						PreviousPolicy: previous.Preview.PolicySHA256, NextPolicy: next.Preview.PolicySHA256,
						RequiredSHA256: access.RequiredSHA256, PreviousReviewedAt: previous.ReviewedAt, TargetReviewedAt: next.ReviewedAt,
						PreviousDeleteBy: old.DeleteBy, TargetDeleteBy: target.DeleteBy,
					}
					scope, limit := required, target
					switch fault {
					case "old policy":
						plan.PreviousPolicy[0] ^= 1
					case "new policy":
						plan.NextPolicy[0] ^= 1
					case "review time":
						plan.TargetReviewedAt++
					case "omitted":
						scope = required[:1]
					case "now blocked":
						scope = []netip.Prefix{previous.Generation.Networks[4].Network}
						before, err := CheckMaxMindProtectedAccess(previous, old, scope, at)
						if err != nil {
							t.Fatal(err)
						}
						plan.RequiredSHA256 = before.RequiredSHA256
					case "new expiry":
						limit.DeleteBy = at + 2
						plan.TargetDeleteBy = limit.DeleteBy
					}
					calls := 0
					clock := func() int64 {
						calls++
						if calls == 3 {
							switch fault {
							case "old expiry":
								return old.DeleteBy
							case "clock":
								return at
							case "replaced":
								if err := root.WriteFile("next", []byte(data), 0600); err != nil {
									t.Fatal(err)
								}
								if err := root.Rename("next", name); err != nil {
									t.Fatal(err)
								}
							}
						}
						return at + int64(calls-1)
					}
					local, got, err := plan.CheckLocal(dir, previous, next, old, limit, scope, clock)
					if fault == "valid" {
						if err != nil || got != want || got.ComparisonRemainingSeconds != 3 || local.Source.RemainingSeconds != 6 ||
							local.Source.DatabaseSHA256 != next.Generation.DatabaseSHA256 || local.RequiredSHA256 != access.RequiredSHA256 ||
							local.Source.PolicySHA256 != plan.NextPolicy {
							t.Fatal("refresh lost reviewed coverage, access or elapsed time", err)
						}
					} else if err == nil || local != (MaxMindLocalAccess{}) || got != (MaxMindRetainedRefresh{}) {
						t.Fatal("refusal exposed a source or comparison")
					}
				})
			}
		})
	}
}

func TestMaxMindLocalReturnProtectsEmbeddedIngress(t *testing.T) {
	allow, err := Select("fr")
	if err != nil {
		t.Fatal(err)
	}
	block, err := Select("de")
	if err != nil {
		t.Fatal(err)
	}
	parse := netip.MustParsePrefix
	required := []netip.Prefix{parse(allow.IPv4[0]), parse(allow.IPv6[0])}
	for _, edition := range []string{"GeoLite2-Country", "GeoIP2-Country"} {
		t.Run(edition, func(t *testing.T) {
			root, err := os.OpenRoot(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = root.Close() }()
			dir, err := root.Open(".")
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = dir.Close() }()
			if err := dir.Chmod(0700); err != nil { // #nosec G302 -- [0700] Protect the local database directory during return to the embedded source.
				t.Fatal(err)
			}
			name := edition + ".mmdb"
			g, policy := syntheticMaxMind(t, edition)
			g.Networks = []MaxMindCountryNetwork{
				{Network: required[0], Country: "FR"}, {Network: required[1], Country: "FR"},
				{Network: parse(block.IPv4[0]), Country: "FR"},
				{Network: parse(block.IPv4[1]), Country: "DE"}, {Network: parse(block.IPv6[0]), Country: "DE"},
			}
			raw := []byte(syntheticMMDB(edition, g.BuildEpoch, g.Networks, 24))
			g.DatabaseSHA256 = sha256.Sum256(raw)
			if err := root.WriteFile(name, raw, 0600); err != nil {
				t.Fatal(err)
			}
			review := syntheticMaxMindReview(t, g, policy)
			start := review.ReviewedAt
			limit := MaxMindRetentionLimit{review.Policy.GenerationSHA256, start + 10}
			pin := func(scope []netip.Prefix) [32]byte {
				t.Helper()
				access, err := CheckMaxMindProtectedAccess(review, limit, scope, start)
				if err != nil {
					t.Fatal(err)
				}
				return access.RequiredSHA256
			}
			plan := MaxMindReturnPlan{allow, block, review.Preview.PolicySHA256, pin(required), start, limit.DeleteBy}
			clock := func() int64 { return start }
			change, err := plan.CheckLocal(dir, review, limit, required, clock)
			if err != nil || change.Previous.RequiredSHA256 != plan.RequiredSHA256 ||
				change.Previous.Source.RemainingSeconds != 10 || change.EmbeddedSnapshot != wantSnapshotID ||
				change.AllowIPv4.Removed == "0" || change.AllowIPv6.Added == "0" ||
				change.BlockIPv4.Added == "0" || change.BlockIPv6.Added == "0" {
				t.Fatal("return comparison lost scope or reversed changes", err)
			}
			reject := func(p MaxMindReturnPlan, scope []netip.Prefix, now func() int64) {
				t.Helper()
				if got, err := p.CheckLocal(dir, review, limit, scope, now); err == nil || got != (MaxMindReturn{}) {
					t.Fatal("unsafe return yielded a partial comparison")
				}
			}
			// Use a reviewed limit in each direction. This fixture has a
			// direct transfer from blocked to allowed only on the way out.
			returning := CountryTransitionLimits(change.Transitions)
			forward := CountryTransitionLimits(change.Transitions.reverse())
			if returning.AllowToBlockIPv4 == "0" || returning.BlockToAllowIPv4 != "0" {
				t.Fatal("expected a direct return transition")
			}
			if got, err := plan.CheckLocalWithLimits(dir, review, limit, required, returning, clock); err != nil || got != change {
				t.Fatal("approved return", err)
			}
			if got, err := plan.CheckLocalWithLimits(dir, review, limit, required, forward, clock); err != errTransitionLimit || got != (MaxMindReturn{}) {
				t.Fatal("forward limits permitted a return")
			}
			switchPlan := MaxMindSwitchPlan{Allow: allow, Block: block, TargetPolicy: plan.SourcePolicy, RequiredSHA256: plan.RequiredSHA256, TargetReviewedAt: start, TargetDeleteBy: limit.DeleteBy}
			if access, got, err := switchPlan.CheckLocalWithLimits(dir, review, limit, required, forward, clock); err != nil || access.RequiredSHA256 != plan.RequiredSHA256 || got.Transitions != CountryTransitions(forward) {
				t.Fatal("approved switch", err)
			}
			if access, got, err := switchPlan.CheckLocalWithLimits(dir, review, limit, required, returning, clock); err != errTransitionLimit || got != (MaxMindSwitch{}) || access != (MaxMindLocalAccess{}) {
				t.Fatal("return limits permitted a switch")
			}
			// This range was allowed by location but blocked by allocation.
			lost := []netip.Prefix{g.Networks[2].Network}
			bad := plan
			bad.RequiredSHA256 = pin(lost)
			reject(bad, lost, clock)
			reject(plan, required[:1], clock)
			bad = plan
			bad.SourceReviewedAt++
			reject(bad, required, clock)
			for _, delta := range []int64{-1, 1} {
				bad = plan
				bad.SourceDeleteBy += delta
				reject(bad, required, clock)
			}
			bad = plan
			bad.Block.IPv4 = nil
			reject(bad, required, clock)
			calls := 0
			reject(plan, required, func() int64 {
				calls++
				if calls == 3 {
					return limit.DeleteBy
				}
				return start
			})
			if err := root.WriteFile(name, []byte("replacement"), 0600); err != nil {
				t.Fatal(err)
			}
			reject(plan, required, clock)
		})
	}
}

func TestMaxMindLocalSwitchPinsReviewAndRetention(t *testing.T) {
	for _, edition := range []string{"GeoLite2-Country", "GeoIP2-Country"} {
		t.Run(edition, func(t *testing.T) {
			g, policy := syntheticMaxMind(t, edition)
			review := syntheticMaxMindReview(t, g, policy)
			at := review.ReviewedAt
			limit := MaxMindRetentionLimit{review.Policy.GenerationSHA256, at + 10}
			required := []netip.Prefix{g.Networks[0].Network, g.Networks[4].Network}
			access, err := CheckMaxMindProtectedAccess(review, limit, required, at)
			if err != nil {
				t.Fatal(err)
			}
			plan := MaxMindSwitchPlan{
				TargetPolicy: access.PolicySHA256, RequiredSHA256: access.RequiredSHA256,
				TargetReviewedAt: at, TargetDeleteBy: limit.DeleteBy,
			}
			repeated := review
			repeated.ReviewedAt++
			repeated.Preview, err = PreviewMaxMindCountryPolicy(g, review.Policy, repeated.ReviewedAt)
			if err != nil || repeated.Preview.PolicySHA256 != plan.TargetPolicy {
				t.Fatal("expected the same policy at a different review time", err)
			}
			root, err := os.OpenRoot(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = root.Close() }()
			dir, err := root.Open(".")
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = dir.Close() }()
			for _, cause := range []string{"repeated review", "later deletion", "earlier deletion", "missing time", "missing deadline"} {
				t.Run(cause, func(t *testing.T) {
					candidate, target, retained := plan, review, limit
					switch cause {
					case "repeated review":
						target = repeated
					case "later deletion":
						retained.DeleteBy++
					case "earlier deletion":
						retained.DeleteBy--
					case "missing time":
						candidate.TargetReviewedAt = 0
					case "missing deadline":
						candidate.TargetDeleteBy = 0
					}
					clock := func() int64 {
						t.Fatal("unapproved time reached the projection check")
						return at + 2
					}
					local, change, err := candidate.CheckLocal(dir, target, retained, required, clock)
					if err == nil || local != (MaxMindLocalAccess{}) || change != (MaxMindSwitch{}) {
						t.Fatal("changed review or retention returned partial results")
					}
				})
			}
		})
	}
}

func TestMaxMindLocalPlansRejectChangedRetention(t *testing.T) {
	for _, edition := range []string{"GeoLite2-Country", "GeoIP2-Country"} {
		t.Run(edition, func(t *testing.T) {
			older, newer := syntheticMaxMindRefresh(t, edition)
			start := newer.ReviewedAt + 1
			a := MaxMindRetentionLimit{older.Policy.GenerationSHA256, start + 10}
			b := MaxMindRetentionLimit{newer.Policy.GenerationSHA256, start + 20}
			scope := []netip.Prefix{newer.Generation.Networks[0].Network}
			access, err := CheckMaxMindProtectedAccess(newer, b, scope, start)
			if err != nil {
				t.Fatal(err)
			}
			refresh := MaxMindRefreshPlan{
				PreviousPolicy: older.Preview.PolicySHA256, NextPolicy: newer.Preview.PolicySHA256,
				RequiredSHA256: access.RequiredSHA256, PreviousReviewedAt: older.ReviewedAt, TargetReviewedAt: newer.ReviewedAt,
				PreviousDeleteBy: a.DeleteBy, TargetDeleteBy: b.DeleteBy,
			}
			reverse := recoveryPlan("rollback", newer, older, start)
			reverse.ValidUntil = start + 5
			reverse.PreviousDeleteBy, reverse.TargetDeleteBy = b.DeleteBy, a.DeleteBy
			if _, err := CompareRetainedMaxMindRecovery(newer, older, reverse, b, a, start); err != nil {
				t.Fatal(err)
			}
			dir, err := os.Open(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = dir.Close() }()
			unexpected := func() int64 {
				t.Fatal("refresh started after its retention decision changed")
				return 0
			}
			for _, delta := range []int64{-1, 1} {
				for _, limit := range []*MaxMindRetentionLimit{&a, &b} {
					limit.DeleteBy += delta
					// Both changed limits still permit the original comparison window.
					if _, err := CompareRetainedMaxMindRefresh(older, newer, a, b, start); err != nil {
						t.Fatal("fixture no longer permits a new review", err)
					}
					local, result, err := refresh.CheckLocal(dir, older, newer, a, b, scope, unexpected)
					if err == nil || result != (MaxMindRetainedRefresh{}) || local != (MaxMindLocalAccess{}) {
						t.Fatal("retained refresh ignored an altered deletion deadline")
					}
					if got, err := CompareRetainedMaxMindRecovery(newer, older, reverse, b, a, start); err == nil || got != (MaxMindRecovery{}) {
						t.Fatal("rollback accepted a changed retention decision")
					}
					limit.DeleteBy -= delta
				}
			}
		})
	}
}
