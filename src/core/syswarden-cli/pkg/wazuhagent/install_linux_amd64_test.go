//go:build linux && amd64

package wazuhagent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

type firstInstallFixture struct {
	t              *testing.T
	engine         installer
	clock          time.Time
	scope          Scope
	host           Host
	request        []byte
	token          string
	dir, activeDir string
	input          string
	file           *os.File
	calls          []string
	preflight      func() error
	apply          func() error
	guardErr       error
	pristineErr    error
	inspectErr     error
}

func newFirstInstall(t *testing.T, family string) *firstInstallFixture {
	t.Helper()
	return newFirstInstallWithPolicy(t, family, strings.Repeat("a", 64))
}

func newFirstInstallWithPolicy(t *testing.T, family, policy string) *firstInstallFixture {
	t.Helper()
	return newFirstInstallWithScope(t, family, Scope{Policy: policy, Host: strings.Repeat("b", 64), Absence: strings.Repeat("c", 64)})
}

func newFirstInstallWithScope(t *testing.T, family string, scope Scope) *firstInstallFixture {
	t.Helper()
	f := &firstInstallFixture{
		t: t, clock: time.Date(2026, 11, 18, 12, 1, 0, 0, time.UTC),
		scope: scope,
		host:  Host{Family: family, query: fixtureQueryIdentity(), Platform: map[string]string{"deb": "debian-13", "rpm": "almalinux-10"}[family]},
		dir:   t.TempDir(), input: filepath.Join(t.TempDir(), "operator-private-input"),
	}
	f.activeDir = f.dir
	if err := os.WriteFile(f.input, []byte("fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	plan, err := makeReview(f.scope, f.host, f.clock)
	if err != nil {
		t.Fatal(err)
	}
	f.request, err = json.Marshal(plan)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(f.request)
	f.token = hex.EncodeToString(sum[:])
	f.engine = installer{
		inspect:       func(context.Context) (Host, error) { return f.host, f.inspectErr },
		currentInputs: func(h Host) bool { return h.release == f.host.release && h.query == f.host.query },
		service:       func(context.Context) string { return unknownService },
		guard:         func(context.Context) error { return f.guardErr },
		pristine:      func(context.Context, string) error { return f.pristineErr },
		now:           func() time.Time { return f.clock },
		stage:         func() (*os.File, error) { return os.Open(f.activeDir) },
		copy: func(dir *os.File, a artifact, uid uint32) (*os.File, error) {
			if dir.Name() != f.dir || a != plan.Archive || uid != 0 {
				t.Fatal("snapshot requested for an unreviewed archive")
			}
			file, err := os.Open(f.input)
			f.file = file
			return file, err
		},
		run: func(_ context.Context, reviewed review, file *os.File, check bool, confirm func() error) error {
			if reviewed != plan || reviewed.Family != family || file == nil || file != f.file {
				t.Fatal("unexpected package family or descriptor")
			}
			if _, err := file.Stat(); err != nil {
				t.Fatal(err)
			}
			if check {
				f.calls = append(f.calls, "check")
				f.assertFiles()
				if f.preflight != nil {
					return f.preflight()
				}
				return nil
			}
			if err := confirm(); err != nil {
				return err
			}
			f.calls = append(f.calls, "apply")
			f.assertFiles(intentName)
			if f.apply != nil {
				return f.apply()
			}
			f.host.Version, f.host.ConfigPresent = nativeVersion, true
			return nil
		},
	}
	return f
}

func (f *firstInstallFixture) attempt(ctx context.Context, token string) (string, error) {
	f.t.Helper()
	var output strings.Builder
	err := f.engine.execute(ctx, &output, f.scope, token)
	visible := output.String()
	if err != nil {
		visible += err.Error()
	}
	for _, private := range []string{f.dir, f.activeDir, f.input, filepath.Base(f.input), staging, f.scope.Policy, f.scope.Host, f.scope.Absence} {
		if strings.Contains(visible, private) {
			f.t.Fatal("operator output disclosed a private path or review binding")
		}
	}
	if f.file != nil {
		if _, statErr := f.file.Stat(); statErr == nil {
			f.t.Fatal("archive descriptor left open")
		}
	}
	return output.String(), err
}

func (f *firstInstallFixture) assertFiles(names ...string) {
	f.t.Helper()
	entries, err := os.ReadDir(f.dir)
	if err != nil || len(entries) != len(names) {
		f.t.Fatalf("unexpected recovery directory contents %v, %v", entries, err)
	}
	for _, name := range names {
		info, err := os.Lstat(filepath.Join(f.dir, name))
		if err != nil || info.Mode() != 0600 {
			f.t.Fatalf("expected private regular record %s", name)
		}
		if name == intentName {
			raw, err := fixtureRoot(f.t, f.dir).ReadFile(name)
			if err != nil || !bytes.Equal(raw, f.request) {
				f.t.Fatal("intent differs from reviewed bytes")
			}
		}
	}
}

func TestFirstInstallReviewScopeAndTime(t *testing.T) {
	f := newFirstInstall(t, "deb")
	for _, value := range []string{"", strings.Repeat("0", 64), strings.Repeat("D", 64), strings.Repeat("z", 64), strings.Repeat("a", 62)} {
		for _, scope := range []Scope{{value, f.scope.Host, f.scope.Absence}, {f.scope.Policy, value, f.scope.Absence}, {f.scope.Policy, f.scope.Host, value}} {
			if _, err := makeReview(scope, f.host, f.clock); err == nil {
				t.Fatal("accepted invalid scope")
			}
		}
	}
	for _, host := range []Host{{Family: "deb"}, {Family: "apk", Platform: "alpine"}, {Family: "deb", Platform: "rhel-10", Version: "", ConfigPresent: false}, {Family: "rpm", Platform: "ubuntu-24.04", Version: "", ConfigPresent: false},
		{Family: "deb", Platform: "private-path", Version: "", ConfigPresent: false}, {Family: "deb", Platform: "debian-13", Version: "", ConfigPresent: true}, {Family: "deb", Platform: "debian-13", Version: nativeVersion, ConfigPresent: false}} {
		if _, err := makeReview(f.scope, host, f.clock); err == nil {
			t.Fatalf("admitted host without verified absence %+v", host)
		}
	}
	if _, err := makeReview(f.scope, f.host, time.Unix(0, 0)); err == nil {
		t.Fatal("accepted unavailable clock")
	}
	plan, err := makeReview(f.scope, f.host, f.clock.Add(8*time.Minute))
	if err != nil || plan.ValidUntil != f.clock.Add(9*time.Minute).Unix() || plan.Scope != f.scope ||
		plan.Version != "5.0.0-1" || plan.Package != "wazuh-agent" || plan.Platform != f.host.Platform {
		t.Fatalf("unexpected plan %+v, %v", plan, err)
	}
	raw, digest, err := plan.encode()
	if err != nil || digest != f.token || !bytes.Equal(raw, f.request) {
		t.Fatal("review changed inside its validity window")
	}
}

func TestFirstInstallPreviewAndExactApproval(t *testing.T) {
	for _, family := range []string{"deb", "rpm"} {
		t.Run(family, func(t *testing.T) {
			f := newFirstInstall(t, family)
			text, err := f.attempt(t.Context(), "")
			archive, _ := approved(family)
			if err != nil || !strings.Contains(text, "--approve-plan "+f.token) || !strings.Contains(text, archive.Source) ||
				!strings.Contains(text, archive.SHA512) || f.file == nil || len(f.calls) != 0 || f.host.Version != "" {
				t.Fatal("preview was incomplete or caused a native action", err)
			}
			f.assertFiles()
			text, err = f.attempt(t.Context(), f.token)
			if err != nil || !slices.Equal(f.calls, []string{"check", "apply"}) || !strings.Contains(text, "installed") {
				t.Fatal("exact approval did not complete once", f.calls, err)
			}
			f.assertFiles(intentName, outcomeName)
			raw, err := fixtureRoot(t, f.dir).ReadFile(outcomeName)
			var result struct {
				Schema, RequestSHA256                string
				Agent                                Host
				EnrollmentVerified, DeliveryVerified *bool
			}
			// Only the public agent facts belong in the persisted result.
			expected := f.host
			expected.query = fileIdentity{}
			if err != nil || json.Unmarshal(raw, &result) != nil || result.Schema != "syswarden.wazuh-agent-result.v1" ||
				result.RequestSHA256 != f.token || result.Agent != expected || result.EnrollmentVerified == nil || *result.EnrollmentVerified ||
				result.DeliveryVerified == nil || *result.DeliveryVerified {
				t.Fatal("result omitted its binding or claimed unverified effects")
			}
			f.clock = f.clock.Add(time.Hour)
			text, err = f.attempt(t.Context(), "")
			if err != nil || !strings.Contains(text, "already registered") || !slices.Equal(f.calls, []string{"check", "apply"}) {
				t.Fatal("completed records unexpectedly authorized another action or expired", err)
			}
			f.assertFiles(intentName, outcomeName)
		})
	}
}

func TestFirstInstallRejectsStalePreview(t *testing.T) {
	for _, change := range []string{"expired", "guard", "existing agent", "directory", "intent", "outcome", "prerequisite", "canceled"} {
		t.Run(change, func(t *testing.T) {
			f := newFirstInstall(t, "deb")
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			copyArchive := f.engine.copy
			f.engine.copy = func(dir *os.File, a artifact, uid uint32) (*os.File, error) {
				file, err := copyArchive(dir, a, uid)
				switch change {
				case "expired":
					f.clock = f.clock.Add(9 * time.Minute)
				case "guard":
					f.guardErr = os.ErrPermission
				case "existing agent":
					f.host.Version, f.host.ConfigPresent = nativeVersion, true
				case "directory":
					f.activeDir = t.TempDir()
				case "intent", "outcome":
					name := intentName
					if change == "outcome" {
						name = outcomeName
					}
					if err := fixtureRoot(t, f.dir).WriteFile(name, []byte("other request"), 0600); err != nil {
						t.Fatal(err)
					}
				case "prerequisite":
					f.pristineErr = os.ErrExist
				case "canceled":
					cancel()
				}
				return file, err
			}
			text, err := f.attempt(ctx, "")
			if err == nil || f.file == nil || len(f.calls) != 0 || strings.Contains(text, "--approve-plan") || strings.Contains(text, f.token) {
				t.Fatal("stale preview issued a plan or reached native execution")
			}
		})
	}
}

func TestFirstInstallRejectsStaleApproval(t *testing.T) {
	for _, change := range []string{"policy", "host", "absence", "expired", "case", "suffix", "platform"} {
		t.Run(change, func(t *testing.T) {
			f := newFirstInstall(t, "deb")
			token := f.token
			other := strings.Repeat("e", 64)
			switch change {
			case "policy":
				f.scope.Policy = other
			case "host":
				f.scope.Host = other
			case "absence":
				f.scope.Absence = other
			case "expired":
				f.clock = f.clock.Add(9 * time.Minute)
			case "case":
				token = strings.ToUpper(token)
			case "suffix":
				token += " "
			case "platform":
				f.host.Platform = "ubuntu-24.04"
			}
			if _, err := f.attempt(t.Context(), token); !errors.Is(err, errStale) || len(f.calls) != 0 {
				t.Fatal("stale approval reached native execution", err)
			}
			f.assertFiles()
		})
	}
}

func TestFirstInstallPreservesExistingAgents(t *testing.T) {
	for _, agent := range []Host{
		{Family: "deb", Platform: "debian-13", Version: "4.14.2-1", ConfigPresent: true}, {Family: "deb", Platform: "debian-13", Version: nativeVersion, ConfigPresent: false},
		{Family: "deb", Platform: "debian-13", Version: nativeVersion, ConfigPresent: true}, {Family: "deb", Platform: "debian-13", Version: "", ConfigPresent: true},
	} {
		f := newFirstInstall(t, "deb")
		f.host = agent
		for _, token := range []string{"", f.token} {
			text, err := f.attempt(t.Context(), token)
			noOp := token == "" && agent.ConfigPresent && agent.Version == nativeVersion
			if (err == nil) != noOp || noOp && !strings.Contains(text, "already registered") ||
				len(f.calls) != 0 || f.file != nil || f.host != agent {
				t.Fatalf("existing state changed or went unreported %+v, %v", agent, err)
			}
			f.assertFiles()
		}
	}
}

func TestFirstInstallPreservedWithoutStage(t *testing.T) {
	f := newFirstInstall(t, "rpm")
	f.host.Version, f.host.ConfigPresent = nativeVersion, true
	f.engine.stage = func() (*os.File, error) { return nil, os.ErrNotExist }
	text, err := f.attempt(t.Context(), "")
	if err != nil || !strings.Contains(text, "already registered") || f.file != nil || len(f.calls) != 0 {
		t.Fatal("administrator installation requires no staging directory", err)
	}
	f.engine.stage = func() (*os.File, error) { return nil, os.ErrPermission }
	if _, err := f.attempt(t.Context(), ""); err == nil {
		t.Fatal("inaccessible recovery records treated as absent")
	}
}

func TestFirstInstallPreflightRefusal(t *testing.T) {
	rejected := errors.New("refused")
	for _, cause := range []string{"native", "cancel", "expiry", "stage", "package", "guard", "pristine", "inspection"} {
		t.Run(cause, func(t *testing.T) {
			f := newFirstInstall(t, "deb")
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			want := errStale
			f.preflight = func() error {
				switch cause {
				case "native":
					want = rejected
					return rejected
				case "cancel":
					want = context.Canceled
					cancel()
				case "expiry":
					f.clock = f.clock.Add(9 * time.Minute)
				case "stage":
					f.activeDir = t.TempDir()
				case "package":
					f.host.Version, f.host.ConfigPresent = nativeVersion, true
				case "guard":
					want, f.guardErr = rejected, rejected
				case "pristine":
					want, f.pristineErr = rejected, rejected
				case "inspection":
					f.inspectErr = rejected
				}
				return nil
			}
			if _, err := f.attempt(ctx, f.token); !errors.Is(err, want) || !slices.Equal(f.calls, []string{"check"}) {
				t.Fatalf("preflight failed to stop installation: %v, %v", f.calls, err)
			}
			f.assertFiles()
		})
	}
}

func TestFirstInstallCanceledAfterNativeSuccessPreservesVerifiedPair(t *testing.T) {
	f := newFirstInstall(t, "deb")
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	f.apply = func() error {
		f.host.Version, f.host.ConfigPresent = nativeVersion, true
		cancel()
		return nil
	}
	f.engine.guard = func(ctx context.Context) error { return ctx.Err() }
	if _, err := f.attempt(ctx, f.token); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected cancellation, got %v", err)
	}
	f.assertFiles(intentName, outcomeName)
	if _, err := f.attempt(t.Context(), ""); err != nil || !slices.Equal(f.calls, []string{"check", "apply"}) {
		t.Fatal("canceled operation was not reconciled", err)
	}
}

func TestFirstInstallPendingAfterIntent(t *testing.T) {
	for _, cause := range []string{"guard", "native", "registered then interrupted", "stage", "no effect", "missing config", "wrong version", "wrong platform", "inspection", "cancel"} {
		t.Run(cause, func(t *testing.T) {
			f := newFirstInstall(t, "rpm")
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			before := f.host
			interrupted := errors.New("interrupted")
			expectedCalls := []string{"check", "apply"}
			if cause == "guard" {
				expectedCalls = []string{"check"}
				f.engine.guard = func(context.Context) error {
					if _, err := os.Stat(filepath.Join(f.dir, intentName)); err == nil {
						return interrupted
					}
					return nil
				}
			}
			f.apply = func() error {
				switch cause {
				case "native":
					return interrupted
				case "no effect":
					return nil
				}
				f.host.Version, f.host.ConfigPresent = nativeVersion, true
				switch cause {
				case "registered then interrupted":
					return interrupted
				case "stage":
					f.activeDir = t.TempDir()
				case "missing config":
					f.host.ConfigPresent = false
				case "wrong version":
					f.host.Version = "5.0.0-2"
				case "wrong platform":
					f.host.Platform = "rhel-10"
				case "inspection":
					f.inspectErr = interrupted
				case "cancel":
					cancel()
					f.inspectErr = interrupted
				}
				return nil
			}
			text, err := f.attempt(ctx, f.token)
			if !errors.Is(err, errPending) || strings.Contains(text, " installed.") || !slices.Equal(f.calls, expectedCalls) {
				t.Fatalf("uncertain transaction reported as complete or retried: %v, %v", f.calls, err)
			}
			f.assertFiles(intentName)
			f.inspectErr = nil
			f.engine.guard = func(context.Context) error { return nil }
			if cause == "registered then interrupted" {
				if _, err := f.attempt(t.Context(), ""); !errors.Is(err, errPending) {
					t.Fatal("registered package hid pending intent", err)
				}
			}
			if cause == "stage" {
				entries, err := os.ReadDir(f.activeDir)
				if err != nil || len(entries) != 0 {
					t.Fatal("transaction wrote records to a substituted directory")
				}
				f.activeDir = f.dir
			}
			f.host = before
			for _, approval := range []string{"", f.token} {
				if _, err := f.attempt(t.Context(), approval); !errors.Is(err, errPending) || !slices.Equal(f.calls, expectedCalls) {
					t.Fatal("interrupted operation was retried or rolled back", f.calls, err)
				}
			}
			f.assertFiles(intentName)
		})
	}
}

func TestFirstInstallRecoveryRecordRaces(t *testing.T) {
	for _, name := range []string{intentName, outcomeName} {
		t.Run(name, func(t *testing.T) {
			f := newFirstInstall(t, "deb")
			path := filepath.Join(f.dir, name)
			f.preflight = func() error {
				return fixtureRoot(t, filepath.Dir(path)).WriteFile(filepath.Base(path), []byte("other request"), 0600)
			}
			if _, err := f.attempt(t.Context(), f.token); !errors.Is(err, errPending) || !slices.Equal(f.calls, []string{"check"}) {
				t.Fatal("concurrent record did not block installation", err)
			}
			raw, err := fixtureRoot(t, filepath.Dir(path)).ReadFile(filepath.Base(path))
			if err != nil || string(raw) != "other request" {
				t.Fatal("replaced a concurrent recovery record")
			}
		})
	}
}

func TestFirstInstallRecordsFailClosed(t *testing.T) {
	root := t.TempDir()
	dir, err := os.Open(filepath.Clean(root))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = dir.Close() })
	if recorded(dir, intentName) {
		t.Fatal("unexpected intent")
	}
	original, err := retain(dir, intentName, []byte("original"))
	if err != nil || !recorded(dir, intentName) {
		t.Fatal("intent creation or observation failed")
	}
	defer func() { _ = original.file.Close() }()
	if _, err := retain(dir, intentName, []byte("replacement")); !errors.Is(err, errPending) {
		t.Fatal("existing intent accepted for overwrite")
	}
	raw, err := fixtureRoot(t, root).ReadFile(intentName)
	if err != nil || string(raw) != "original" {
		t.Fatal("original recovery record changed")
	}
	missing := filepath.Join(root, "unrelated")
	if err := os.Symlink(missing, filepath.Join(root, outcomeName)); err != nil {
		t.Fatal(err)
	}
	if _, err := retain(dir, outcomeName, raw); !recorded(dir, outcomeName) || !errors.Is(err, errPending) {
		t.Fatal("dangling link accepted as absent")
	}
	if _, err := os.Lstat(missing); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("record creation followed a symlink")
	}
	if err := dir.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := retain(dir, intentName, raw); !recorded(dir, "unknown") || !errors.Is(err, errPending) {
		t.Fatal("inaccessible directory accepted as empty")
	}
}

func TestFirstInstallRejectsChangedIntentBeforeDispatch(t *testing.T) {
	f := newFirstInstall(t, "deb")
	path := filepath.Join(f.dir, intentName)
	changed := false
	f.engine.guard = func(context.Context) error {
		if changed {
			return nil
		}
		raw, err := fixtureRoot(t, filepath.Dir(path)).ReadFile(filepath.Base(path))
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if err != nil || !bytes.Equal(raw, f.request) {
			t.Fatal("missing or unexpected original intent")
		}
		if err := fixtureRoot(t, filepath.Dir(path)).WriteFile(filepath.Base(path), []byte("changed"), 0600); err != nil {
			t.Fatal(err)
		}
		changed = true
		return nil
	}
	if _, err := f.attempt(t.Context(), f.token); !changed || !errors.Is(err, errPending) || !slices.Equal(f.calls, []string{"check"}) {
		t.Fatal("modified intent reached installation", f.calls, err)
	}
	if raw, err := fixtureRoot(t, filepath.Dir(path)).ReadFile(filepath.Base(path)); err != nil || string(raw) != "changed" {
		t.Fatal("changed recovery record was overwritten")
	}
	if _, err := os.Lstat(filepath.Join(f.dir, outcomeName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("outcome exists for a refused installation")
	}
}

func TestFirstInstallEarlyRefusal(t *testing.T) {
	for _, cause := range []string{"guard", "inspection", "pristine", "stage", "archive"} {
		t.Run(cause, func(t *testing.T) {
			f := newFirstInstall(t, "deb")
			switch cause {
			case "guard":
				f.guardErr = os.ErrPermission
			case "inspection":
				f.inspectErr = os.ErrPermission
			case "pristine":
				f.pristineErr = os.ErrExist
			case "stage":
				f.engine.stage = func() (*os.File, error) { return nil, os.ErrNotExist }
			case "archive":
				f.engine.copy = func(*os.File, artifact, uint32) (*os.File, error) { return nil, os.ErrPermission }
			}
			for _, approval := range []string{"", f.token} {
				text, err := f.attempt(t.Context(), approval)
				if err == nil || len(f.calls) != 0 || f.file != nil || strings.Contains(text, "--approve-plan") {
					t.Fatal("failed admission issued approval or reached execution")
				}
				f.assertFiles()
			}
		})
	}
}

func fixtureRoot(t *testing.T, dir string) *os.Root {
	t.Helper()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	return root
}
