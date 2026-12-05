//go:build linux && amd64

package system

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"syswarden-cli/config"
	"syswarden-cli/pkg/cronstate"
)

// These associated data objects test refusal and no-authority behavior only.
// They contain no pidfds or actual leases and must never pass claimApply.
func apkPreparationApprovalDataFixture(t *testing.T) (*apkRemovalPreparationIntent, *apkRemovalConsumerCustody, apkRemovalPreparationScope) {
	t.Helper()
	scope := apkPreparationDataScope()
	scope.Schema = apkRemovalPreparationScopeSchema
	scope.Purpose = apkRemovalAbsentImagePurpose
	scope.BootID = "01234567-89ab-cdef-0123-456789abcdef"
	scope.Selected, _, _, _, _ = apkRemovalTestState("syswarden-base")
	scope.SourceVersion = scope.Selected.InstalledVersion
	scope.ManifestSHA256 = strings.Repeat("a", 64)
	scope.SignatureSHA256 = strings.Repeat("b", 64)
	scope.ArchiveSHA256 = strings.Repeat("c", 64)
	scope.ActivationAbsence = strings.Repeat("d", 64)
	scope.Runtime = apkRemovalProfileFixture()
	scope.Services = preparationServiceParserFixture()
	scope.World = apkLauncherPayloadFile{Path: "etc/apk/world", Identity: apkTransitionIdentity{Inode: 20}, SHA256: strings.Repeat("e", 64)}
	scope.Database = apkLauncherPayloadFile{Path: "lib/apk/db/installed", Identity: apkTransitionIdentity{Inode: 21}, SHA256: strings.Repeat("f", 64)}
	_, approval, err := scope.canonical()
	if err != nil {
		t.Fatal(err)
	}
	_, _, record := apkPreparationRecordFixture()
	record.Operation, record.Approval = "apply", approval
	now, err := apkRemovalPreparationBootNano()
	if err != nil {
		t.Fatal(err)
	}
	record.DeadlineBootNano = now + time.Minute.Nanoseconds()
	p := &apkRemovalPreparationIntent{record: record, holder: apkNativeProcess{PID: os.Getpid()}}
	p.owner = p
	source := &apkRemovalLaunchSource{preparation: p}
	launch := &apkRemovalKeeperSupervisorLaunch{source: source}
	kept := &apkRemovalKeeperStoppedLock{launch: launch}
	c := &apkRemovalConsumerCustody{launch: launch, kept: kept, source: source, publication: &config.RemovalPublication{}, absence: &config.ActivationAbsence{}, cron: &cronstate.WriterLease{}}
	c.owner = c
	source.launch = launch
	launch.state = &apkRemovalKeeperSupervisorLaunchState{owner: launch, nativeLockOwner: kept, consumerOwner: c}
	kept.original = &apkRemovalStoppedOriginal{ready: true, transferred: true, consumers: c}
	entry := &apkRemovalKeeperEntryBootstrap{sourceOwner: source, keeper: p.holder}
	entry.owner = entry
	p.source, p.entry = source, entry
	return p, c, scope
}

func TestAPKPreparationAssessedMismatchConsumesOriginalBeforeEffects(t *testing.T) {
	p, c, scope := apkPreparationApprovalDataFixture(t)
	legacy := scope
	legacy.Purpose = "temporary-execution-fence-and-exact-restoration"
	_, approval, err := legacy.canonical()
	if err != nil {
		t.Fatal(err)
	}
	p.record.Approval = approval
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	err = p.refuseMismatchedAssessedScope(ctx, c, scope)
	if apkRemovalPreparationRefusalClass(err) != "scope-approval-mismatch" || !p.claimed || !p.failed || p.consumers != c || c.preparation != nil {
		t.Fatal("mismatch did not retain a consumed refusal without preparation effects", err)
	}
	_, p.record.Approval, err = scope.canonical()
	if err != nil {
		t.Fatal(err)
	}
	if err := p.refuseMismatchedAssessedScope(ctx, c, scope); err == nil {
		t.Fatal("failed comparison reused the original intent")
	}
	if err := p.claimApply(ctx, c, scope); err == nil || c.preparation != nil {
		t.Fatal("failed comparison acquired apply authority")
	}
}

func TestAPKPreparationFirstHookRequiresFreshRepositoryApproval(t *testing.T) {
	p, c, scope := apkPreparationApprovalDataFixture(t)
	scope.Purpose = apkRemovalFirstHookPurpose
	scope.NativeResume = true
	scope.Schema = "syswarden-apk-removal-preparation-scope/v2"
	historical := apkRemovalFirstHookScope{
		Producer:         "original-supervisor-fd3-interpreter-and-abort/v1",
		GatePath:         apkTransitionGateDirectory + "/" + apkRemovalGateName,
		SourceDescriptor: 3,
		NativeArguments:  []string{"/sbin/apk", "--no-network", "--no-logfile", "--no-cache", "--uvol-manager=none", "--interactive", "-v", "del", scope.Selected.PackageName},
		AbortOnly:        true,
	}
	for i, path := range []string{".", "etc", "etc/apk", apkTransitionGateDirectory, "lib", "lib/apk", "lib/apk/commit_hooks.d"} {
		historical.Hooks.Entries = append(historical.Hooks.Entries, apkTransitionHostEntry{
			Path: path, Identity: apkTransitionIdentity{Device: 2, Inode: uint64(20 + i), Mode: 0040755, Links: 2},
		})
	}
	scope.FirstHook = &historical
	oldBytes, err := apkExecutionJSON(scope)
	if err != nil {
		t.Fatal(err)
	}
	p.record.Approval = apkTransitionDigest(oldBytes)
	scope.Schema = apkRemovalFirstHookScopeSchema
	current := historical
	current.Producer = apkRemovalFirstHookProducerProfile
	current.NativeArguments, err = apkRemovalStoppedNativeArguments(scope.Selected.PackageName)
	if err != nil {
		t.Fatal(err)
	}
	scope.FirstHook = &current
	_, fresh, err := scope.canonical()
	if err != nil || fresh == p.record.Approval {
		t.Fatal("the fixed repository profile requires a distinct valid approval", err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	err = p.refuseMismatchedAssessedScope(ctx, c, scope)
	if apkRemovalPreparationRefusalClass(err) != "scope-approval-mismatch" || !p.failed || !p.claimed || c.preparation != nil {
		t.Fatal("historical approval must be consumed before any preparation effects", err)
	}
	freshIntent, freshCustody, _ := apkPreparationApprovalDataFixture(t)
	freshIntent.record.Approval = fresh
	if err := freshIntent.refuseMismatchedAssessedScope(ctx, freshCustody, scope); err != nil || freshIntent.claimed || freshCustody.preparation != nil {
		t.Fatal("a fresh invocation must reproduce the approval before claiming live custody", err)
	}
}

func TestAPKPreparationAssessedMatchGrantsNoClaimOrLiveAuthority(t *testing.T) {
	p, c, scope := apkPreparationApprovalDataFixture(t)
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	if err := p.refuseMismatchedAssessedScope(ctx, c, scope); err != nil {
		t.Fatal(err)
	}
	if p.claimed || p.failed || p.consumers != nil || c.preparation != nil {
		t.Fatal("matching data changed admission or preparation state")
	}
	if err := p.claimApply(ctx, c, scope); err == nil || !p.claimed || !p.failed || c.preparation != nil {
		t.Fatal("matching data bypassed the complete original live claim")
	}
}

func TestAPKPreparationAssessedComparisonRefusesInvalidOriginalInputs(t *testing.T) {
	for _, kind := range []string{"nil-intent", "copied-intent", "nil-context", "canceled", "unbounded", "expired", "invalid-record", "assess-operation", "nil-consumer", "foreign-source", "foreign-entry", "closed-consumer", "changed-holder", "invalid-scope"} {
		t.Run(kind, func(t *testing.T) {
			p, c, scope := apkPreparationApprovalDataFixture(t)
			original := p
			ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
			defer cancel()
			var checkCtx context.Context = ctx
			switch kind {
			case "nil-intent":
				p = nil
			case "copied-intent":
				p = &apkRemovalPreparationIntent{owner: original, record: original.record, source: original.source, entry: original.entry, holder: original.holder}
			case "nil-context":
				checkCtx = nil
			case "canceled":
				cancel()
			case "unbounded":
				checkCtx = context.Background()
			case "expired":
				p.record.DeadlineBootNano = 1
			case "invalid-record":
				p.record.Challenge = "saved-record"
			case "assess-operation":
				p.record.Operation = "assess"
			case "nil-consumer":
				c = nil
			case "foreign-source":
				p.source = &apkRemovalLaunchSource{}
			case "foreign-entry":
				p.entry = &apkRemovalKeeperEntryBootstrap{}
			case "closed-consumer":
				c.closed = true
			case "changed-holder":
				p.holder.PID++
			case "invalid-scope":
				scope.NativeResume = true
			}
			if err := p.refuseMismatchedAssessedScope(checkCtx, c, scope); err == nil {
				t.Fatal("invalid original inputs passed the comparison")
			}
			if kind == "copied-intent" && (original.claimed || original.failed || original.consumers != nil) {
				t.Fatal("copied intent changed its original owner")
			}
			if c != nil && c.preparation != nil {
				t.Fatal("comparison constructed preparation effects")
			}
		})
	}
}
