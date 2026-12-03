//go:build linux && amd64

package system

import (
	"context"
	"os"
	"testing"

	"syswarden-cli/config"
)

func TestAPKPretransactionAbsenceRequiresFixedReceivedOriginals(t *testing.T) {
	for _, kind := range []string{"nil-context", "cancelled", "alternate-root", "missing-originals"} {
		t.Run(kind, func(t *testing.T) {
			ctx, host := t.Context(), "/"
			switch kind {
			case "nil-context":
				ctx = nil
			case "cancelled":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			case "alternate-root":
				host = t.TempDir()
			}
			owner, err := prepareAPKRemovalPretransactionManagerWithActivationAbsence(ctx, host, nil, nil, apkNativeProcess{}, apkRemovalBarrierPlan{}, nil, nil, nil)
			if err == nil || owner != nil {
				t.Fatal("unreceived or non-production inputs reached policy capture")
			}
			if host != "/" {
				names, err := os.ReadDir(host)
				if err != nil || len(names) != 0 {
					t.Fatal("fixed-root refusal wrote state", err)
				}
			}
		})
	}
}

func TestAPKPretransactionAbsenceCannotSubstituteMissingTypedCustody(t *testing.T) {
	for _, kind := range []string{"missing", "empty-type"} {
		t.Run(kind, func(t *testing.T) {
			owner := &apkRemovalPretransactionManager{
				preparation: &apkRemovalDormantPreparation{host: "/"},
				startup:     &apkRemovalStartupCustody{}, absenceAttempted: true,
			}
			if kind == "empty-type" {
				owner.absence = &config.ActivationAbsence{}
			}
			if err := owner.Revalidate(t.Context()); err == nil || !owner.failed || owner.closed {
				t.Fatal("missing actual custody was accepted or implicitly closed", err)
			}
			if err := owner.AcquireManager(t.Context()); err == nil || owner.store != nil {
				t.Fatal("failed absence custody created a receipt store", err)
			}
			if err := owner.CloseAfterReaping(t.Context()); err == nil || owner.closed {
				t.Fatal("missing original roles were accepted as reaped", err)
			}
		})
	}
}

func TestAPKPretransactionAbsenceCaptureRequiresLiveContext(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	for _, value := range []context.Context{nil, ctx} {
		if owner, err := captureAPKRemovalActivationAbsence(value); err == nil || owner != nil {
			t.Fatal("interrupted acquisition reached the fixed configuration root")
		}
	}
}
