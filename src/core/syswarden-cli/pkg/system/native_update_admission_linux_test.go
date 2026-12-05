//go:build linux

package system

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestNativeUpdateProductionObservationRefusesUnqualifiedRPMBeforeCallbacks(t *testing.T) {
	for _, after := range []bool{false, true} {
		for _, mode := range []string{"active", "inactive"} {
			plan := &nativeUpdatePreparation{Format: packageFormatRPM, Mode: mode}
			nft := func(context.Context) (string, error) {
				t.Fatal("unqualified RPM observation reached host protection")
				return "", errors.New("unexpected host callback")
			}
			observed, err := observeNativeUpdate(context.Background(), plan, after, nft)
			if !errors.Is(err, errNativeUpdateRPMUnavailable) || !reflect.DeepEqual(observed, nativeUpdateObservation{}) {
				t.Fatalf("unqualified RPM entered observation: mode=%s after=%t result=%+v error=%v", mode, after, observed, err)
			}
			if _, err := stableNativeUpdateObservation(context.Background(), plan, after, nft); !errors.Is(err, errNativeUpdateRPMUnavailable) {
				t.Fatalf("stable observer bypassed RPM admission: %v", err)
			}
		}
	}
}

func TestNativeUpdateProductionObservationRejectsMissingOrUnknownPlan(t *testing.T) {
	nft := func(context.Context) (string, error) {
		t.Fatal("invalid plan reached host protection")
		return "", errors.New("unexpected host callback")
	}
	for _, plan := range []*nativeUpdatePreparation{nil, {}, {Format: "apk"}, {Format: "unknown"}} {
		observed, err := observeNativeUpdate(context.Background(), plan, false, nft)
		if err == nil || !reflect.DeepEqual(observed, nativeUpdateObservation{}) {
			t.Fatalf("invalid plan entered observation: result=%+v error=%v", observed, err)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := observeNativeUpdate(ctx, &nativeUpdatePreparation{Format: packageFormatDEB}, false, nft); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled observation reached host inputs: %v", err)
	}
}

func TestNativeUpdatePublicFormatAdmissionPreservesDEB(t *testing.T) {
	if err := admitNativeUpdateFormat(packageFormatDEB); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(admitNativeUpdateFormat(packageFormatRPM), errNativeUpdateRPMUnavailable) {
		t.Fatal("RPM public route was admitted")
	}
	for _, format := range []string{"", "apk", "unknown"} {
		if admitNativeUpdateFormat(format) == nil {
			t.Fatalf("unknown public format admitted: %q", format)
		}
	}
}

func TestNativeUpdatePreparationAcquiresJournalOnlyForAnAdmittedSource(t *testing.T) {
	for _, state := range []string{"rpm", "first-read-error", "deb", "changed-name", "changed-format", "locked-read-error"} {
		t.Run(state, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "journal")
			failure := errors.New("source inspection failed")
			var pinned *pinnedServiceDirectory
			reads := 0
			inspect := func(context.Context) (string, string, error) {
				reads++
				if reads == 1 {
					if pinned != nil {
						t.Fatal("initial inspection already owns the journal")
					}
					switch state {
					case "rpm":
						return "syswarden", packageFormatRPM, nil
					case "first-read-error":
						return "", "", failure
					}
				} else {
					if reads != 2 || pinned == nil {
						t.Fatal("confirmation did not run under journal custody")
					}
					switch state {
					case "changed-name":
						return "syswarden-base", packageFormatDEB, nil
					case "changed-format":
						return "syswarden", packageFormatRPM, nil
					case "locked-read-error":
						return "", "", failure
					}
				}
				return "syswarden", packageFormatDEB, nil
			}
			open := func(create bool) (*pinnedServiceDirectory, error) {
				if !create || reads != 1 {
					t.Fatal("journal opened outside the two inspections")
				}
				if err := os.Mkdir(path, 0700); err != nil {
					t.Fatal(err)
				}
				root, err := os.OpenRoot(path)
				if err != nil {
					t.Fatal(err)
				}
				file, err := root.Open(".")
				if err != nil {
					t.Fatal(errors.Join(err, root.Close()))
				}
				pinned = &pinnedServiceDirectory{root: root, file: file}
				return pinned, nil
			}
			got, name, format, err := openAdmittedNativeUpdateRoot(t.Context(), inspect, open, nil)
			if state == "deb" {
				if err != nil || reads != 2 || got == nil || got != pinned || name != "syswarden" || format != packageFormatDEB {
					t.Fatal("unchanged DEB registration lost its journal", err)
				}
				if err := closeAPKExecutionDirectory(got); err != nil {
					t.Fatal(err)
				}
				return
			}
			if err == nil || got != nil || name != "" || format != "" {
				t.Fatal("failed inspection returned preparation custody")
			}
			if (state == "rpm" || state == "changed-format") && !errors.Is(err, errNativeUpdateRPMUnavailable) || (state == "first-read-error" || state == "locked-read-error") && !errors.Is(err, failure) {
				t.Fatal("source inspection lost its refusal", err)
			}
			if state == "rpm" || state == "first-read-error" {
				if _, err := os.Lstat(path); reads != 1 || !errors.Is(err, os.ErrNotExist) {
					t.Fatal("unsupported or unreadable source created a journal")
				}
				return
			}
			if reads != 2 || pinned == nil {
				t.Fatal("changed registration missed locked revalidation")
			}
			if _, err := pinned.file.Stat(); !errors.Is(err, os.ErrClosed) {
				t.Fatal("failed revalidation retained the journal", err)
			}
		})
	}
}
