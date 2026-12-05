//go:build linux

package system

import (
	"bytes"
	"context"
	"errors"
	"os"

	"syswarden-cli/config"
)

const rpmRescueReturnRecordLimit = 64 << 10

type rpmRescueSignedReturn struct {
	ControllerRequest  string `json:"controller_request"`
	ControllerResponse string `json:"controller_response"`
}

type rpmRescueReturnRecord struct {
	Schema                   string `json:"schema"`
	ExecutionSHA256          string `json:"execution_sha256"`
	Mode                     string `json:"mode"`
	RuntimeActivationPending bool   `json:"runtime_activation_pending"`
	PendingSHA256            string `json:"pending_sha256"`
	OrdinaryReview           []byte `json:"ordinary_review"`
	ColdProtectionSHA256     string `json:"cold_protection_sha256"`
	rpmRescueSignedReturn
}

func recordRPMRescueReturn(ctx context.Context, d *pinnedServiceDirectory, execution, pending, scope, cold string, machine rpmRescueMachine, ordinary rpmRescuePreparation, recheck func() error) (_ string, result error) {
	ordinaryBytes, err := apkExecutionJSON(ordinary)
	if err != nil {
		return "", err
	}
	record := rpmRescueReturnRecord{
		Schema: "syswarden-rpm-rescue-return-closed/v1", ExecutionSHA256: execution, Mode: "stopped-target",
		RuntimeActivationPending: true, PendingSHA256: pending, OrdinaryReview: ordinaryBytes, ColdProtectionSHA256: cold,
	}
	port, err := openRPMRescueSessionPort()
	if err != nil {
		return "", err
	}
	defer func() { result = errors.Join(result, port.Close()) }()
	request, err := (rpmRescueReturnBinding{execution, pending, cold}).challenge("return", machine, ordinary.Native, scope)
	if err != nil {
		return "", err
	}
	if _, err := exchangeRPMRescueSessionWire(ctx, port, request, ordinary.ControllerSHA256, &record.rpmRescueSignedReturn); err != nil {
		return "", err
	}
	raw, err := apkExecutionJSON(record)
	if err != nil {
		return "", err
	}
	return publishRPMRescueReturn(ctx, d, raw, record, recheck)
}

func publishRPMRescueReturn(ctx context.Context, d *pinnedServiceDirectory, raw []byte, record rpmRescueReturnRecord, recheck func() error) (string, error) {
	const name = "terminal-closed.json"
	guard := func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := attestRetainedDirectoryParent(d.root.Name(), d, false); err != nil {
			return err
		}
		return recheck()
	}
	readClosed := func() (string, error) {
		existing, err := readAPKTransitionBytes(d, name, rpmRescueReturnRecordLimit)
		if err != nil {
			return "", err
		}
		var prior rpmRescueReturnRecord
		if err := decodeAPKTransitionJSON(existing, &prior); err != nil {
			return "", err
		}
		if prior.ExecutionSHA256 != record.ExecutionSHA256 || prior.PendingSHA256 != record.PendingSHA256 || prior.ColdProtectionSHA256 != record.ColdProtectionSHA256 || !bytes.Equal(prior.OrdinaryReview, record.OrdinaryReview) {
			return "", errors.New("retained RPM closure belongs to a different return")
		}
		if err := config.ValidateRPMRescueReturnClosure(d.root, record.ExecutionSHA256, existing, 0, 0); err != nil {
			return "", err
		}
		if err := guard(); err != nil {
			return "", err
		}
		return apkTransitionDigest(existing), d.sync()
	}
	if err := guard(); err != nil {
		return "", err
	}
	if _, err := d.root.Lstat(name); err == nil {
		return readClosed()
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	if err := config.ValidateRPMRescueReturnClosure(d.root, record.ExecutionSHA256, raw, 0, 0); err != nil {
		return "", err
	}
	if err := publishPrivateTerminalRecord(d, name, raw, rpmRescueReturnRecordLimit, "RPM rescue return record", guard); err != nil {
		return "", err
	}
	return readClosed()
}
