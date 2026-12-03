//go:build linux

package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"syswarden-cli/config"
	"syswarden-cli/pkg/sshpolicy"

	"github.com/spf13/cobra"
	"golang.org/x/sys/unix"
)

type sshCompletionOperation func(context.Context, string, string, string, sshpolicy.ActivationExchange) (sshpolicy.ActivationCompletion, error)
type sshExchangeRecoveryOperation func(context.Context, string, string, string, string, sshpolicy.ActivationExchange) (sshpolicy.ActivationCompletion, error)

func newSSHCompletionCommand(restored bool, operation sshCompletionOperation) *cobra.Command {
	return newSSHCompletionCommandWithRecovery(restored, operation, nil)
}

func newSSHCompletionCommandWithRecovery(restored bool, operation sshCompletionOperation, recoverExchange sshExchangeRecoveryOperation) *cobra.Command {
	var plan, recovery, enrollment, directoryPath, generation string
	name, expectedOperation := "activate", "activate"
	if restored {
		name, expectedOperation = "restore-accepted", "restore-original"
	}
	command := &cobra.Command{
		Use: name, Short: "Apply an explicitly approved SSH policy and verify its consumption and independent access",
		Long: "Apply only the exact reviewed plan on a qualified systemd SSH installation. Keep an independent administrative route open. The private exchange directory must be new and mode 0700. Review request.json independently, then atomically publish approved-request.sha256 with mode 0600. Transfer delivery.json to the independently administered controller and atomically return its signed receipt.json with mode 0600. Controller credentials must remain on the controller. Cancellation, timeout or incomplete evidence leaves recovery required; preserve all files and inspect the journal before recovery.",
		Args: cobra.NoArgs, SilenceUsage: true,
		RunE: func(cmd *cobra.Command, _ []string) (err error) {
			if flag := cmd.Flag("config"); flag != nil && flag.Changed {
				return errors.New("SSH completion uses fixed protected inputs and does not accept --config")
			}
			for _, digest := range []string{plan, enrollment} {
				if !sshRecoveryDigest.MatchString(digest) {
					return errors.New("SSH completion requires exact independently approved lowercase SHA-256 values")
				}
			}
			if restored && !sshRecoveryDigest.MatchString(recovery) {
				return errors.New("restoration requires a separate reviewed recovery SHA-256")
			}
			if (generation != "" || cmd.Flags().Changed("exchange-recovery-sha256")) && (!restored || recoverExchange == nil || !sshRecoveryDigest.MatchString(generation)) {
				return errors.New("restoration exchange recovery requires an exact reviewed generation SHA-256")
			}
			if operation == nil {
				return errors.New("SSH completion is unavailable")
			}
			if err := cmd.Context().Err(); err != nil {
				return err
			}
			if err := config.VerifyNativeUpdateDebt(cmd.Context()); err != nil {
				return err
			}
			directory, err := openSSHExchangeDirectory(directoryPath)
			if err != nil {
				return err
			}
			defer func() { err = errors.Join(err, directory.close()) }()
			for _, file := range []string{"request.json", "delivery.json", "approved-request.sha256", "receipt.json"} {
				if err := directory.requireAbsent(file); err != nil {
					return err
				}
			}
			requestFile, err := directory.reserve("request.json")
			if err != nil {
				return err
			}
			defer func() { err = errors.Join(err, requestFile.Close()) }()
			deliveryFile, err := directory.reserve("delivery.json")
			if err != nil {
				return err
			}
			defer func() { err = errors.Join(err, deliveryFile.Close()) }()
			var requestWire, approvalWire, deliveryWire, receiptWire []byte
			defer func() { clear(receiptWire) }()
			approved, authenticated := false, false
			exchange := sshpolicy.ActivationExchange{
				Approve: func(ctx context.Context, preview sshpolicy.AccessRequestPreview) (string, error) {
					if approved || len(requestWire) != 0 || len(preview.Request) == 0 || !preview.RecoveryRequired || !sshRecoveryDigest.MatchString(preview.RequestSHA256) || sshAccessDigest(preview.Request) != preview.RequestSHA256 {
						return "", sshpolicy.ErrInventoryUnsafe
					}
					requestWire = append([]byte(nil), preview.Request...)
					if err := directory.publish(requestFile, "request.json", requestWire); err != nil {
						return "", err
					}
					if err := json.NewEncoder(cmd.OutOrStdout()).Encode(map[string]any{"stage": "awaiting_request_approval", "request_sha256": preview.RequestSHA256, "recovery_required": true}); err != nil {
						return "", err
					}
					wire, err := directory.waitInput(ctx, "approved-request.sha256", 65)
					if err != nil {
						return "", err
					}
					approvalWire = wire
					digest := strings.TrimSuffix(string(wire), "\n")
					if digest != preview.RequestSHA256 || !sshRecoveryDigest.MatchString(digest) {
						return "", errors.New("SSH request approval does not match the exact private request")
					}
					if err := directory.unchanged("request.json", requestWire, sshExchangeLimit); err != nil {
						return "", err
					}
					approved = true
					return digest, nil
				},
				Authenticate: func(ctx context.Context, publication sshpolicy.AccessChallengePublication) ([]byte, error) {
					if !approved || authenticated || len(deliveryWire) != 0 || !publication.IssuanceDurable || !publication.RecoveryRequired || len(publication.Challenge) == 0 || sshAccessDigest(publication.Request) != sshAccessDigest(requestWire) || !sshRecoveryDigest.MatchString(publication.IssuanceSHA256) || !sshRecoveryDigest.MatchString(publication.IssuanceImageSHA256) {
						return nil, sshpolicy.ErrInventoryUnsafe
					}
					if err := errors.Join(directory.unchanged("request.json", requestWire, sshExchangeLimit), directory.unchanged("approved-request.sha256", approvalWire, 65), directory.requireAbsent("receipt.json")); err != nil {
						return nil, err
					}
					wire, err := json.Marshal(sshAccessDelivery{1, publication.Request, publication.Challenge, publication.IssuanceSHA256, publication.IssuanceImageSHA256})
					if err != nil {
						return nil, err
					}
					deliveryWire = wire
					if err := directory.publish(deliveryFile, "delivery.json", wire); err != nil {
						return nil, err
					}
					if err := json.NewEncoder(cmd.OutOrStdout()).Encode(map[string]any{"stage": "awaiting_independent_receipt", "request_sha256": sshAccessDigest(requestWire), "challenge_sha256": sshAccessDigest(publication.Challenge), "issuance_sha256": publication.IssuanceSHA256, "issuance_image_sha256": publication.IssuanceImageSHA256, "recovery_required": true}); err != nil {
						return nil, err
					}
					receiptWire, err = directory.waitInput(ctx, "receipt.json", 16<<10)
					if err != nil {
						return nil, err
					}
					if err := errors.Join(directory.unchanged("request.json", requestWire, sshExchangeLimit), directory.unchanged("approved-request.sha256", approvalWire, 65), directory.unchanged("delivery.json", deliveryWire, sshExchangeLimit)); err != nil {
						return nil, err
					}
					authenticated = true
					return append([]byte(nil), receiptWire...), nil
				},
			}
			var result sshpolicy.ActivationCompletion
			if generation == "" {
				result, err = operation(cmd.Context(), plan, recovery, enrollment, exchange)
			} else {
				result, err = recoverExchange(cmd.Context(), plan, recovery, enrollment, generation, exchange)
			}
			if err != nil {
				return fmt.Errorf("SSH completion was not accepted (publication_durable=%t, reload_intent_durable=%t, receipt_durable=%t, recovery_required=%t); preserve the journal and private exchange: %w", result.PublicationDurable, result.ReloadIntentDurable, result.ReceiptDurable, result.RecoveryRequired || result.Transaction != "", err)
			}
			if !approved || !authenticated || result.Schema != 1 || result.Operation != expectedOperation || result.PlanSHA256 != plan || result.RecoverySHA256 != recovery || !result.PublicationDurable || !result.ReloadIntentDurable || !result.ReloadObservationDurable || !result.IssuanceDurable || !result.ReceiptDurable || !result.AcceptanceDurable || !result.Accepted || result.RecoveryRequired || result.EvidenceRetired != restored {
				return sshpolicy.ErrInventoryUnsafe
			}
			for _, digest := range []string{result.Transaction, result.BuildSHA256, result.AcceptanceSHA256} {
				if !sshRecoveryDigest.MatchString(digest) {
					return sshpolicy.ErrInventoryUnsafe
				}
			}
			if err := errors.Join(cmd.Context().Err(), directory.unchanged("request.json", requestWire, sshExchangeLimit), directory.unchanged("delivery.json", deliveryWire, sshExchangeLimit), directory.unchanged("approved-request.sha256", approvalWire, 65), directory.unchanged("receipt.json", receiptWire, 16<<10)); err != nil {
				return err
			}
			return json.NewEncoder(cmd.OutOrStdout()).Encode(result)
		},
	}
	command.Flags().StringVar(&plan, "plan-sha256", "", "Exact independently reviewed original migration plan SHA-256")
	command.Flags().StringVar(&enrollment, "enrollment-sha256", "", "Exact separately provisioned public controller enrollment SHA-256")
	command.Flags().StringVar(&directoryPath, "exchange-dir", "", "New existing private directory with mode 0700; no credential files on the target")
	for _, name := range []string{"plan-sha256", "enrollment-sha256", "exchange-dir"} {
		_ = command.MarkFlagRequired(name)
	}
	if restored {
		command.Short = "Restore the reviewed original SSH policy and verify its consumption and independent access"
		command.Flags().StringVar(&recovery, "recovery-sha256", "", "Exact separately reviewed original-policy recovery SHA-256")
		command.Flags().StringVar(&generation, "exchange-recovery-sha256", "", "Exact separately reviewed append-only exchange generation SHA-256; preserve all earlier records")
		_ = command.MarkFlagRequired("recovery-sha256")
	}
	return command
}

func (directory *sshExchangeDirectory) requireAbsent(name string) error {
	if name == "" || strings.ContainsAny(name, "/\\") || directory.check() != nil {
		return errSSHExchangeFile
	}
	var stat unix.Stat_t
	if err := unix.Fstatat(int(directory.file.Fd()), name, &stat, unix.AT_SYMLINK_NOFOLLOW); !errors.Is(err, unix.ENOENT) {
		return errSSHExchangeFile
	}
	return nil
}

func (directory *sshExchangeDirectory) waitInput(ctx context.Context, name string, limit int) ([]byte, error) {
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if err := directory.check(); err != nil {
			return nil, err
		}
		var stat unix.Stat_t
		err := unix.Fstatat(int(directory.file.Fd()), name, &stat, unix.AT_SYMLINK_NOFOLLOW)
		if err == nil {
			return directory.read(name, limit)
		}
		if !errors.Is(err, os.ErrNotExist) {
			return nil, errSSHExchangeFile
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-ticker.C:
		}
	}
}

func sshCompletionCommand(cmd *cobra.Command) bool {
	return cmd != nil && (cmd.CommandPath() == "syswarden ssh-policy activate" || cmd.CommandPath() == "syswarden ssh-policy restore-accepted")
}
