package firewall

import (
	"errors"
	"fmt"
	"os/exec"
	"strings"
)

// A pending record proves only that an operation was attempted. Retirement
// removes no firewall permission and requires fresh absence in both firewalld
// scopes. An inactive daemon, unknown zone or query failure is not absence.
func requireAbsentPendingFirewalldPort(path string, rule linuxWrapperRule) error {
	if path == "" || rule.backend != "firewalld" || rule.kind != "port" || !rule.pending {
		return fmt.Errorf("pending wrapper absence requires an active firewalld port record")
	}
	for _, permanent := range linuxWrapperRuleScopes(rule) {
		arguments, err := linuxWrapperRuleArguments(rule, "query", permanent)
		if err != nil {
			return err
		}
		output, err := runLinuxFirewallCommand(path, arguments...)
		if err == nil {
			return fmt.Errorf("pending wrapper ownership %s remains present (permanent=%t); preserve the rule and receipt for verified attribution", rule.key(), permanent)
		}
		var exit *exec.ExitError
		if !errors.As(err, &exit) || exit.ExitCode() != 1 || strings.TrimSpace(string(output)) != "no" {
			return fmt.Errorf("pending wrapper %s has no verified absence response (permanent=%t): %w", rule.key(), permanent, err)
		}
	}
	return nil
}

// Called at the existing precommit, pre-mutation and final verification gates.
// The pending record is retained until reconciliation succeeds in full. Any
// changed receipt or reappearing rule prevents retirement; no pending rule is removed.
func reattestAbsentPendingFirewalldPorts(plan *linuxWrapperReconciliationPlan) error {
	if len(plan.absentPending) == 0 {
		return nil
	}
	if err := plan.verifyReceipt(); err != nil {
		return err
	}
	for key, rule := range plan.absentPending {
		if _, desired := plan.desired[key]; desired {
			return fmt.Errorf("pending firewalld port retirement conflicts with the active plan")
		}
		if err := requireAbsentPendingFirewalldPort(plan.paths["firewalld"], rule); err != nil {
			return err
		}
	}
	// A stale receipt may refer to a different zone. Its permission
	// queries can span a reload that moves a bridge into the API zone.
	// Recheck the intended scope before the caller verifies the receipt.
	return plan.verifyPortZone()
}

// A reload during final zone inspection can withdraw even an unchanged
// or externally managed permission. Recheck every desired rule, including
// those outside the receipt, and every retirement. Never repair on drift.
func (plan *linuxWrapperReconciliationPlan) verifyFinalFirewalldPermissions(final map[string]linuxWrapperRule) error {
	verify := func(rule linuxWrapperRule, wanted bool) error {
		path := plan.paths["firewalld"]
		if path == "" {
			return errors.New("firewalld unavailable before ownership update")
		}
		for _, permanent := range linuxWrapperRuleScopes(rule) {
			present, err := linuxWrapperRulePresent(rule, path, true, permanent)
			if err != nil || present != wanted {
				return errors.Join(err, errors.New("firewalld permission changed before ownership update, preserve the current receipt"))
			}
		}
		return nil
	}
	for _, rule := range plan.desired {
		if rule.backend == "firewalld" {
			if err := verify(rule, true); err != nil {
				return err
			}
		}
	}
	for key, rule := range plan.expectedState {
		if _, keep := final[key]; rule.backend == "firewalld" && !keep {
			if err := verify(rule, false); err != nil {
				return err
			}
		}
	}
	// A reload can leave both permissions intact while changing who can
	// reach the port. Compare with the verified post-mutation bindings.
	if err := plan.verifyPortZone(); err != nil {
		return err
	}
	return plan.verifyReceipt()
}
