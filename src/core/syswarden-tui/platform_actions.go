package main

import (
	"fmt"
	"net/netip"
)

func runSyswardenIPAction(action, target string) error {
	address, err := netip.ParseAddr(target)
	if err != nil || address.Zone() != "" || address.String() != target {
		return fmt.Errorf("invalid canonical IP address")
	}
	switch action {
	case "unblock":
		if err := refuseTUIPreparationDebt(); err != nil {
			return err
		}
		return runUnblockAction(target)
	case "whitelist":
		if err := refuseTUIPreparationDebt(); err != nil {
			return err
		}
		return runWhitelistAction(target)
	case "block":
		if err := refuseTUIPreparationDebt(); err != nil {
			return err
		}
		return runBlockAction(target)
	default:
		return fmt.Errorf("unsupported SYSwarden action")
	}
}
