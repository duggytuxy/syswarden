//go:build linux

package main

import (
	"context"
	"fmt"
	"time"

	"syswarden-tui/pkg/preparationdebt"
)

// Preserve read-only dashboard output. Interactive startup and every local
// mutation check the same fixed preparation namespaces immediately before use.
// A terminal catalog is observed only as debt state, never as action authority.
func refuseTUIPreparationDebt() error {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := preparationdebt.Check(ctx, "/"); err != nil {
		return fmt.Errorf("APK preparation recovery must finish before interactive actions: %w", err)
	}
	return nil
}
