//go:build linux && amd64 && syswarden_retirement_integration

package preparationdebt

import (
	"context"
	"os"
)

// InspectHeldCatalogForIntegrationTest uses the unchanged strict reader for a
// private test root owned by the current test process. This bridge is excluded
// from normal builds and supplies no live owner, effect or retirement authority.
func InspectHeldCatalogForIntegrationTest(ctx context.Context, host string, parent, catalog *os.Root, original *os.File) (CatalogObservation, error) {
	return inspectHeld(ctx, host, uint32(os.Geteuid()), uint32(os.Getegid()), parent, catalog, original)
}
