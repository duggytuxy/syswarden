//go:build linux

package system

import (
	"context"
	"errors"
	"os"
	"strings"
)

// dpkg can invoke the original postinst abort-upgrade after rejecting the new
// preinst. The signed historical postinst does not invoke install for that
// argument, but it can migrate pending legacy input, consume removal markers
// and recreate the already exact launchers. Exclude that pending state before
// dispatch; do not rewrite historical scripts or claim arbitrary direct dpkg
// invocations are effect-free. Launcher identity drift still withholds success.
func attestNativeUpdateHistoricalAbortInputs(ctx context.Context, plan *nativePayloadObservationInputs) (result error) {
	if ctx == nil || plan == nil {
		return errors.New("native abort preservation contract is unavailable")
	}
	root, err := os.OpenRoot("/")
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, root.Close()) }()
	reader := &nativeOpenRCRead{host: nativeOpenRCObserver{root: "/", uid: 0, gid: 0}, root: root, proofs: map[string]nativeOpenRCProof{}}
	absent := []string{"var/lib/syswarden/removal-in-progress-v1", "var/lib/syswarden/removed-awaiting-purge-v1", "var/lib/.syswarden-removal-finalizing-v1"}
	if strings.HasPrefix(plan.SourceContract, "historical-4.10.4-") {
		absent = append(absent, "opt/syswarden/syswarden-auto.conf.migration_backup", "opt/syswarden/syswarden-auto.conf.migration_backup.migrated", "etc/syswarden/config/.migration-in-progress")
	}
	for _, name := range absent {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := reader.absent(name); err != nil {
			return errors.New("native update preserves pending migration or removal state for separate recovery")
		}
	}
	return ctx.Err()
}
