//go:build linux

package system

import (
	"bytes"
	"errors"
	"strings"
)

// attestAPKRemovalUntaggedInputs checks a bounded input subset without changing
// administrator choices. APK 3.0.8's interactive summary omits tag-only changes.
// Its solver derives non-default pinning bits from world tags, while installed
// record s fields carry the original tags. Refusing both sources is only an
// input prerequisite for a separately bound live-plan observer. It does not
// establish the executing APK version, accept a plan, or authorize removal.
func attestAPKRemovalUntaggedInputs(world, database []byte, selected apkRemovalNativeIdentity) error {
	if _, err := apkRemovalRetainedWorld(world, selected); err != nil {
		return err
	}
	if bytes.IndexByte(world, '@') >= 0 {
		return errors.New("APK removal plan observation does not admit repository-tagged world constraints")
	}
	records, err := apkRemovalOriginalDatabase(database, selected)
	if err != nil {
		return err
	}
	for _, record := range records {
		for line := range strings.SplitSeq(record, "\n") {
			if strings.HasPrefix(line, "s:") {
				return errors.New("APK removal plan observation does not admit installed repository tags")
			}
		}
	}
	return nil
}
