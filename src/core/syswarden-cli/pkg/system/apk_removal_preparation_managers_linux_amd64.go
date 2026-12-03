//go:build linux && amd64

package system

import (
	"context"
	"errors"
)

var errAPKPreparationManagerRestoration = errors.New("APK temporary preparation is unavailable: exact shared service-manager name restoration is not implemented; no preparation effect was authorized")

// This boundary is intentionally not an implemented manager owner. There is no
// successful constructor, descriptor acquisition, name creation or serialized
// adoption path. The prospective preparation machinery must remain ineligible
// until a separately reviewed implementation can preserve shared-name waiters
// and restore the original namespace without deleting administrator changes.
// Neither a zero value nor a pointer to this type grants any live authority.
type apkRemovalPreparationManagers struct{}

func (c *apkRemovalConsumerCustody) AcquirePreparationManagers(context.Context, *apkRemovalPreparationIntent, apkRemovalPreparationScope, *apkRemovalPreparationJournal) error {
	return errAPKPreparationManagerRestoration
}

func (*apkRemovalPreparationManagers) Revalidate(context.Context) error {
	return errAPKPreparationManagerRestoration
}

func (*apkRemovalPreparationManagers) RestoreBeforeAbort(context.Context, *apkRemovalConsumerCustody, *apkRemovalPreparationJournal) error {
	return errAPKPreparationManagerRestoration
}

func (*apkRemovalPreparationManagers) CloseAfterReaping(context.Context, *apkRemovalConsumerCustody) error {
	return errAPKPreparationManagerRestoration
}

func (*apkRemovalPreparationManagers) validateJournalOwner(context.Context, *apkRemovalConsumerCustody) error {
	return errAPKPreparationManagerRestoration
}

func (*apkRemovalPreparationManagers) journalObservation(context.Context, *apkRemovalConsumerCustody, int, string) (apkRemovalManagerMutexRecord, error) {
	return apkRemovalManagerMutexRecord{}, errAPKPreparationManagerRestoration
}
