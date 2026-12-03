//go:build linux

package system

import (
	"errors"
	"reflect"
	"testing"
)

func TestCronWriterLifecycleRefusesNativeAndRemovalDebtInOrder(t *testing.T) {
	for _, failure := range []string{"none", "native", "apk", "removal", "removal-read"} {
		t.Run(failure, func(t *testing.T) {
			var calls []string
			observer := func(name string) func() error {
				return func() error {
					calls = append(calls, name)
					if failure == name {
						return errors.New("retained " + name + " debt")
					}
					return nil
				}
			}
			err := verifyCronWriterLifecycle(observer("native"), observer("apk"), func() (bool, error) {
				calls = append(calls, "removal")
				if failure == "removal-read" {
					return false, errors.New("uncertain removal evidence")
				}
				return failure == "removal", nil
			})
			if (err != nil) != (failure != "none") {
				t.Fatal("wrong lifecycle decision", err)
			}
			want := []string{"native", "apk", "removal"}
			if failure == "native" {
				want = want[:1]
			} else if failure == "apk" {
				want = want[:2]
			}
			if !reflect.DeepEqual(calls, want) {
				t.Fatal("lifecycle ordering changed", calls)
			}
		})
	}
	if err := verifyCronWriterLifecycle(nil, func() error { return nil }, func() (bool, error) { return false, nil }); err == nil {
		t.Fatal("missing native observer accepted")
	}
}
