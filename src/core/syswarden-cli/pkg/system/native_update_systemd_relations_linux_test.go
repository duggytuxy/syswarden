//go:build linux

package system

import (
	"strings"
	"testing"
)

func TestNativeHistoricalDEBSystemdRelations(t *testing.T) {
	plan := nativeUpdatePairFixture()
	plan.PackageName = "syswarden"
	plan.Source.Version = "v4.10.4"
	plan.Source.Artifact.SHA256 = "228c19d73a9191fc01942c741eb6d6bfb1a90381d096f2fb6d18af8988777cdf"
	plan.SourceContract = "historical-4.10.4-deb-noop-upgrade-v1"
	legacy := nativeObservationInputsForUpdate(plan)
	plan.Schema = nativeUpdatePreparationV2
	current := nativeObservationInputsForUpdate(plan)
	if legacy.canonicalSystemdRelations || !current.canonicalSystemdRelations {
		t.Fatal("historical preparation selected the wrong systemd representation")
	}
	relations := []string{"After", "Before", "Requires", "Wants", "BindsTo", "PartOf"}
	properties := func(relation, command, environment, paths string) []byte {
		values := map[string]string{"LoadState": "loaded", "NeedDaemonReload": "no", "ExecStart": command, "Environment": environment, "DropInPaths": paths}
		for _, key := range relations {
			values[key] = relation
		}
		var text strings.Builder
		for _, key := range strings.Split(nativeUpdateUnitProperties, ",") {
			text.WriteString(key + "=" + values[key] + "\n")
		}
		return []byte(text.String())
	}
	host := func(raw []byte, inputs *nativePayloadObservationInputs) (string, string) {
		t.Helper()
		_, loaded, _, err := nativeObservedUnitProperties(raw, inputs)
		if err != nil {
			t.Fatal(err)
		}
		unit := nativeUpdateUnitDefinition{Unit: "syswarden-core.service", LoadedSHA256: apkTransitionDigest([]byte(loaded))}
		witness := nativeUpdateHostWitness{States: map[string]string{unit.Unit: loaded}, Definitions: []nativeUpdateUnitDefinition{unit}}
		digest, err := witness.digest()
		if err != nil {
			t.Fatal(err)
		}
		return unit.LoadedSHA256, digest
	}
	a := properties("z.target a.service", "first second", "A=1 B=2", "/a.conf /b.conf")
	b := properties("a.service z.target", "first second", "A=1 B=2", "/a.conf /b.conf")
	oldA, oldHostA := host(a, legacy)
	oldB, oldHostB := host(b, legacy)
	currentA, currentHostA := host(a, current)
	currentB, currentHostB := host(b, current)
	if oldA == oldB || oldHostA == oldHostB || currentA != currentB || currentHostA != currentHostB {
		t.Fatal("unit and host evidence did not preserve the original preparation semantics")
	}
	for _, raw := range [][]byte{
		properties("z.target x.service", "first second", "A=1 B=2", "/a.conf /b.conf"),
		properties("z.target a.service", "second first", "A=1 B=2", "/a.conf /b.conf"),
		properties("z.target a.service", "first second", "B=2 A=1", "/a.conf /b.conf"),
		properties("z.target a.service", "first second", "A=1 B=2", "/b.conf /a.conf"),
	} {
		unit, witness := host(raw, current)
		if unit == currentA || witness == currentHostA {
			t.Fatal("a membership or an ordered property change lost its identity")
		}
	}
	for _, key := range relations {
		changed := strings.Replace(string(a), "\n"+key+"=z.target ", "\n"+key+"=changed.target ", 1)
		unit, witness := host([]byte(changed), current)
		if unit == currentA || witness == currentHostA {
			t.Fatalf("changed %s membership lost its identity", key)
		}
	}
	for _, relation := range []string{"a.service a.service", "a.service  z.target", "a.service\tz.target", "a.service arbitrary", "@host.service", "@.service", strings.Repeat("a", 256) + ".service", strings.Repeat("a.service ", 4096) + "z.target"} {
		if _, _, _, err := nativeObservedUnitProperties(properties(relation, "", "", ""), current); err == nil {
			t.Fatal("ambiguous or unbounded systemd dependency list was accepted")
		}
	}
	for _, relation := range []string{"", `dev-disk-by\x2duuid.device -.mount`, "worker@site.service"} {
		if _, _, _, err := nativeObservedUnitProperties(properties(relation, "", "", ""), current); err != nil {
			t.Fatal("valid systemd dependency rejected", err)
		}
	}
	for _, scenario := range []string{"unknown-schema", "cooperative", "rpm", "other-archive", "other-source", "other-name"} {
		p := *plan
		switch scenario {
		case "unknown-schema":
			p.Schema = "syswarden-native-update-preparation/v3"
		case "cooperative":
			p.SourceContract = nativeUpdateProtocol
		case "rpm":
			p.Format = packageFormatRPM
		case "other-archive":
			p.Source.Artifact.SHA256 = strings.Repeat("1", 64)
		case "other-source":
			p.Source.Version = "v4.10.3"
		case "other-name":
			p.PackageName = "syswarden-base"
		}
		if nativeObservationInputsForUpdate(&p).canonicalSystemdRelations || validateNativeUpdatePair(&p) == nil {
			t.Fatal("unsupported preparation acquired historical v2 semantics", scenario)
		}
	}
}
