//go:build linux

package system

import (
	"bytes"
	_ "embed"
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// These two formats reproduce the signed v4.10.4 migration renderer for
// the seven supported flat keys. The four archived modules have fixed bytes
// for this input domain. The flat file itself is never executed.
//
//go:embed native_deb_history_network.tmpl
var debHistoricalNetwork string

//go:embed native_deb_history_security.tmpl
var debHistoricalSecurity string

const debHistoricalFlat = "/opt/syswarden/syswarden-auto.conf"
const debHistoricalBackup = debHistoricalFlat + ".bak"
const debHistoricalConfig = "/etc/syswarden/config"
const debHistoricalModules = debHistoricalConfig + "/modules"

var debHistoricalNames = [...]string{"config.toml", "00-core.toml", "10-network.toml", "20-security.toml", "30-waap.toml", "40-integrations.toml", "99-user.toml", "syswarden-auto.conf.bak"}
var debHistoricalArchive = [...]int{1, 4, 5, 6}
var debHistoricalKeep = [...]int{2, 3, 7}

func debHistoricalPath(i int) string {
	switch i {
	case 0:
		return debHistoricalConfig + "/config.toml"
	case 7:
		return debHistoricalBackup
	}
	return debHistoricalModules + "/" + debHistoricalNames[i]
}

var debHistoricalInterface = regexp.MustCompile(`^[A-Za-z0-9_.:,\-]{0,255}$`)

func debHistoricalModels(flat []byte) ([8]string, error) {
	var out [8]string
	if len(flat) == 0 || len(flat) > 4096 || flat[len(flat)-1] != '\n' {
		return out, errors.New("historical flat selection is incomplete")
	}
	values := map[string]string{}
	for _, line := range strings.Split(strings.TrimSuffix(string(flat), "\n"), "\n") {
		key, raw, ok := strings.Cut(line, "=")
		if !ok || len(raw) < 2 || raw[0] != '"' || raw[len(raw)-1] != '"' {
			return out, errors.New("historical flat selection uses an unsupported assignment")
		}
		if _, ok := values[key]; ok {
			return out, errors.New("duplicate historical selection")
		}
		values[key] = raw[1 : len(raw)-1]
	}
	iface, ok := values["SYSWARDEN_INTERFACES"]
	if len(values) != 7 || values["SYSWARDEN_LIST_CHOICE"] != "4" || !ok || !debHistoricalInterface.MatchString(iface) {
		return out, errors.New("unsupported historical network selections")
	}
	var flags [5]bool
	for i, key := range []string{"SYSWARDEN_WHITELIST_INFRA", "SYSWARDEN_ENABLE_ASN", "SYSWARDEN_USE_SPAMHAUS", "SYSWARDEN_ENABLE_GEO", "SYSWARDEN_LAN_MODE"} {
		switch values[key] {
		case "y":
			flags[i] = true
		case "n":
		default:
			return out, errors.New("unsupported historical boolean selection")
		}
	}
	out = [8]string{
		"cc0fffb2f26b0cec06b4143d00aafca91e044d08c05f63258fd0d86e5b04596c",
		"a32caf96af91b2aa0225da62ba26fadba5ea939ad96f46c73f897fbf87ee420d",
		apkTransitionDigest([]byte(fmt.Sprintf(debHistoricalNetwork, iface, flags[0], flags[1], flags[2], flags[3]))),
		apkTransitionDigest([]byte(fmt.Sprintf(debHistoricalSecurity, flags[4]))),
		"b8391d973588e81eda29a1560933032cdb26b302947d77ecc93f251ba0fc925f",
		"687327172b985194acedb7c173ca051ec257029e552d8be3ae3e05271edab355",
		"299dd527a3f7bf4845b0dddc961e6ba194d6cea8c6257c635b0ee13eb85abcaa",
		apkTransitionDigest(flat),
	}
	return out, nil
}

func debHistoricalPublication(raw []byte) error {
	wanted := make(map[string]bool)
	for i := range 7 {
		wanted[debHistoricalPath(i)] = true
	}
	for line := range bytes.Lines(raw) {
		name, ok := strings.CutPrefix(strings.TrimSuffix(string(line), "\n"), "Created: ")
		if !ok || !strings.HasPrefix(name, debHistoricalConfig+"/") {
			continue
		}
		if !wanted[name] {
			return errors.New("unexpected or repeated v4.10.4 publication")
		}
		delete(wanted, name)
	}
	if len(wanted) != 0 {
		return errors.New("preserve incomplete v4.10.4 publication, including evidence for the original user override")
	}
	return nil
}
