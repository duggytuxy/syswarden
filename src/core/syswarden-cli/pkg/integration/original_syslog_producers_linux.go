//go:build linux

package integration

import (
	"strings"
	"syswarden-cli/config"
)

// Kernel metadata is supplied by existing administrator-selected imjournal or
// annotated imuxsock inputs. This fragment neither reloads their input modules
// nor promotes raw imfile/TCP/UDP message fields into original-source authority.
// JSONF escapes message content; source fields never come from a parsed message.
const originalSyslogTemplates = `
# Original syslog source metadata. The core additionally authenticates the relay,
# exact executable=UID grants, and a bounded receive timestamp before detection.
template(name="SYSWARDENOriginalJournal" type="list" option.jsonf="on") {
    constant(outname="schema" value="syswarden-original-syslog-v1" format="jsonf")
    constant(outname="source" value="imjournal" format="jsonf")
    property(outname="executable" name="$!_EXE" format="jsonf")
    property(outname="uid" name="$!_UID" format="jsonf")
    property(outname="pid" name="$!_PID" format="jsonf")
    property(outname="received" name="timegenerated" dateFormat="unixtimestamp" format="jsonf")
    property(outname="message" name="msg" format="jsonf")
}
template(name="SYSWARDENOriginalSocket" type="list" option.jsonf="on") {
    constant(outname="schema" value="syswarden-original-syslog-v1" format="jsonf")
    constant(outname="source" value="imuxsock" format="jsonf")
    property(outname="executable" name="$!exe" format="jsonf")
    property(outname="uid" name="$!uid" format="jsonf")
    property(outname="pid" name="$!pid" format="jsonf")
    property(outname="received" name="timegenerated" dateFormat="unixtimestamp" format="jsonf")
    property(outname="message" name="msg" format="jsonf")
}
$OMUxSockSocket /var/run/syswarden.sock
if ($inputname == "imjournal" and $!_EXE != "" and $!_UID != "" and $!_PID != "") then {
    *.* :omuxsock:;SYSWARDENOriginalJournal
}
$OMUxSockSocket /var/run/syswarden.sock
if ($inputname == "imuxsock" and $!exe != "" and $!uid != "" and $!pid != "") then {
    *.* :omuxsock:;SYSWARDENOriginalSocket
}
`

func renderOriginalProducerBridge(raw string, siem bool, files, syslog string) (string, int, error) {
	producers, err := config.ParseTrustedLogProducers(files)
	if err != nil {
		return "", 0, err
	}
	syslogProducers, err := config.ParseTrustedSyslogProducers(syslog)
	if err != nil {
		return "", 0, err
	}
	// Reuse strict filesystem verification for explicit file grants. Historical
	// rendering remains byte-exact for bounded ownership recovery only.
	_, count, err := renderDirectProducerBridge(raw, siem, producers, config.DirectBridgeLogPatterns(producers))
	if err != nil {
		return "", 0, err
	}
	var output strings.Builder
	output.WriteString("# SysWarden original-producer bridge v1. Raw aggregate log input cannot authorize detection effects.\n")
	if siem {
		output.WriteString("module(load=\"imfile\")\n")
		output.WriteString(rsyslogSIEMTelemetryInput)
	}
	if len(syslogProducers) > 0 {
		output.WriteString("module(load=\"omuxsock\")\n")
		output.WriteString(originalSyslogTemplates)
	}
	return output.String(), count, nil
}
