package cmd

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/gdamore/tcell/v2"
)

const (
	wafAlertLogPath       = "/var/log/syswarden/waf.json"
	wafScannerMaxLineSize = 1024 * 1024
)

type alertStreamPhase string

const (
	alertPhaseLive alertStreamPhase = "LIVE"
)

type wafAlertEvent struct {
	Action    string `json:"action"`
	Timestamp string `json:"timestamp"`
	IP        string `json:"ip"`
	Jail      string `json:"jail"`
	Payload   string `json:"payload"`
}

type alertRow struct {
	reportedAt  time.Time
	service     string
	Phase       alertStreamPhase
	Date        string
	Module      string
	Action      string
	Source      string
	Target      string
	ModuleColor tcell.Color
	ActionColor tcell.Color
}

type alertSourceStatus struct {
	sequence      uint64
	Following     bool
	LastLiveEvent time.Time
	Notice        string
	TerminalError string
}

type alertSourceMonitor struct {
	mu     sync.Mutex
	status alertSourceStatus
	report func(alertSourceStatus)
}

var (
	wafAcceptedSSHUserPattern = regexp.MustCompile(`Accepted (?:password|publickey) for (\S+) from`)
	wafDestinationPortPattern = regexp.MustCompile(`DPT=([0-9]+)`)
	wafProtocolPattern        = regexp.MustCompile(`PROTO=([A-Za-z0-9]+)`)
)

func newAlertSourceMonitor(report func(alertSourceStatus)) *alertSourceMonitor {
	return &alertSourceMonitor{report: report}
}

func (monitor *alertSourceMonitor) update(change func(*alertSourceStatus)) {
	monitor.mu.Lock()
	change(&monitor.status)
	// Receipt time cannot order a notice and the record it follows. Number
	// snapshots under the lock before the two pipe readers publish them.
	monitor.status.sequence++
	status := monitor.status
	monitor.mu.Unlock()
	monitor.report(status)
}

func (monitor *alertSourceMonitor) connectingLive() {
	monitor.update(func(status *alertSourceStatus) {
		status.Following = false
		status.TerminalError = ""
	})
}

func (monitor *alertSourceMonitor) followingLive() {
	monitor.update(func(status *alertSourceStatus) {
		status.Following = true
		status.TerminalError = ""
	})
}

func (monitor *alertSourceMonitor) recordLiveEvent(at time.Time) {
	monitor.update(func(status *alertSourceStatus) {
		status.Following = true
		status.LastLiveEvent = at
	})
}

func (monitor *alertSourceMonitor) sourceNotice(message string) {
	monitor.update(func(status *alertSourceStatus) {
		status.Notice = boundedSingleLine(message)
	})
}

func (monitor *alertSourceMonitor) sourceFailed(err error) {
	monitor.update(func(status *alertSourceStatus) {
		status.Following = false
		status.TerminalError = boundedSingleLine(err.Error())
	})
}

type alertEmitter func(phase alertStreamPhase, line string, received time.Time) bool

func runWAFSource(ctx context.Context, emit alertEmitter, report func(alertSourceStatus)) {
	runLiveAlertSource(ctx, newWAFTailCommand, emit, report)
}

func runLiveAlertSource(
	ctx context.Context,
	newCommand func(context.Context) *exec.Cmd,
	emit alertEmitter,
	report func(alertSourceStatus),
) {
	monitor := newAlertSourceMonitor(report)
	monitor.connectingLive()
	err := consumeAlertCommand(
		ctx,
		newCommand(ctx),
		monitor.followingLive,
		func(line string) {
			// Capture receipt once, before parsing or waiting for the UI queue.
			received := time.Now()
			if emit(alertPhaseLive, line, received) {
				monitor.recordLiveEvent(received)
			}
		},
		monitor.sourceNotice,
	)
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return
	}
	if err == nil {
		err = fmt.Errorf("source command ended unexpectedly")
	}
	monitor.sourceFailed(fmt.Errorf("live follow: %w", err))
}

func wafTailArgs() []string {
	return []string{"-F", "-n", "0", wafAlertLogPath}
}

func newWAFTailCommand(ctx context.Context) *exec.Cmd {
	args := wafTailArgs()
	if _, err := exec.LookPath("stdbuf"); err == nil {
		return exec.CommandContext(ctx, "stdbuf", append([]string{"-oL", "tail"}, args...)...) // #nosec G204 -- executable and arguments are fixed internally for the live WAF log follower
	}
	return exec.CommandContext(ctx, "tail", args...) // #nosec G204 -- executable and arguments are fixed internally for the live WAF log follower
}

type alertPipeResult struct {
	name string
	err  error
}

func consumeAlertCommand(ctx context.Context, command *exec.Cmd, started func(), emit func(string), notice func(string)) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	stdout, err := command.StdoutPipe()
	if err != nil {
		return fmt.Errorf("open stdout: %w", err)
	}
	stderr, err := command.StderrPipe()
	if err != nil {
		return fmt.Errorf("open stderr: %w", err)
	}
	if err := command.Start(); err != nil {
		return fmt.Errorf("start source command: %w", err)
	}
	started()

	issues := make(chan alertPipeResult, 2)
	done := make(chan alertPipeResult, 2)
	drain := func(name string, reader io.Reader, consume func(string)) {
		scanner := newWAFScanner(reader)
		for scanner.Scan() {
			consume(scanner.Text())
		}
		result := alertPipeResult{name: name, err: scanner.Err()}
		if result.err != nil {
			// Report the bounded scanner failure immediately so the parent can
			// terminate the follower, then keep draining until its pipe closes.
			// This prevents an oversized diagnostic from filling stderr while
			// command shutdown waits for both readers to finish.
			issues <- result
			_, _ = io.Copy(io.Discard, reader)
		}
		done <- result
	}
	go drain("stdout", stdout, emit)
	go drain("stderr", stderr, notice)

	ctxDone := ctx.Done()
	var terminalErr error
	completed := 0
	kill := func() {
		if command.Process != nil {
			_ = command.Process.Kill()
		}
	}
	for completed < 2 {
		select {
		case <-ctxDone:
			ctxDone = nil
			if terminalErr == nil {
				terminalErr = ctx.Err()
			}
			kill()
		case issue := <-issues:
			if terminalErr == nil {
				terminalErr = boundedAlertReadError(issue)
			}
			kill()
		case result := <-done:
			completed++
			if result.err != nil && terminalErr == nil {
				terminalErr = boundedAlertReadError(result)
				kill()
			}
		}
	}
	waitErr := command.Wait()

	if err := ctx.Err(); err != nil {
		return err
	}
	if terminalErr != nil {
		return terminalErr
	}
	if waitErr != nil {
		return fmt.Errorf("source command exited: %w", waitErr)
	}
	return nil
}

func boundedAlertReadError(result alertPipeResult) error {
	return fmt.Errorf("read alert source %s: %s", result.name, boundedSingleLine(result.err.Error()))
}

func newWAFScanner(reader io.Reader) *bufio.Scanner {
	scanner := bufio.NewScanner(reader)
	scanner.Buffer(make([]byte, 64*1024), wafScannerMaxLineSize)
	return scanner
}

// The compatibility parser accepts case aliases and duplicate keys. A later
// value must never promote a simulation or a different subject to a ban.
func uniqueWAFFields(line string) bool {
	d := json.NewDecoder(strings.NewReader(line))
	if token, err := d.Token(); err != nil || token != json.Delim('{') {
		return false
	}
	var keys [4]bool
	for d.More() {
		key, err := d.Token()
		name, ok := key.(string)
		if err != nil || !ok {
			return false
		}
		for i, field := range [...]string{"action", "ip", "jail", "timestamp"} {
			if strings.EqualFold(name, field) {
				if name != field || keys[i] {
					return false
				}
				keys[i] = true
			}
		}
		var discard json.RawMessage
		if d.Decode(&discard) != nil {
			return false
		}
	}
	return true
}

func parseWAFAlertRow(line string, phase alertStreamPhase, now time.Time) (alertRow, error) {
	var event wafAlertEvent
	if err := json.Unmarshal([]byte(line), &event); err != nil {
		return alertRow{}, err
	}

	row := alertRow{
		service:     event.Jail,
		Phase:       phase,
		Date:        now.Format("2006-01-02 15:04:05"),
		Module:      "SYSwarden WAF",
		Action:      "BANNED",
		Source:      event.IP,
		Target:      "JAIL: " + event.Jail,
		ModuleColor: tcell.ColorPurple,
		ActionColor: tcell.ColorRed,
	}
	// A duplicated or aliased field makes the receipt unsuitable for
	// correlation. Keep its place without retaining any ambiguous input.
	if !uniqueWAFFields(line) {
		row.Action, row.ActionColor = "UNKNOWN", tcell.ColorGray
		row.Source, row.Target, row.service = "unavailable", "unavailable", ""
		return row, nil
	}
	if timestamp, err := time.Parse(time.RFC3339, event.Timestamp); err == nil {
		row.reportedAt = timestamp
		row.Date = timestamp.Format("2006-01-02 15:04:05")
	}

	switch event.Action {
	case "ALLOWED":
		row.Action = "ALLOWED"
		row.Target = "SERVICE: " + event.Jail
		row.ModuleColor = tcell.ColorGreen
		row.ActionColor = tcell.ColorGreen
		if event.Payload != "" && event.Jail == "sshd" {
			if match := wafAcceptedSSHUserPattern.FindStringSubmatch(event.Payload); len(match) > 1 {
				row.Target += " | " + match[1]
			}
		}
	case "COMPLIANCE-OK":
		row.Action = "COMPLIANCE-OK"
		row.Target = event.Payload
		row.ModuleColor = tcell.ColorGreen
		row.ActionColor = tcell.ColorGreen
	case "COMPLIANCE-DRIFT":
		row.Action = "COMPLIANCE-DRIFT"
		row.Target = event.Payload
		row.ModuleColor = tcell.ColorRed
		row.ActionColor = tcell.ColorRed
	case "SIMULATED-BAN":
		row.Action = "SIMULATED-BAN"
		row.ModuleColor = tcell.ColorOrange
		row.ActionColor = tcell.ColorOrange
	case "SHADOW-ALERT":
		row.Module = "INSIDER THREAT"
		row.Action = "SHADOW-ALERT"
		row.ModuleColor = tcell.ColorOrange
		row.ActionColor = tcell.ColorOrange
	case "DETECTED":
		row.Action = "DETECTED"
		row.ModuleColor = tcell.ColorYellow
		row.ActionColor = tcell.ColorYellow
	default:
		if event.Action != "BANNED" || terminalAlertIP(event.IP) == "unavailable" {
			row.Action, row.ActionColor = "UNKNOWN", tcell.ColorGray
		}
		if event.Payload != "" && (event.Jail == "L3-PORTSCAN" || event.Jail == "L2-ARP-FLOOD") {
			if match := wafDestinationPortPattern.FindStringSubmatch(event.Payload); len(match) > 1 {
				row.Target += " | PORT: " + match[1]
			} else if match := wafProtocolPattern.FindStringSubmatch(event.Payload); len(match) > 1 {
				row.Target += " | PROTO: " + match[1]
			}
		}
	}

	return row, nil
}

// The fallback uses the same bounded fields and evidence labels as the
// live table. A source code never establishes a policy or control state.
func formatAlertTextRow(item terminalAlert, phase alertStreamPhase) string {
	kind := reportKinds[item.reportKind()]
	reported := "unavailable"
	if !item.reported.IsZero() {
		reported = item.reported.UTC().Format(time.RFC3339Nano)
	}
	return fmt.Sprintf("[%s] [%s] [%s] [%s] [code=%s] %s -> %s | Reported %s | Enforcement unverified",
		item.received.UTC().Format(time.RFC3339Nano), phase, item.source, kind.label, item.code, item.ip, item.context, reported)
}

func formatAlertSourceStatus(source string, status alertSourceStatus) string {
	if status.TerminalError != "" {
		return source + " SOURCE: ERROR | Check the local follower"
	}

	var message string
	if status.Following {
		lastEvent := "none in this session"
		if !status.LastLiveEvent.IsZero() {
			lastEvent = status.LastLiveEvent.UTC().Format(time.RFC3339Nano)
		}
		message = source + " SOURCE: LIVE FOLLOWING | last live event: " + lastEvent + " | Silence cannot verify health or blocking"
	} else {
		message = source + " SOURCE: LIVE CONNECTING"
	}
	if status.Notice != "" {
		message += " | NOTICE"
	}
	return message
}

func newAlertTextStatusReporter(writer io.Writer, source string) func(alertSourceStatus) {
	var mu sync.Mutex
	var applied uint64
	lastKey := ""
	return func(status alertSourceStatus) {
		key := fmt.Sprintf("%t|%s|%s", status.Following, status.Notice, status.TerminalError)
		mu.Lock()
		defer mu.Unlock()
		if status.sequence < applied {
			return
		}
		applied = status.sequence
		if key == lastKey {
			return
		}
		lastKey = key
		fmt.Fprintln(writer, "[SYSwarden ALERTS] "+formatAlertSourceStatus(source, status))
	}
}

func boundedSingleLine(message string) string {
	const maximumRunes = 240
	message = strings.Join(strings.Fields(message), " ")
	runes := []rune(message)
	if len(runes) <= maximumRunes {
		return message
	}
	return string(runes[:maximumRunes-3]) + "..."
}
