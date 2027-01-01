package cmd

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"syswarden-cli/pkg/firewall"
	"time"

	"github.com/gdamore/tcell/v2"
	"github.com/rivo/tview"
	"github.com/spf13/cobra"
	"golang.org/x/term"
)

var alertsCmd = &cobra.Command{
	Use:   "alerts",
	Short: "Stream kernel and WAAP alert events",
	RunE: func(cmd *cobra.Command, args []string) error {
		ctx, stop := alertSignalContext(cmd.Context())
		defer stop()
		present, removalErr := inspectRemovalTombstone()
		if present || removalErr != nil {
			fmt.Fprintln(cmd.ErrOrStderr(), "[WARN] Removal is incomplete; alert producers may be stopped. An empty stream does not establish host health. Inspect 'sudo syswarden recover-wireguard' and resume 'sudo syswarden uninstall' after resolving the cause.")
			if removalErr != nil {
				fmt.Fprintf(cmd.ErrOrStderr(), "[WARN] Removal evidence inspection failed: %v\n", removalErr)
			}
			runTextModeFallback(ctx)
			return nil
		}
		if !term.IsTerminal(int(os.Stdout.Fd())) {
			runTextModeFallback(ctx)
			return nil
		}
		return runAlertsTUI(ctx)
	},
}

const alertUIQueueCapacity = 128

type alertUIUpdate struct {
	redraw bool
	apply  func()
}

type alertUIQueue struct {
	ctx     context.Context
	app     *tview.Application
	updates chan alertUIUpdate
	done    chan struct{}
}

func newAlertUIQueue(ctx context.Context, app *tview.Application) *alertUIQueue {
	return &alertUIQueue{
		ctx:     ctx,
		app:     app,
		updates: make(chan alertUIUpdate, alertUIQueueCapacity),
		done:    make(chan struct{}),
	}
}

func (queue *alertUIQueue) run() {
	defer close(queue.done)
	for {
		select {
		case <-queue.ctx.Done():
			return
		case update := <-queue.updates:
			if queue.ctx.Err() != nil {
				return
			}
			// Coalesce only updates already waiting. A burst cannot keep the
			// event loop from handling input between bounded batches.
			batch := make([]alertUIUpdate, 1+len(queue.updates))
			batch[0] = update
			redraw := update.redraw
			for i := 1; i < len(batch); i++ {
				batch[i] = <-queue.updates
				redraw = redraw || batch[i].redraw
			}
			apply := func() {
				for _, item := range batch {
					item.apply()
				}
			}
			if redraw {
				queue.app.QueueUpdateDraw(apply)
			} else {
				queue.app.QueueUpdate(apply)
			}
		}
	}
}

func (queue *alertUIQueue) enqueue(redraw bool, update func()) bool {
	if queue.ctx.Err() != nil {
		return false
	}
	select {
	case <-queue.ctx.Done():
		return false
	case queue.updates <- alertUIUpdate{redraw: redraw, apply: update}:
		return true
	}
}

func alertSignalContext(parent context.Context) (context.Context, context.CancelFunc) {
	return signal.NotifyContext(parent, os.Interrupt, syscall.SIGTERM)
}

type alertTUISource func(context.Context, *alertUIQueue, *alertReview, *tview.TextView)

func runAlertsTUI(parent context.Context) error {
	return runAlertsScreen(parent, tview.NewApplication(), StreamKernelLogs, streamWAF, firewall.ObserveConfiguredFirewallStructure)
}

func runAlertsTUIWithSources(parent context.Context, app *tview.Application, kernelSource, wafSource alertTUISource) error {
	return runAlertsScreen(parent, app, kernelSource, wafSource, nil)
}

func alertFrame(review *alertReview, panel *topologyPanel, kernelStatus, wafStatus *tview.TextView) *tview.Frame {
	content := tview.NewFlex().
		SetDirection(tview.FlexRow).
		AddItem(kernelStatus, 1, 0, false).
		AddItem(wafStatus, 1, 0, false).
		AddItem(panel.text, 1, 0, false).
		AddItem(panel.forwardText, 1, 0, false).
		AddItem(review.status, 1, 0, false).
		AddItem(review.pages, 0, 1, true)

	frame := tview.NewFrame(content).SetBorders(0, 0, 0, 0, 0, 0)
	// tview clips frame text without marking the cut. Switch complete
	// shortcuts together on resize and leave room for the review itself.
	lastWidth, lastWatch, lastPage, lastOrder := -1, "", "", -1
	frame.SetDrawFunc(func(_ tcell.Screen, x, y, width, height int) (int, int, int, int) {
		// The draw callback receives the outer rectangle including the border.
		watch := ""
		if review.afterBan.code != "" {
			watch = "BANNED then " + review.afterBan.code
		} else if review.waitBan {
			watch = dashboardBanList
		} else if review.waitBoth {
			watch = cmp.Or(review.pairWAF, "Any known action")
		}
		page, _ := review.pages.GetFrontPage()
		if page == "detail" && review.showBanReview {
			page = "ban-review"
		} else if page == "health" && review.showOverlap {
			page = "comparison"
		}
		if width != lastWidth || watch != lastWatch || page != lastPage || review.pairOrder != lastOrder {
			lastOrder = review.pairOrder
			lastWidth, lastWatch, lastPage = width, watch, page
			title := "SYSwarden | Local alerts | READ ONLY | No replay | Enter Info"
			keys := "p Pause P Next f Source i IP c All ?Help Ctrl+C Exit b Bans r Kind /Set N Step"
			checks := "h Health g Gaps o Stats s Context Enforcement unverified. x Reports v Firewall"
			if width-2 < len(keys) {
				title = "SYSwarden | Local alerts | READ ONLY | No replay"
				if review.dashboard {
					title = "Local alerts | READ ONLY | No replay"
				}
				keys = "p Pause f Source i IP c All Enter Info ?Help Ctrl+C Exit"
				checks = "g Gaps s Context v Firewall N Step Enforcement unverified."
			}
			if review.afterBan.code != "" {
				keys = watch + "   Same IP and service   p Pause"
			} else if review.waitBan {
				keys = "WAF BANNED watch   L Review now   p Pause   Ctrl+C Exit"
			} else if watch != "" {
				keys = "[ ] WAF watch " + watch + " B Cancel ?Help Ctrl+C Exit"
				checks = "Tab  Receipt order   " + pairOrders[review.pairOrder].label
				if width >= 80 {
					checks += "   x Reports v Firewall"
				}
			}
			switch page {
			case "help":
				keys = "ALL   A Await allow after ban   D Await detection"
			case "bans":
				title = "SYSwarden | Local alerts | READ ONLY | No replay"
				checks = "Back on the feed   g Gaps   x Reports v Firewall"
				keys = "Esc Feed   p Resume   ? Help   Ctrl+C Exit"
			case "comparison":
				title = "SYSwarden | Compare receipts | READ ONLY | No replay"
				checks = "h Health   g Gaps   x Reports v Firewall"
				keys = "Esc Feed   p Resume   ? Help   Ctrl+C Exit"
			case "ban-review":
				title = "SYSwarden | WAF ban review | READ ONLY | No replay"
				checks = "Expiry and removal unknown.   x Reports v Firewall"
				keys = "L Ban list   Esc Detail   p Resume   ? Help   Ctrl+C Exit"
			default:
				if review.dashboard {
					title += " | Esc Dashboard"
				}
			}
			frame.Clear().
				AddText(title, true, tview.AlignLeft, tcell.ColorLightSkyBlue).
				AddText(keys, false, tview.AlignLeft, tcell.ColorYellow).
				AddText(checks, false, tview.AlignLeft, tcell.ColorSilver)
		}
		return x + 1, y + 1, max(0, width-2), max(0, height-2)
	})

	frame.SetBorder(true).
		SetBorderColor(tcell.ColorSteelBlue).
		SetTitleColor(tcell.ColorWhite).
		SetTitleAlign(tview.AlignCenter)

	return frame
}

func runAlertsScreen(parent context.Context, app *tview.Application, kernelSource, wafSource alertTUISource, probe topologyProbe) error {
	_, err := runAlertsViewer(parent, app, kernelSource, wafSource, probe, "")
	return err
}

const (
	dashboardPauseNext    = "NEXT+"
	dashboardOpenFirewall = "FIRE+"
	dashboardPauseRepeat  = "PAIR+"
	dashboardOpenGroup    = "VIEW+"
	dashboardWatchBoth    = "BOTH+ALL"
	dashboardBanList      = "BANS+ALL"
)

// A dashboard choice carries no address, service label or receipt number.
// Match complete literals using the same closed kinds as the live viewer.
func dashboardFilter(choice string) (source string, kind int, ok bool) {
	if _, _, both := overlapChoice(choice); both || choice == dashboardBanList || afterBanChoice(choice) != "" {
		return "", 0, true
	}
	repeated, ok := strings.CutPrefix(choice, dashboardPauseRepeat)
	if !ok {
		repeated, ok = strings.CutPrefix(choice, dashboardOpenGroup)
	}
	if ok {
		if repeated == "WAF+JSON ERROR" {
			return "", 0, false
		}
		choice = repeated
	} else if next, fire := strings.CutPrefix(choice, dashboardOpenFirewall); fire {
		choice = next
	} else {
		choice = strings.TrimPrefix(choice, dashboardPauseNext)
	}
	switch choice {
	case "ALL":
		return "", 0, true
	case "WAF", "KERNEL":
		return choice, 0, true
	}
	for i, k := range reportKinds {
		if k.source == "WAF" && choice == "WAF+"+k.code {
			return "WAF", i + 1, true
		}
	}
	return "", 0, false
}

// Apply the complete selection before either collector can deliver a row.
func (v *alertReview) startDashboardFeed(choice string) bool {
	filter, kind, ok := dashboardFilter(choice)
	if !ok {
		return false
	}
	v.dashboard = true
	v.setFilterKind(filter, "", "", kind)
	v.cancelWatch()
	v.waitBan = choice == dashboardBanList
	if code := afterBanChoice(choice); code != "" {
		v.afterBan = banWatch{code: code, first: v.seen + 1}
	}
	v.openOnNext = strings.HasPrefix(choice, dashboardOpenFirewall)
	v.pauseNext = v.openOnNext || strings.HasPrefix(choice, dashboardPauseNext)
	v.repeatFrom = 0
	v.openOnRepeat = strings.HasPrefix(choice, dashboardOpenGroup)
	v.pairWAF, v.pairOrder, v.waitBoth = overlapChoice(choice)
	if v.waitBoth || v.openOnRepeat || strings.HasPrefix(choice, dashboardPauseRepeat) {
		v.repeatFrom = v.seen + 1
	}
	v.updateStatus()
	return true
}

// Both entry points use the same event loop, probes and source callbacks.
// An empty source denotes standalone operation with no dashboard return.
func runAlertsViewer(parent context.Context, app *tview.Application, kernelSource, wafSource alertTUISource, probe topologyProbe, source string) (bool, error) {
	if parent.Err() != nil {
		return false, parent.Err()
	}
	ctx, cancel := context.WithCancel(parent)
	defer cancel()

	back := false
	review := newAlertReview()
	if source != "" && !review.startDashboardFeed(source) {
		return false, errors.New("unsupported local alert selection")
	}
	panel := newTopologyPanel()
	app.SetBeforeDrawFunc(func(tcell.Screen) bool {
		now := time.Now()
		panel.render(now)
		review.renderHealth(panel, now)
		return false
	})
	kernelStatus := tview.NewTextView().
		SetTextColor(tcell.ColorYellow).
		SetText(alertTerminalStatus("KERNEL", alertSourceStatus{}))
	wafStatus := tview.NewTextView().
		SetTextColor(tcell.ColorYellow).
		SetText(alertTerminalStatus("WAF", alertSourceStatus{}))
	frame := alertFrame(review, panel, kernelStatus, wafStatus)
	uiQueue := newAlertUIQueue(ctx, app)
	var streams sync.WaitGroup
	var startStreams sync.Once
	uiStarted := false
	start := func() {
		startStreams.Do(func() {
			uiStarted = true
			go uiQueue.run()
			if probe != nil {
				streams.Add(1)
				go func() {
					defer streams.Done()
					panel.follow(ctx, uiQueue, probe)
				}()
			}
			streams.Add(2)
			go func() {
				defer streams.Done()
				kernelSource(ctx, uiQueue, review, kernelStatus)
			}()
			go func() {
				defer streams.Done()
				wafSource(ctx, uiQueue, review, wafStatus)
			}()
		})
	}

	applicationReady := make(chan struct{})
	applicationReturned := make(chan struct{})
	var markApplicationReady sync.Once
	shutdownDone := make(chan struct{})
	go func() {
		<-ctx.Done()
		// Prevent a late first draw from adding workers concurrently with Wait.
		startStreams.Do(func() {})
		streams.Wait()
		if uiStarted {
			select {
			case <-uiQueue.done:
			case <-applicationReturned:
				// An EventError can end tview while an update is queued. Stream
				// reaping must not depend on that UI worker returning.
			}
		}
		select {
		case <-applicationReady:
			app.Stop()
		case <-applicationReturned:
			// Run failed before the first draw, so there is no screen to stop.
		}
		close(shutdownDone)
	}()

	app.SetAfterDrawFunc(func(tcell.Screen) {
		markApplicationReady.Do(func() { close(applicationReady) })
		start()
	})
	app.SetInputCapture(func(event *tcell.EventKey) *tcell.EventKey {
		if event.Key() == tcell.KeyEscape && review.dashboard {
			if page, _ := review.pages.GetFrontPage(); page == "feed" && ctx.Err() == nil {
				back = true
				cancel()
				return nil
			}
		}
		if event.Key() == tcell.KeyCtrlC {
			back = false
			// Keep the tview event loop alive until the context-bound followers
			// have exited and been reaped. This lets any already queued update
			// complete instead of stranding QueueUpdate callers after Run.
			cancel()
			return nil
		}
		return review.key(event)
	})

	err := app.SetRoot(frame, true).EnableMouse(true).Run()
	close(applicationReturned)
	cancel()
	<-shutdownDone
	return back && parent.Err() == nil && err == nil, err
}

// Use the follower's acceptance decision for both displays. Only the safe
// label and receipt time cross the UI queue, never a raw diagnostic.
func (queue *alertUIQueue) sourceReporter(source string, view *tview.TextView, last *time.Time) func(alertSourceStatus) {
	var applied uint64 // Owned by the application loop.
	return func(status alertSourceStatus) {
		display, received, sequence := alertTerminalStatus(source, status), status.LastLiveEvent, status.sequence
		queue.enqueue(true, func() {
			if sequence < applied || received.Before(*last) {
				return
			}
			applied = sequence
			*last = received
			view.SetText(display)
		})
	}
}

func StreamKernelLogs(ctx context.Context, queue *alertUIQueue, review *alertReview, statusView *tview.TextView) {
	runKernelSource(
		ctx,
		func(phase alertStreamPhase, line string, received time.Time) bool {
			display, ok := kernelTerminalRow(line, phase, received)
			if !ok {
				return false
			}
			return queue.enqueue(false, func() { review.receive(display) })
		},
		queue.sourceReporter("KERNEL", statusView, &review.lastKernel),
	)
}

func streamWAF(ctx context.Context, queue *alertUIQueue, review *alertReview, statusView *tview.TextView) {
	runWAFSource(
		ctx,
		func(phase alertStreamPhase, line string, received time.Time) bool {
			display, ok := wafTerminalRow(line, phase, received)
			return queue.enqueue(!ok, func() { review.receive(display) }) && ok
		},
		queue.sourceReporter("WAF", statusView, &review.lastWAF),
	)
}

func init() {
	rootCmd.AddCommand(alertsCmd)
}

func runTextModeFallback(ctx context.Context) {
	fmt.Println("=== SYSwarden TEXT MODE FALLBACK (Non-Interactive) ===")
	fmt.Println("Streaming new LIVE telemetry from the current boundary to standard output...")

	var streams sync.WaitGroup
	streams.Add(2)
	go func() {
		defer streams.Done()
		StreamKernelLogsText(ctx)
	}()
	go func() {
		defer streams.Done()
		streamWAFText(ctx)
	}()

	<-ctx.Done()
	streams.Wait()
}

func StreamKernelLogsText(ctx context.Context) {
	reportStatus := newAlertTextStatusReporter(os.Stdout, "KERNEL")
	runKernelSource(
		ctx,
		func(phase alertStreamPhase, line string, received time.Time) bool {
			row, ok := kernelTerminalRow(line, phase, received)
			if ok {
				fmt.Println(formatAlertTextRow(row, phase))
			}
			return ok
		},
		reportStatus,
	)
}

func streamWAFText(ctx context.Context) {
	reportStatus := newAlertTextStatusReporter(os.Stdout, "WAF")
	runWAFSource(
		ctx,
		func(phase alertStreamPhase, line string, received time.Time) bool {
			row, ok := wafTerminalRow(line, phase, received)
			fmt.Println(formatAlertTextRow(row, phase))
			return ok
		},
		reportStatus,
	)
}
