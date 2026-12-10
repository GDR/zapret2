package tui

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/charmbracelet/bubbles/progress"
	"github.com/charmbracelet/bubbles/spinner"
	"github.com/charmbracelet/bubbles/viewport"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"

	"github.com/bol-van/zapret2/go-blockcheck/internal/events"
)

type eventMsg struct {
	ev events.Event
	ok bool
}

type tickMsg time.Time

type workerSlot struct {
	status   string
	strategy string
	started  time.Time
}

type dashboardModel struct {
	bus        *events.Bus
	cancel     context.CancelFunc
	startedAt  time.Time
	width      int
	height     int
	workersCnt int

	spin    spinner.Model
	prog    progress.Model
	winVP   viewport.Model
	logVP   viewport.Model
	readyVP bool

	phase       string
	module      string
	curTarget   string
	completed   int
	total       int
	passedCount int
	showLog     bool
	done        bool
	stopping    bool
	activeTab   int // 0=Summary, 1=Common, 2=Coverage
	summaryEv   *events.Event
	finalErr    error

	slots   []workerSlot
	winners []string
	logs    []string
}

// RunDashboard runs the live Bubble Tea dashboard consuming events from bus.
// Returns the final Summary event (so main can also print it to stdout scrollback) and any error.
func RunDashboard(bus *events.Bus, cancel context.CancelFunc, workers int) (*events.Event, error) {
	sp := spinner.New()
	sp.Spinner = spinner.Dot
	sp.Style = styleFocused

	pr := progress.New(progress.WithDefaultGradient())

	slots := make([]workerSlot, max(1, workers))
	for i := range slots {
		slots[i] = workerSlot{status: "idle"}
	}

	m := dashboardModel{
		bus:        bus,
		cancel:     cancel,
		startedAt:  time.Now(),
		workersCnt: max(1, workers),
		spin:       sp,
		prog:       pr,
		slots:      slots,
		phase:      "initializing...",
	}

	p := tea.NewProgram(m, tea.WithAltScreen())
	finalModel, err := p.Run()
	if err != nil {
		return nil, err
	}
	dm := finalModel.(dashboardModel)
	return dm.summaryEv, dm.finalErr
}

func waitEvent(bus *events.Bus) tea.Cmd {
	return func() tea.Msg {
		ev, ok := <-bus.Ch
		return eventMsg{ev: ev, ok: ok}
	}
}

func tickEvery() tea.Cmd {
	return tea.Tick(200*time.Millisecond, func(t time.Time) tea.Msg { return tickMsg(t) })
}

func (m dashboardModel) Init() tea.Cmd {
	return tea.Batch(m.spin.Tick, waitEvent(m.bus), tickEvery())
}

func (m dashboardModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	var cmds []tea.Cmd

	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width = msg.Width
		m.height = msg.Height
		m.prog.Width = max(10, m.contentWidth()-14)
		vpHeight := max(6, msg.Height-m.workersCnt-13)
		if !m.readyVP {
			m.winVP = viewport.New(max(20, msg.Width-6), vpHeight)
			m.logVP = viewport.New(max(20, msg.Width-6), vpHeight)
			m.readyVP = true
		} else {
			m.winVP.Width = max(20, msg.Width-6)
			m.winVP.Height = vpHeight
			m.logVP.Width = max(20, msg.Width-6)
			m.logVP.Height = vpHeight
		}
		m.refreshViewports()

	case tea.KeyMsg:
		switch msg.String() {
		case "ctrl+c", "q":
			if m.done {
				return m, tea.Quit
			}
			m.stopping = true
			m.phase = "terminating & cleaning firewall rules..."
			m.cancel()
		case "l":
			m.showLog = !m.showLog
		case "tab", "right":
			if m.done {
				m.activeTab = (m.activeTab + 1) % 3
				m.refreshViewports()
			}
		case "shift+tab", "left":
			if m.done {
				m.activeTab = (m.activeTab + 2) % 3
				m.refreshViewports()
			}
		case "up", "k":
			if m.showLog && !m.done {
				m.logVP.LineUp(1)
			} else {
				m.winVP.LineUp(1)
			}
		case "down", "j":
			if m.showLog && !m.done {
				m.logVP.LineDown(1)
			} else {
				m.winVP.LineDown(1)
			}
		}

	case spinner.TickMsg:
		var cmd tea.Cmd
		m.spin, cmd = m.spin.Update(msg)
		cmds = append(cmds, cmd)

	case tickMsg:
		if !m.done {
			cmds = append(cmds, tickEvery())
		}

	case eventMsg:
		if !msg.ok {
			m.done = true
			return m, nil
		}
		m.handleEvent(msg.ev)
		cmds = append(cmds, waitEvent(m.bus))
	}

	return m, tea.Batch(cmds...)
}

func (m *dashboardModel) handleEvent(ev events.Event) {
	switch ev.Kind {
	case events.KindPhase:
		m.phase = ev.Title
		m.appendLog(styleTitle.Render("* " + ev.Title))
	case events.KindModule:
		m.module = ev.Module
		m.curTarget = fmt.Sprintf("%s ipv%d %s", ev.TestName, ev.IPv, ev.Domain)
		m.appendLog(styleMuted.Render("module: " + ev.Module))
	case events.KindInfo:
		m.appendLog(ev.Message)
	case events.KindWarning:
		m.appendLog(styleWarn.Render("WARNING: " + ev.Message))
	case events.KindWorkerState:
		if ev.WorkerSlot >= 0 && ev.WorkerSlot < len(m.slots) {
			m.slots[ev.WorkerSlot] = workerSlot{
				status:   ev.Status,
				strategy: ev.Strategy,
				started:  time.Now(),
			}
		}
	case events.KindProbeResult:
		if ev.OK {
			m.passedCount++
			line := fmt.Sprintf("%s [%s ipv%d %s] nfqws2 %s (%dms)",
				styleOK.Render("✓"), ev.TestName, ev.IPv, ev.Domain, ev.Strategy, ev.Duration.Milliseconds())
			m.winners = append(m.winners, line)
			m.appendLog(line)
		} else {
			m.appendLog(fmt.Sprintf("%s [W%d] %s (code=%d, %dms)",
				styleFail.Render("✗"), ev.WorkerSlot+1, truncate(ev.Strategy, 70), ev.Code, ev.Duration.Milliseconds()))
		}
		m.refreshViewports()
	case events.KindProgress:
		m.completed = ev.Completed
		m.total = ev.Total
	case events.KindSummary:
		evCopy := ev
		m.summaryEv = &evCopy
		m.refreshViewports()
	case events.KindDone:
		m.done = true
		m.finalErr = ev.Err
		for i := range m.slots {
			m.slots[i] = workerSlot{status: "idle"}
		}
		m.refreshViewports()
	}
}

func (m *dashboardModel) appendLog(line string) {
	const maxLogs = 500
	m.logs = append(m.logs, line)
	if len(m.logs) > maxLogs {
		m.logs = m.logs[len(m.logs)-maxLogs:]
	}
}

func (m *dashboardModel) refreshViewports() {
	if !m.readyVP {
		return
	}
	if m.done && m.summaryEv != nil {
		m.winVP.SetContent(fitLines(strings.Split(m.renderSummaryTab(), "\n"), m.viewportWidth()))
		return
	}
	if len(m.winners) == 0 {
		m.winVP.SetContent(styleMuted.Render("No working strategies found yet..."))
	} else {
		m.winVP.SetContent(fitLines(m.winners, m.viewportWidth()))
		m.winVP.GotoBottom()
	}
	m.logVP.SetContent(fitLines(m.logs, m.viewportWidth()))
	m.logVP.GotoBottom()
}

// contentWidth is the usable width inside a bordered panel (border + padding removed).
func (m dashboardModel) contentWidth() int {
	return max(38, m.width-4)
}

func (m dashboardModel) viewportWidth() int {
	return max(20, m.width-6)
}

func (m dashboardModel) renderSummaryTab() string {
	ev := m.summaryEv
	if ev == nil {
		return ""
	}
	var lines []string
	switch m.activeTab {
	case 0:
		lines = ev.Summary
	case 1:
		if ev.DomainCount <= 1 {
			return styleMuted.Render("COMMON intersection is only computed when testing multiple domains.")
		}
		lines = ev.Common
	case 2:
		if ev.DomainCount <= 1 {
			return styleMuted.Render("COVERAGE is only computed when testing multiple domains.")
		}
		for _, c := range ev.Coverage {
			lines = append(lines, fmt.Sprintf("%d/%d : %s", c.Count, c.Total, c.Strategy))
		}
	}
	if len(lines) == 0 {
		return styleMuted.Render("(none)")
	}
	return strings.Join(lines, "\n")
}

func (m dashboardModel) View() string {
	elapsed := time.Since(m.startedAt).Truncate(time.Second)

	// Header
	statusStr := m.spin.View() + " " + m.phase
	if m.done {
		if m.finalErr != nil {
			statusStr = styleWarn.Render("Stopped: " + m.finalErr.Error())
		} else {
			statusStr = styleOK.Render("✓ Scan Complete")
		}
	}
	headerLines := []string{
		fmt.Sprintf("%s  %s  %s",
			styleTitle.Render("zapret2 go-blockcheck"),
			styleMuted.Render(fmt.Sprintf("elapsed %s", elapsed)),
			styleOK.Render(fmt.Sprintf("working: %d", m.passedCount)),
		),
		fmt.Sprintf("%s  %s", statusStr, styleMuted.Render(m.module)),
	}
	if m.total > 0 {
		pct := float64(m.completed) / float64(m.total)
		if pct > 1 {
			pct = 1
		}
		headerLines = append(headerLines, fmt.Sprintf("%s %d/%d", m.prog.ViewAs(pct), m.completed, m.total))
	}
	for i := range headerLines {
		headerLines[i] = fitLine(headerLines[i], m.contentWidth())
	}
	header := styleHeaderBox.Width(max(40, m.width-2)).Render(strings.Join(headerLines, "\n"))

	if m.done && m.summaryEv != nil {
		tabs := []string{"SUMMARY", "COMMON", "COVERAGE"}
		var tabBar []string
		for i, t := range tabs {
			if i == m.activeTab {
				tabBar = append(tabBar, styleActiveTab.Render(t))
			} else {
				tabBar = append(tabBar, styleInactiveTab.Render(t))
			}
		}
		body := stylePanel.Width(max(40, m.width-2)).Render(
			lipgloss.JoinHorizontal(lipgloss.Top, tabBar...) + "\n\n" + m.winVP.View(),
		)
		footer := styleMuted.Render("←/→ or tab switch view • ↑/↓ scroll • q/ctrl+c exit (summary will also print to terminal)")
		return header + "\n" + body + "\n" + fitLine(footer, m.contentWidth()) + "\n"
	}

	// Active worker slots
	var wLines []string
	wLines = append(wLines, styleSectionTitle.Render(fmt.Sprintf("Workers (%d)", len(m.slots))))
	innerWidth := m.contentWidth()
	for i, s := range m.slots {
		if s.status == "idle" {
			line := fmt.Sprintf("  %s %s", styleMuted.Render(fmt.Sprintf("[W%d]", i+1)), styleMuted.Render("idle"))
			wLines = append(wLines, fitLine(line, innerWidth))
			continue
		}
		ms := time.Since(s.started).Milliseconds()
		msText := fmt.Sprintf("%dms", ms)
		prefix := fmt.Sprintf("  %s %s %-8s ",
			styleFocused.Render(fmt.Sprintf("[W%d]", i+1)),
			m.spin.View(),
			s.status,
		)
		stratWidth := max(8, innerWidth-ansi.StringWidth(prefix)-ansi.StringWidth(msText)-1)
		line := prefix + ansi.Truncate(s.strategy, stratWidth, "…") + " " + styleMuted.Render(msText)
		wLines = append(wLines, fitLine(line, innerWidth))
	}
	workersPanel := stylePanel.Width(max(40, m.width-2)).Render(strings.Join(wLines, "\n"))

	// Main pane: either working strategies or verbose log
	var mainTitle, mainBody string
	if m.showLog {
		mainTitle = styleSectionTitle.Render("Verbose Log") + styleMuted.Render("  (press l for working strategies)")
		mainBody = m.logVP.View()
	} else {
		mainTitle = styleSectionTitle.Render(fmt.Sprintf("Working Strategies (%d)", len(m.winners))) + styleMuted.Render("  (press l for verbose log)")
		mainBody = m.winVP.View()
	}
	mainPanel := stylePanel.Width(max(40, m.width-2)).Render(fitLine(mainTitle, m.contentWidth()) + "\n" + mainBody)

	footer := styleMuted.Render("l toggle log • ↑/↓ scroll • q/ctrl+c stop & cleanup firewall")
	return header + "\n" + workersPanel + "\n" + mainPanel + "\n" + fitLine(footer, m.contentWidth()) + "\n"
}

func truncate(s string, maxLen int) string {
	if maxLen < 4 {
		return ansi.Truncate(s, max(0, maxLen), "")
	}
	return ansi.Truncate(s, maxLen, "…")
}

// fitLine hard-truncates a (possibly styled) line to the given display width so
// it can never wrap and corrupt the dashboard layout.
func fitLine(s string, width int) string {
	if width <= 0 {
		return ""
	}
	return ansi.Truncate(s, width, "…")
}

func fitLines(lines []string, width int) string {
	out := make([]string, 0, len(lines))
	for _, block := range lines {
		for _, line := range strings.Split(block, "\n") {
			out = append(out, fitLine(line, width))
		}
	}
	return strings.Join(out, "\n")
}
