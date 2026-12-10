package tui

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"

	"github.com/bol-van/zapret2/go-blockcheck/internal/config"
)

type wizardField int

const (
	fieldDomains wizardField = iota
	fieldSuite
	fieldIPv
	fieldHTTP
	fieldTLS12
	fieldTLS13
	fieldHTTP3
	fieldScanLevel
	fieldTimeout
	fieldWorkers
	fieldRepeats
	fieldStart
	fieldCount
)

var (
	suiteChoices     = []string{"standard", "extended", "custom"}
	ipvChoices       = []string{"4", "6", "46"}
	scanLevelChoices = []config.ScanLevel{config.ScanVeryQuick, config.ScanQuick, config.ScanStandard, config.ScanForce}
	timeoutChoices   = []time.Duration{
		time.Second,
		2 * time.Second,
		3 * time.Second,
		5 * time.Second,
		8 * time.Second,
		10 * time.Second,
		15 * time.Second,
		20 * time.Second,
	}
)

type wizardModel struct {
	cfg           *config.Config
	focus         wizardField
	domInput      textinput.Model
	domainChoices []string
	domainCursor  int
	suiteIdx      int
	ipvIdx        int
	scanIdx       int
	timeoutIdx    int
	confirmed     bool
	cancelled     bool
}

// RunWizard displays an interactive Bubble Tea setup form and updates cfg in place.
// Returns confirmed=true if the user chose to start the scan, false if cancelled.
func RunWizard(cfg *config.Config) (bool, error) {
	ti := textinput.New()
	ti.SetValue(strings.Join(cfg.Domains, " "))
	ti.Placeholder = "rutracker.org example.com"
	ti.Focus()
	ti.Width = 52

	m := wizardModel{
		cfg:           cfg,
		focus:         fieldDomains,
		domInput:      ti,
		domainChoices: buildDomainChoices(cfg.Domains, cfg.DNSCheckDom),
		suiteIdx:      indexOf(suiteChoices, cfg.TestSuite),
		ipvIdx:        ipvIndex(cfg.IPVs),
		scanIdx:       indexOfScan(scanLevelChoices, cfg.ScanLevel),
		timeoutIdx:    timeoutIndex(cfg.CurlMaxTime),
	}

	p := tea.NewProgram(m)
	finalModel, err := p.Run()
	if err != nil {
		return false, err
	}
	wm := finalModel.(wizardModel)
	if wm.cancelled || !wm.confirmed {
		return false, nil
	}
	doms := strings.Fields(wm.domInput.Value())
	if len(doms) > 0 {
		cfg.Domains = doms
	}
	cfg.TestSuite = suiteChoices[wm.suiteIdx]
	cfg.IPVs = config.ParseIPVs(ipvChoices[wm.ipvIdx])
	cfg.ScanLevel = scanLevelChoices[wm.scanIdx]
	cfg.CurlMaxTime = timeoutChoices[wm.timeoutIdx]
	return true, nil
}

func (m wizardModel) Init() tea.Cmd {
	return textinput.Blink
}

func (m wizardModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.KeyMsg:
		switch msg.String() {
		case "ctrl+c", "esc":
			m.cancelled = true
			return m, tea.Quit
		case "shift+tab":
			m.moveFocus(-1)
			return m, m.syncFocus()
		case "tab":
			m.moveFocus(1)
			return m, m.syncFocus()
		case "up":
			if m.focus == fieldDomains {
				m.moveDomainCursor(-1)
			} else {
				m.moveFocus(-1)
				return m, m.syncFocus()
			}
			return m, nil
		case "down":
			if m.focus == fieldDomains {
				m.moveDomainCursor(1)
			} else {
				m.moveFocus(1)
				return m, m.syncFocus()
			}
			return m, nil
		case "left", "h":
			if m.focus != fieldDomains {
				m.step(-1)
				return m, nil
			}
		case "right", "l":
			if m.focus != fieldDomains {
				m.step(1)
				return m, nil
			}
		case " ":
			if m.focus == fieldDomains {
				m.toggleDomain(m.domainCursor)
				return m, nil
			}
			m.step(1)
			return m, nil
		case "enter":
			if m.focus == fieldStart {
				m.commitDomainInput()
				m.confirmed = true
				return m, tea.Quit
			}
			m.moveFocus(1)
			return m, m.syncFocus()
		}
	}

	if m.focus == fieldDomains {
		var cmd tea.Cmd
		m.domInput, cmd = m.domInput.Update(msg)
		return m, cmd
	}
	return m, nil
}

func (m *wizardModel) syncFocus() tea.Cmd {
	if m.focus == fieldDomains {
		return m.domInput.Focus()
	}
	m.domInput.Blur()
	return nil
}

// moveFocus commits any custom domains typed into the input, then changes the focused field.
func (m *wizardModel) moveFocus(delta int) {
	m.commitDomainInput()
	m.focus = (m.focus + wizardField(delta) + fieldCount) % fieldCount
}

// domainList is the persistent choice list plus any domains currently typed in the input.
func (m wizardModel) domainList() []string {
	list := append([]string(nil), m.domainChoices...)
	seen := make(map[string]bool, len(list))
	for _, d := range list {
		seen[d] = true
	}
	for _, d := range strings.Fields(m.domInput.Value()) {
		if !seen[d] {
			list = append(list, d)
			seen[d] = true
		}
	}
	return list
}

// commitDomainInput remembers custom domains from the input so they stay in the list
// (and remain toggleable) even when later deselected.
func (m *wizardModel) commitDomainInput() {
	seen := make(map[string]bool, len(m.domainChoices))
	for _, d := range m.domainChoices {
		seen[d] = true
	}
	for _, d := range strings.Fields(m.domInput.Value()) {
		if !seen[d] {
			m.domainChoices = append(m.domainChoices, d)
			seen[d] = true
		}
	}
}

func (m *wizardModel) moveDomainCursor(delta int) {
	list := m.domainList()
	if len(list) == 0 {
		return
	}
	m.domainCursor = (m.domainCursor + delta + len(list)) % len(list)
}

// toggleDomain adds or removes the highlighted domain from the free-form input.
func (m *wizardModel) toggleDomain(idx int) {
	list := m.domainList()
	if idx < 0 || idx >= len(list) {
		return
	}
	target := list[idx]
	fields := strings.Fields(m.domInput.Value())
	out := make([]string, 0, len(fields)+1)
	found := false
	for _, f := range fields {
		if f == target {
			found = true
			continue
		}
		out = append(out, f)
	}
	if !found {
		out = append(out, target)
	}
	m.domInput.SetValue(strings.Join(out, " "))
}

// selectedDomains parses the current input into a lookup set for the checkbox list.
func (m wizardModel) selectedDomains() map[string]bool {
	set := make(map[string]bool)
	for _, f := range strings.Fields(m.domInput.Value()) {
		set[f] = true
	}
	return set
}

func buildDomainChoices(initial, extra []string) []string {
	seen := make(map[string]bool)
	var out []string
	add := func(d string) {
		d = strings.TrimSpace(d)
		if d == "" || seen[d] {
			return
		}
		seen[d] = true
		out = append(out, d)
	}
	for _, d := range initial {
		add(d)
	}
	for _, d := range extra {
		add(d)
	}
	return out
}

func (m *wizardModel) step(delta int) {
	switch m.focus {
	case fieldSuite:
		m.suiteIdx = (m.suiteIdx + delta + len(suiteChoices)) % len(suiteChoices)
	case fieldIPv:
		m.ipvIdx = (m.ipvIdx + delta + len(ipvChoices)) % len(ipvChoices)
	case fieldHTTP:
		m.cfg.EnableHTTP = !m.cfg.EnableHTTP
	case fieldTLS12:
		m.cfg.EnableHTTPSTLS12 = !m.cfg.EnableHTTPSTLS12
	case fieldTLS13:
		m.cfg.EnableHTTPSTLS13 = !m.cfg.EnableHTTPSTLS13
	case fieldHTTP3:
		m.cfg.EnableHTTP3 = !m.cfg.EnableHTTP3
	case fieldScanLevel:
		m.scanIdx = (m.scanIdx + delta + len(scanLevelChoices)) % len(scanLevelChoices)
	case fieldTimeout:
		m.timeoutIdx = (m.timeoutIdx + delta + len(timeoutChoices)) % len(timeoutChoices)
	case fieldWorkers:
		m.cfg.Workers += delta
		if m.cfg.Workers < 1 {
			m.cfg.Workers = 1
		}
		if m.cfg.Workers > 16 {
			m.cfg.Workers = 16
		}
	case fieldRepeats:
		m.cfg.Repeats += delta
		if m.cfg.Repeats < 1 {
			m.cfg.Repeats = 1
		}
		if m.cfg.Repeats > 10 {
			m.cfg.Repeats = 10
		}
	}
}

func (m wizardModel) View() string {
	var b strings.Builder
	b.WriteString(styleTitle.Render("zapret2 go-blockcheck — Setup"))
	b.WriteString("\n")
	b.WriteString(styleWarn.Render("Note: disable zapret/VPN before scanning for accurate DPI results."))
	b.WriteString("\n\n")

	row := func(f wizardField, label, val string) {
		cursor := "  "
		lbl := fmt.Sprintf("%-18s", label)
		if m.focus == f {
			cursor = styleFocused.Render("> ")
			lbl = styleFocused.Render(lbl)
		}
		fmt.Fprintf(&b, "%s%s %s\n", cursor, lbl, val)
	}

	boolBox := func(v bool) string {
		if v {
			return styleOK.Render("[x] enabled")
		}
		return styleMuted.Render("[ ] disabled")
	}

	row(fieldDomains, "Domain pool:", m.domInput.View())
	selected := m.selectedDomains()
	for i, d := range m.domainList() {
		cursor := "  "
		if m.focus == fieldDomains && i == m.domainCursor {
			cursor = "> "
		}
		box := styleMuted.Render("[ ]")
		if selected[d] {
			box = styleOK.Render("[x]")
		}
		fmt.Fprintf(&b, "    %s%s %s\n", cursor, box, d)
	}
	row(fieldSuite, "Test Suite:", fmt.Sprintf("< %s >", suiteChoices[m.suiteIdx]))
	row(fieldIPv, "IP Version:", fmt.Sprintf("< ipv%s >", ipvChoices[m.ipvIdx]))
	row(fieldHTTP, "Check HTTP:", boolBox(m.cfg.EnableHTTP))
	row(fieldTLS12, "Check TLS 1.2:", boolBox(m.cfg.EnableHTTPSTLS12))
	row(fieldTLS13, "Check TLS 1.3:", boolBox(m.cfg.EnableHTTPSTLS13))
	row(fieldHTTP3, "Check HTTP/3:", boolBox(m.cfg.EnableHTTP3))
	row(fieldScanLevel, "Scan Level:", fmt.Sprintf("< %s >", scanLevelChoices[m.scanIdx]))
	row(fieldTimeout, "Probe Timeout:", fmt.Sprintf("< %s >", timeoutChoices[m.timeoutIdx]))
	row(fieldWorkers, "Workers (-j):", fmt.Sprintf("< %s >", strconv.Itoa(m.cfg.Workers)))
	row(fieldRepeats, "Repeats:", fmt.Sprintf("< %s >", strconv.Itoa(m.cfg.Repeats)))

	b.WriteString("\n")
	btn := "[ Start Scan ]"
	if m.focus == fieldStart {
		btn = styleActiveTab.Render("▶ Start Scan")
	} else {
		btn = styleInactiveTab.Render("  Start Scan")
	}
	b.WriteString("  " + btn + "\n\n")
	b.WriteString(styleMuted.Render("type to add a domain • space toggles list • tab/↑/↓ navigate • enter confirm • esc quit"))
	b.WriteString("\n")
	b.WriteString(styleMuted.Render("selected domains rotate A→B→C per probe (and across repeats/workers), not scanned separately"))
	return styleHeaderBox.Render(b.String()) + "\n"
}

func indexOf(ss []string, target string) int {
	for i, s := range ss {
		if s == target {
			return i
		}
	}
	return 0
}

func indexOfScan(ss []config.ScanLevel, target config.ScanLevel) int {
	for i, s := range ss {
		if s == target {
			return i
		}
	}
	return 2 // standard
}

// timeoutIndex returns the preset closest to the configured probe timeout.
func timeoutIndex(target time.Duration) int {
	best := 0
	bestDiff := time.Duration(1<<63 - 1)
	for i, d := range timeoutChoices {
		diff := d - target
		if diff < 0 {
			diff = -diff
		}
		if diff < bestDiff {
			best = i
			bestDiff = diff
		}
	}
	return best
}

func ipvIndex(ipvs []int) int {
	if len(ipvs) == 2 {
		return 2
	}
	if len(ipvs) == 1 && ipvs[0] == 6 {
		return 1
	}
	return 0
}
