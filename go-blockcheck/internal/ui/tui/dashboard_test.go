package tui

import (
	"strings"
	"testing"
	"time"

	"github.com/charmbracelet/x/ansi"
)

func TestDashboardLinesFitWidth(t *testing.T) {
	m := dashboardModel{
		width:      60,
		height:     40,
		workersCnt: 3,
		phase:      "probing",
		slots: []workerSlot{
			{status: "probing", strategy: strings.Repeat("--lua-desync=fake:very-long-flag ", 20), started: time.Now()},
			{status: "starting", strategy: strings.Repeat("x", 500), started: time.Now()},
			{status: "idle"},
		},
	}
	out := m.View()
	for i, line := range strings.Split(out, "\n") {
		if w := ansi.StringWidth(line); w > m.width {
			t.Errorf("line %d width %d > %d: %q", i, w, m.width, line)
		}
	}
}
