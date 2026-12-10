package tui

import (
	"testing"
	"time"

	"github.com/charmbracelet/bubbles/textinput"
)

func TestTimeoutIndex(t *testing.T) {
	cases := map[time.Duration]int{
		time.Second:      0,
		2 * time.Second:  1,
		4 * time.Second:  2,
		20 * time.Second: 7,
		60 * time.Second: 7,
	}
	for in, want := range cases {
		if got := timeoutIndex(in); got != want {
			t.Errorf("timeoutIndex(%s) = %d, want %d", in, got, want)
		}
	}
}

func TestToggleDomain(t *testing.T) {
	ti := textinput.New()
	ti.SetValue("rutracker.org")

	m := &wizardModel{
		domInput:      ti,
		domainChoices: []string{"rutracker.org", "bbc.com", "ej.ru"},
	}

	m.toggleDomain(1)
	if got := m.domInput.Value(); got != "rutracker.org bbc.com" {
		t.Fatalf("after add: %q", got)
	}

	m.toggleDomain(0)
	if got := m.domInput.Value(); got != "bbc.com" {
		t.Fatalf("after remove: %q", got)
	}

	m.moveDomainCursor(-1)
	if m.domainCursor != 2 {
		t.Fatalf("cursor = %d, want 2", m.domainCursor)
	}
}

func TestCustomDomains(t *testing.T) {
	ti := textinput.New()
	ti.SetValue("a.com custom.com")
	m := &wizardModel{
		domInput:      ti,
		domainChoices: []string{"a.com"},
	}

	list := m.domainList()
	if len(list) != 2 || list[0] != "a.com" || list[1] != "custom.com" {
		t.Fatalf("domainList = %v", list)
	}

	// Typed domains survive after being toggled off once committed.
	m.commitDomainInput()
	m.toggleDomain(1)
	if got := m.domInput.Value(); got != "a.com" {
		t.Fatalf("input after toggle = %q", got)
	}
	if list := m.domainList(); len(list) != 2 || list[1] != "custom.com" {
		t.Fatalf("committed list = %v", list)
	}
}

func TestBuildDomainChoicesDedup(t *testing.T) {
	got := buildDomainChoices([]string{"a.com", "b.com"}, []string{"b.com", "c.com", " a.com "})
	want := []string{"a.com", "b.com", "c.com"}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %v, want %v", got, want)
		}
	}
}
