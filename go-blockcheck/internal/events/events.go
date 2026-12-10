package events

import (
	"time"

	"github.com/bol-van/zapret2/go-blockcheck/internal/report"
)

// Kind identifies the type of UI event emitted by the runner/worker pool.
type Kind int

const (
	KindInfo Kind = iota
	KindWarning
	KindPhase
	KindModule
	KindWorkerState
	KindProbeResult
	KindProgress
	KindSummary
	KindDone
)

// Event is a structured notification consumed by either the Bubble Tea TUI or plain-text UI.
type Event struct {
	Kind      Kind
	Timestamp time.Time

	// Generic text for Info/Warning/Phase/Module
	Title   string
	Message string

	// Target context
	Domain   string
	IPv      int
	TestName string
	Module   string

	// Worker slot state
	WorkerSlot int
	Strategy   string
	Status     string // "starting", "probing", "idle"
	Elapsed    time.Duration

	// Probe result
	OK       bool
	Code     int
	Attempt  int
	Repeats  int
	Duration time.Duration

	// Progress
	Completed int
	Total     int

	// Summary
	Summary  []string
	Common   []string
	Coverage []report.CoverageEntry
	DomainCount int
	ScanLevel   string
	Err      error
}

// Bus is a non-blocking or buffered channel wrapper for emitting events.
type Bus struct {
	Ch chan Event
}

func NewBus(buf int) *Bus {
	return &Bus{Ch: make(chan Event, buf)}
}

func (b *Bus) Emit(ev Event) {
	if b == nil {
		return
	}
	ev.Timestamp = time.Now()
	b.Ch <- ev
}

func (b *Bus) Info(msg string) {
	b.Emit(Event{Kind: KindInfo, Message: msg})
}

func (b *Bus) Warn(msg string) {
	b.Emit(Event{Kind: KindWarning, Message: msg})
}

func (b *Bus) Phase(title string) {
	b.Emit(Event{Kind: KindPhase, Title: title})
}

func (b *Bus) Close() {
	if b != nil {
		close(b.Ch)
	}
}
