package events

import (
	"sync"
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
	Summary     []string
	Common      []string
	Coverage    []report.CoverageEntry
	DomainCount int
	ScanLevel   string
	Err         error
}

// Bus is a buffered channel wrapper for emitting events.
// Sinks receive a copy of every event before it is queued for the UI.
type Bus struct {
	Ch chan Event

	mu    sync.RWMutex
	sinks []func(Event)
}

func NewBus(buf int) *Bus {
	return &Bus{Ch: make(chan Event, buf)}
}

// AddSink registers a synchronous event observer (e.g. the result file recorder).
func (b *Bus) AddSink(sink func(Event)) {
	if b == nil || sink == nil {
		return
	}
	b.mu.Lock()
	b.sinks = append(b.sinks, sink)
	b.mu.Unlock()
}

func (b *Bus) Emit(ev Event) {
	if b == nil {
		return
	}
	ev.Timestamp = time.Now()

	b.mu.RLock()
	sinks := make([]func(Event), len(b.sinks))
	copy(sinks, b.sinks)
	b.mu.RUnlock()
	for _, sink := range sinks {
		sink(ev)
	}

	b.Ch <- ev
}

// Progress tracks coarse-grained scan progress: completed strategy modules out of
// the modules planned for the configured targets. The denominator is fixed before
// the scan starts, so the bar never jumps back down or stalls at 100%.
type Progress struct {
	mu    sync.Mutex
	done  int
	total int
	bus   *Bus
}

func NewProgress(bus *Bus) *Progress {
	return &Progress{bus: bus}
}

// AddTotal extends the planned work (normally called once before the scan).
func (p *Progress) AddTotal(n int) {
	if p == nil || n <= 0 {
		return
	}
	p.mu.Lock()
	p.total += n
	p.mu.Unlock()
	p.emit()
}

// Advance marks n planned steps as finished (executed or skipped).
func (p *Progress) Advance(n int) {
	if p == nil || n <= 0 {
		return
	}
	p.mu.Lock()
	p.done += n
	if p.done > p.total {
		p.done = p.total
	}
	p.mu.Unlock()
	p.emit()
}

func (p *Progress) emit() {
	if p == nil || p.bus == nil {
		return
	}
	p.mu.Lock()
	ev := Event{Kind: KindProgress, Completed: p.done, Total: p.total}
	p.mu.Unlock()
	p.bus.Emit(ev)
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
