// Package recorder mirrors the event stream to a per-run result file.
package recorder

import (
	"bufio"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/bol-van/zapret2/go-blockcheck/internal/config"
	"github.com/bol-van/zapret2/go-blockcheck/internal/events"
)

// Recorder writes scan output (same shape as the plain-text UI plus summary) to a file.
type Recorder struct {
	mu   sync.Mutex
	f    *os.File
	w    *bufio.Writer
	path string
}

// New creates or truncates the result file at path.
func New(path string) (*Recorder, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return nil, err
	}
	return &Recorder{
		f:    f,
		w:    bufio.NewWriter(f),
		path: path,
	}, nil
}

// Path returns the result file location.
func (r *Recorder) Path() string {
	if r == nil {
		return ""
	}
	return r.path
}

// WriteHeader writes the run configuration and start timestamp.
func (r *Recorder) WriteHeader(cfg *config.Config) {
	if r == nil {
		return
	}
	protos := make([]string, 0, 4)
	if cfg.EnableHTTP {
		protos = append(protos, "http")
	}
	if cfg.EnableHTTPSTLS12 {
		protos = append(protos, "https-tls12")
	}
	if cfg.EnableHTTPSTLS13 {
		protos = append(protos, "https-tls13")
	}
	if cfg.EnableHTTP3 {
		protos = append(protos, "http3")
	}

	ipvs := make([]string, 0, len(cfg.IPVs))
	for _, ipv := range cfg.IPVs {
		ipvs = append(ipvs, fmt.Sprintf("ipv%d", ipv))
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	fmt.Fprintf(r.w, "# zapret2 go-blockcheck\n")
	fmt.Fprintf(r.w, "# started:    %s\n", time.Now().Format("2006-01-02 15:04:05"))
	fmt.Fprintf(r.w, "# domains:    %s\n", strings.Join(cfg.Domains, " "))
	fmt.Fprintf(r.w, "# domain mode: round-robin per attempt\n")
	fmt.Fprintf(r.w, "# ip versions: %s\n", strings.Join(ipvs, " "))
	fmt.Fprintf(r.w, "# suite:      %s\n", cfg.TestSuite)
	fmt.Fprintf(r.w, "# protocols:  %s\n", strings.Join(protos, " "))
	fmt.Fprintf(r.w, "# scan level: %s\n", cfg.ScanLevel)
	fmt.Fprintf(r.w, "# workers:    %d\n", cfg.Workers)
	fmt.Fprintf(r.w, "# repeats:    %d\n", cfg.Repeats)
	fmt.Fprintln(r.w)
	r.w.Flush()
}

// Record writes one event to the result file.
func (r *Recorder) Record(ev events.Event) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()

	switch ev.Kind {
	case events.KindPhase:
		fmt.Fprintf(r.w, "\n* %s\n", ev.Title)
	case events.KindModule:
		fmt.Fprintf(r.w, "\n* script : %s\n", ev.Module)
	case events.KindInfo:
		fmt.Fprintln(r.w, ev.Message)
	case events.KindWarning:
		fmt.Fprintf(r.w, "!!! WARNING: %s !!!\n", ev.Message)
	case events.KindProbeResult:
		status := fmt.Sprintf("UNAVAILABLE code=%d", ev.Code)
		if ev.OK {
			status = "!!!!! AVAILABLE !!!!!"
		}
		fmt.Fprintf(r.w, "- [W%d] %s ipv%d %s : nfqws2 %s -> %s (%dms)\n",
			ev.WorkerSlot+1, ev.TestName, ev.IPv, ev.Domain, ev.Strategy, status, ev.Duration.Milliseconds())
	case events.KindSummary:
		r.writeSummary(ev)
	case events.KindDone:
		fmt.Fprintf(r.w, "\n# finished:   %s\n", time.Now().Format("2006-01-02 15:04:05"))
		if ev.Err != nil {
			fmt.Fprintf(r.w, "# status:     stopped: %v\n", ev.Err)
		} else {
			fmt.Fprintf(r.w, "# status:     complete\n")
		}
	}
	r.w.Flush()
}

func (r *Recorder) writeSummary(ev events.Event) {
	fmt.Fprintln(r.w, "\n* SUMMARY")
	for _, line := range ev.Summary {
		fmt.Fprintln(r.w, line)
	}
	if ev.DomainCount > 1 {
		fmt.Fprintln(r.w, "\n* COMMON")
		for _, line := range ev.Common {
			fmt.Fprintln(r.w, line)
		}
		fmt.Fprintln(r.w, "\n* COVERAGE")
		for _, c := range ev.Coverage {
			fmt.Fprintf(r.w, "%d/%d : %s\n", c.Count, c.Total, c.Strategy)
		}
		if ev.ScanLevel != "force" {
			fmt.Fprintf(r.w, "\nNote: scan level was %q; use \"force\" for exhaustive COMMON/COVERAGE results.\n", ev.ScanLevel)
		}
	}
}

// Close flushes and closes the result file.
func (r *Recorder) Close() error {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.w.Flush(); err != nil {
		r.f.Close()
		return err
	}
	return r.f.Close()
}
