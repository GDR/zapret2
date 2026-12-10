// Package recorder writes the live scan log and the final summary report.
package recorder

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/bol-van/zapret2/go-blockcheck/internal/config"
	"github.com/bol-van/zapret2/go-blockcheck/internal/events"
)

// Recorder writes two files per run:
//   - the full live log (same shape as the plain-text UI)
//   - a small self-contained report containing only the final SUMMARY
type Recorder struct {
	mu sync.Mutex

	logFile    *os.File
	logW       *bufio.Writer
	reportFile *os.File
	reportW    *bufio.Writer

	path       string
	reportPath string
}

// ReportPathFor derives the summary report path from the live log path.
func ReportPathFor(logPath string) string {
	if ext := filepath.Ext(logPath); ext != "" {
		return strings.TrimSuffix(logPath, ext) + ".report.txt"
	}
	return logPath + ".report.txt"
}

// New creates or truncates the log file and the summary report file.
func New(logPath, reportPath string) (*Recorder, error) {
	lf, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return nil, err
	}
	rf, err := os.OpenFile(reportPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		lf.Close()
		return nil, err
	}
	return &Recorder{
		logFile:    lf,
		logW:       bufio.NewWriter(lf),
		reportFile: rf,
		reportW:    bufio.NewWriter(rf),
		path:       logPath,
		reportPath: reportPath,
	}, nil
}

// Path returns the live log location.
func (r *Recorder) Path() string {
	if r == nil {
		return ""
	}
	return r.path
}

// ReportPath returns the summary report location.
func (r *Recorder) ReportPath() string {
	if r == nil {
		return ""
	}
	return r.reportPath
}

// WriteHeader writes the run configuration and start timestamp to both files.
func (r *Recorder) WriteHeader(cfg *config.Config) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	writeHeader(r.logW, cfg)
	writeHeader(r.reportW, cfg)
	r.logW.Flush()
	r.reportW.Flush()
}

func writeHeader(w io.Writer, cfg *config.Config) {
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

	fmt.Fprintf(w, "# zapret2 go-blockcheck\n")
	fmt.Fprintf(w, "# started:    %s\n", time.Now().Format("2006-01-02 15:04:05"))
	fmt.Fprintf(w, "# domains:    %s\n", strings.Join(cfg.Domains, " "))
	fmt.Fprintf(w, "# domain mode: round-robin per attempt\n")
	fmt.Fprintf(w, "# ip versions: %s\n", strings.Join(ipvs, " "))
	fmt.Fprintf(w, "# suite:      %s\n", cfg.TestSuite)
	fmt.Fprintf(w, "# protocols:  %s\n", strings.Join(protos, " "))
	fmt.Fprintf(w, "# scan level: %s\n", cfg.ScanLevel)
	fmt.Fprintf(w, "# workers:    %d\n", cfg.Workers)
	fmt.Fprintf(w, "# repeats:    %d\n", cfg.Repeats)
	fmt.Fprintln(w)
}

// Record writes one event to the live log; the final summary also goes to the report.
func (r *Recorder) Record(ev events.Event) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()

	switch ev.Kind {
	case events.KindPhase:
		fmt.Fprintf(r.logW, "\n* %s\n", ev.Title)
	case events.KindModule:
		fmt.Fprintf(r.logW, "\n* script : %s\n", ev.Module)
	case events.KindInfo:
		fmt.Fprintln(r.logW, ev.Message)
	case events.KindWarning:
		fmt.Fprintf(r.logW, "!!! WARNING: %s !!!\n", ev.Message)
	case events.KindProbeResult:
		status := fmt.Sprintf("UNAVAILABLE code=%d", ev.Code)
		if ev.OK {
			status = "!!!!! AVAILABLE !!!!!"
		}
		fmt.Fprintf(r.logW, "- [W%d] %s ipv%d %s : nfqws2 %s -> %s (%dms)\n",
			ev.WorkerSlot+1, ev.TestName, ev.IPv, ev.Domain, ev.Strategy, status, ev.Duration.Milliseconds())
	case events.KindSummary:
		writeSummary(r.logW, ev)
		writeSummary(r.reportW, ev)
	case events.KindDone:
		writeFooter(r.logW, ev)
		writeFooter(r.reportW, ev)
	}
	r.logW.Flush()
}

func writeSummary(w io.Writer, ev events.Event) {
	fmt.Fprintln(w, "* SUMMARY")
	for _, line := range ev.Summary {
		fmt.Fprintln(w, line)
	}
	if ev.DomainCount > 1 {
		fmt.Fprintln(w, "\n* COMMON")
		for _, line := range ev.Common {
			fmt.Fprintln(w, line)
		}
		fmt.Fprintln(w, "\n* COVERAGE")
		for _, c := range ev.Coverage {
			fmt.Fprintf(w, "%d/%d : %s\n", c.Count, c.Total, c.Strategy)
		}
		if ev.ScanLevel != "force" {
			fmt.Fprintf(w, "\nNote: scan level was %q; use \"force\" for exhaustive COMMON/COVERAGE results.\n", ev.ScanLevel)
		}
	}
}

func writeFooter(w io.Writer, ev events.Event) {
	fmt.Fprintf(w, "\n# finished:   %s\n", time.Now().Format("2006-01-02 15:04:05"))
	if ev.Err != nil {
		fmt.Fprintf(w, "# status:     stopped: %v\n", ev.Err)
	} else {
		fmt.Fprintf(w, "# status:     complete\n")
	}
}

// Close flushes and closes both files.
func (r *Recorder) Close() error {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()

	logErr := r.logW.Flush()
	reportErr := r.reportW.Flush()
	if err := r.logFile.Close(); err != nil && logErr == nil {
		logErr = err
	}
	if err := r.reportFile.Close(); err != nil && reportErr == nil {
		reportErr = err
	}
	if logErr != nil {
		return logErr
	}
	return reportErr
}
