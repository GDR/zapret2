package plain

import (
	"fmt"
	"io"

	"github.com/bol-van/zapret2/go-blockcheck/internal/events"
)

// Run consumes events from bus and prints blockcheck2.sh-compatible plain text to out.
func Run(bus *events.Bus, out io.Writer) error {
	var finalErr error
	for ev := range bus.Ch {
		switch ev.Kind {
		case events.KindPhase:
			fmt.Fprintf(out, "\n* %s\n", ev.Title)
		case events.KindModule:
			fmt.Fprintf(out, "\n* script : %s\n", ev.Module)
		case events.KindInfo:
			fmt.Fprintln(out, ev.Message)
		case events.KindWarning:
			fmt.Fprintf(out, "!!! WARNING: %s !!!\n", ev.Message)
		case events.KindProbeResult:
			status := fmt.Sprintf("UNAVAILABLE code=%d", ev.Code)
			if ev.OK {
				status = "!!!!! AVAILABLE !!!!!"
			} else if ev.Code == 254 {
				status = "UNAVAILABLE (" + ev.Message + ")"
			}
			fmt.Fprintf(out, "- [W%d] %s ipv%d %s : nfqws2 %s -> %s (%dms)\n",
				ev.WorkerSlot+1, ev.TestName, ev.IPv, ev.Domain, ev.Strategy, status, ev.Duration.Milliseconds())
		case events.KindSummary:
			PrintSummary(out, ev)
		case events.KindDone:
			finalErr = ev.Err
		}
	}
	return finalErr
}

// PrintSummary prints SUMMARY, COMMON, and COVERAGE sections (also used after TUI exit).
func PrintSummary(out io.Writer, ev events.Event) {
	fmt.Fprintln(out, "\n* SUMMARY")
	for _, line := range ev.Summary {
		fmt.Fprintln(out, line)
	}
	if ev.DomainCount > 1 {
		fmt.Fprintln(out, "\n* COMMON")
		for _, line := range ev.Common {
			fmt.Fprintln(out, line)
		}
		fmt.Fprintln(out, "\n* COVERAGE")
		for _, c := range ev.Coverage {
			fmt.Fprintf(out, "%d/%d : %s\n", c.Count, c.Total, c.Strategy)
		}
		if ev.ScanLevel != "force" {
			fmt.Fprintf(out, "\nNote: scan level was %q; use \"force\" for exhaustive COMMON/COVERAGE results.\n", ev.ScanLevel)
		}
	}
}
