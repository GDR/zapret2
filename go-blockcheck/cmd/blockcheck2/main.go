package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"golang.org/x/term"

	"github.com/bol-van/zapret2/go-blockcheck/internal/config"
	"github.com/bol-van/zapret2/go-blockcheck/internal/events"
	"github.com/bol-van/zapret2/go-blockcheck/internal/recorder"
	"github.com/bol-van/zapret2/go-blockcheck/internal/runner"
	"github.com/bol-van/zapret2/go-blockcheck/internal/ui/plain"
	"github.com/bol-van/zapret2/go-blockcheck/internal/ui/tui"
)

func main() {
	cfg := config.DefaultConfig()

	var (
		fDomains   = flag.String("domains", strings.Join(cfg.Domains, " "), "space-separated domain pool rotated round-robin (URIs supported)")
		fIPVs      = flag.String("ipvs", formatIPVs(cfg.IPVs), "IP protocol versions: 4, 6, or 46")
		fTest      = flag.String("test", cfg.TestSuite, "test suite: standard, extended, custom")
		fScanLevel = flag.String("scanlevel", string(cfg.ScanLevel), "scan level: veryquick, quick, standard, force")
		fWorkers   = flag.Int("j", cfg.Workers, "number of parallel strategy workers (Linux SO_MARK isolation)")
		fRepeats   = flag.Int("repeats", cfg.Repeats, "number of attempts per strategy")
		fParRep    = flag.Bool("parallel-repeats", cfg.ParallelRepeats, "run repeat attempts concurrently")
		fHTTP      = flag.Bool("http", cfg.EnableHTTP, "enable HTTP tests")
		fTLS12     = flag.Bool("tls12", cfg.EnableHTTPSTLS12, "enable HTTPS TLS 1.2 tests")
		fTLS13     = flag.Bool("tls13", cfg.EnableHTTPSTLS13, "enable HTTPS TLS 1.3 tests")
		fHTTP3     = flag.Bool("http3", cfg.EnableHTTP3, "enable HTTP/3 QUIC tests")
		fBatch     = flag.Bool("batch", cfg.Batch, "non-interactive batch mode (skip setup wizard)")
		fPlain     = flag.Bool("plain", cfg.Plain, "plain-text streaming output (disable Bubble Tea TUI)")
		fTUI       = flag.Bool("tui", false, "force Bubble Tea TUI even in batch mode")
		fUseCurl   = flag.Bool("use-curl", cfg.UseCurl, "use external curl instead of native Go HTTP/TLS probes")
		fHTTPSGet  = flag.Bool("https-get", cfg.CurlHTTPSGet, "use HTTP GET (instead of HEAD) for HTTPS probes to detect 16KB+ stalls")
		fReadBytes = flag.Int64("read-bytes", cfg.ReadLimitBytes, "max response body bytes to read per GET probe (default 102400 = 100KB)")
		fTimeout   = flag.Duration("timeout", cfg.CurlMaxTime, "per-probe timeout (e.g. 2s)")
		fPace      = flag.Duration("pace", cfg.Pace, "minimum delay between probes (e.g. 200ms)")
		fFWType    = flag.String("fwtype", cfg.FWType, "firewall override: nftables or iptables")
		fNFQWS2    = flag.String("nfqws2", cfg.NFQWS2, "path to nfqws2 binary")
		fExtraLua  = flag.String("extra-lua", cfg.ExtraLua, "path to additional --lua-init script")
		fSkipDNS   = flag.Bool("skip-dns", cfg.SkipDNSCheck, "skip DNS spoofing check")
		fSkipIPBlk = flag.Bool("skip-ipblock", cfg.SkipIPBlock, "skip port-block and IP-block diagnostics")
		fSkipPKTWS = flag.Bool("skip-pktws", cfg.SkipPKTWS, "skip nfqws2 / firewall strategy tests")
		fSimulate  = flag.Bool("simulate", cfg.Simulate, "simulate strategy tests without root, firewall, or network")
		fSimRate   = flag.Int("sim-rate", cfg.SimSuccessRate, "simulated strategy success rate (0-100)")
		fOut       = flag.String("out", "", "live log path (default: blockcheck2-results/blockcheck2-<timestamp>.log)")
		fReport    = flag.String("report", "", "final summary report path (default: <log>.report.txt)")
	)
	flag.Parse()

	cfg.Domains = strings.Fields(*fDomains)
	cfg.IPVs = config.ParseIPVs(*fIPVs)
	cfg.TestSuite = *fTest
	cfg.ScanLevel = config.ScanLevel(*fScanLevel)
	cfg.Workers = max(1, *fWorkers)
	cfg.Repeats = max(1, *fRepeats)
	cfg.ParallelRepeats = *fParRep
	cfg.EnableHTTP = *fHTTP
	cfg.EnableHTTPSTLS12 = *fTLS12
	cfg.EnableHTTPSTLS13 = *fTLS13
	cfg.EnableHTTP3 = *fHTTP3
	cfg.Batch = *fBatch
	cfg.Plain = *fPlain
	cfg.ForceTUI = *fTUI
	cfg.UseCurl = *fUseCurl
	cfg.CurlHTTPSGet = *fHTTPSGet
	cfg.ReadLimitBytes = *fReadBytes
	cfg.CurlMaxTime = *fTimeout
	cfg.Pace = *fPace
	cfg.FWType = *fFWType
	cfg.NFQWS2 = *fNFQWS2
	cfg.ExtraLua = *fExtraLua
	cfg.SkipDNSCheck = *fSkipDNS
	cfg.SkipIPBlock = *fSkipIPBlk
	cfg.SkipPKTWS = *fSkipPKTWS
	cfg.Simulate = *fSimulate
	cfg.SimSuccessRate = *fSimRate

	if len(cfg.Domains) == 0 {
		fmt.Fprintln(os.Stderr, "error: at least one domain is required")
		os.Exit(1)
	}

	// Root privilege elevation on Linux when actually modifying firewall/nfqws2
	if runtime.GOOS == "linux" && !cfg.Simulate && !cfg.SkipPKTWS && os.Geteuid() != 0 {
		if sudoPath, err := exec.LookPath("sudo"); err == nil {
			fmt.Println("root is required — elevating with sudo")
			exe, _ := os.Executable()
			args := append([]string{"-E", exe}, os.Args[1:]...)
			cmd := exec.Command(sudoPath, args...)
			cmd.Stdin = os.Stdin
			cmd.Stdout = os.Stdout
			cmd.Stderr = os.Stderr
			if err := cmd.Run(); err != nil {
				os.Exit(1)
			}
			os.Exit(0)
		}
		fmt.Fprintln(os.Stderr, "error: root privileges required (run with sudo, or pass -simulate / -skip-pktws)")
		os.Exit(2)
	}

	isTTY := term.IsTerminal(int(os.Stdout.Fd())) && term.IsTerminal(int(os.Stdin.Fd()))
	useTUI := (isTTY && !cfg.Plain && (!cfg.Batch || cfg.ForceTUI))

	// Show interactive setup wizard unless -batch or non-TTY
	if useTUI && !cfg.Batch {
		ok, err := tui.RunWizard(cfg)
		if err != nil {
			fmt.Fprintf(os.Stderr, "wizard error: %v\n", err)
			os.Exit(1)
		}
		if !ok {
			os.Exit(0)
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT)
	go func() {
		<-sigCh
		cancel()
		// Second signal forces immediate exit after giving cleanup a moment
		<-sigCh
		os.Exit(130)
	}()

	bus := events.NewBus(256)

	outPath := *fOut
	if outPath == "" {
		outPath = defaultResultPath()
	}
	reportPath := *fReport
	if reportPath == "" {
		reportPath = recorder.ReportPathFor(outPath)
	}
	rec, recErr := recorder.New(outPath, reportPath)
	if recErr != nil {
		fmt.Fprintf(os.Stderr, "warning: results will not be saved: %v\n", recErr)
	} else {
		rec.WriteHeader(cfg)
		bus.AddSink(rec.Record)
		fmt.Fprintf(os.Stderr, "log:    %s\nreport: %s\n", rec.Path(), rec.ReportPath())
		defer rec.Close()
	}

	r := runner.New(cfg, bus)

	go func() {
		defer bus.Close()
		_ = r.Run(ctx)
	}()

	if useTUI {
		summaryEv, err := tui.RunDashboard(bus, cancel, cfg.Workers)
		// Drain bus briefly if TUI exited early to let cleanup finish
		cancel()
		for range bus.Ch {
		}
		if summaryEv != nil {
			plain.PrintSummary(os.Stdout, *summaryEv)
		}
		printResultPath(rec)
		if err != nil && err != context.Canceled {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(1)
		}
		return
	}

	if err := plain.Run(bus, os.Stdout); err != nil && err != context.Canceled {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
	printResultPath(rec)
}

func printResultPath(rec *recorder.Recorder) {
	if rec == nil {
		return
	}
	fmt.Fprintf(os.Stderr, "\nlog saved to    %s\nreport saved to %s\n", rec.Path(), rec.ReportPath())
}

// defaultResultPath builds a per-run result file next to the working directory,
// falling back to the system temp dir when the cwd is not writable.
func defaultResultPath() string {
	name := fmt.Sprintf("blockcheck2-%s-%d.log", time.Now().Format("20060102-150405"), os.Getpid())
	if cwd, err := os.Getwd(); err == nil {
		dir := filepath.Join(cwd, "blockcheck2-results")
		if err := os.MkdirAll(dir, 0o755); err == nil {
			return filepath.Join(dir, name)
		}
	}
	return filepath.Join(os.TempDir(), name)
}

func formatIPVs(ipvs []int) string {
	if len(ipvs) == 2 {
		return "46"
	}
	if len(ipvs) == 1 && ipvs[0] == 6 {
		return "6"
	}
	return "4"
}
