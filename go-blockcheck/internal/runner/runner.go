package runner

import (
	"context"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/bol-van/zapret2/go-blockcheck/internal/config"
	"github.com/bol-van/zapret2/go-blockcheck/internal/dns"
	"github.com/bol-van/zapret2/go-blockcheck/internal/events"
	"github.com/bol-van/zapret2/go-blockcheck/internal/firewall"
	"github.com/bol-van/zapret2/go-blockcheck/internal/probe"
	"github.com/bol-van/zapret2/go-blockcheck/internal/report"
	"github.com/bol-van/zapret2/go-blockcheck/internal/strategy"
	"github.com/bol-van/zapret2/go-blockcheck/internal/sysinfo"
	"github.com/bol-van/zapret2/go-blockcheck/internal/worker"
)

// Runner coordinates the full blockcheck2 lifecycle.
type Runner struct {
	Cfg      *config.Config
	Bus      *events.Bus
	Info     sysinfo.Info
	FW       firewall.Firewall
	Resolver *dns.Resolver
	Prober   *probe.NativeProber
	Report   *report.Collector
	Progress *events.Progress
}

func New(cfg *config.Config, bus *events.Bus) *Runner {
	return &Runner{
		Cfg:      cfg,
		Bus:      bus,
		Resolver: dns.NewResolver(cfg.SecureDNS, cfg.DOHServer, cfg.DOHServers, cfg.CurlMaxTimeDOH),
		Prober:   probe.NewNativeProber(cfg),
		Report:   report.NewCollector(1),
		Progress: events.NewProgress(bus),
	}
}

// Run executes the entire scan and always emits KindSummary + KindDone before returning.
func (r *Runner) Run(ctx context.Context) error {
	var runErr error
	defer func() {
		r.Cleanup()
		r.Bus.Emit(events.Event{
			Kind:        events.KindSummary,
			Summary:     r.Report.Summary(),
			Common:      r.Report.Common(),
			Coverage:    r.Report.Coverage(),
			DomainCount: 1,
			ScanLevel:   string(r.Cfg.ScanLevel),
		})
		r.Bus.Emit(events.Event{Kind: events.KindDone, Err: runErr})
	}()

	// 1. System & running bypass check
	r.Bus.Phase("checking system")
	r.Info = sysinfo.Detect()
	r.Bus.Info(fmt.Sprintf("%s/%s detected", r.Info.OS, r.Info.Arch))
	if r.Info.Kernel != "" {
		r.Bus.Info("kernel: " + r.Info.Kernel)
	}
	if r.Info.Distro != "" {
		r.Bus.Info("distro: " + r.Info.Distro)
	}
	if len(r.Info.RunningBypass) > 0 {
		r.Bus.Warn(fmt.Sprintf("DPI bypass processes already running: %s — stop them for accurate results", strings.Join(r.Info.RunningBypass, ", ")))
	}
	if r.Info.Virtualization != "" && r.Info.Virtualization != "none" {
		r.Bus.Warn(fmt.Sprintf("%s virtualization detected — ensure bridged networking, not NAT", r.Info.Virtualization))
	}

	// 2. Firewall & prerequisites (skipped in Simulate or SkipPKTWS mode)
	if !r.Cfg.Simulate && !r.Cfg.SkipPKTWS {
		r.Bus.Phase("checking prerequisites")
		if _, err := os.Stat(r.Cfg.NFQWS2); err != nil {
			runErr = fmt.Errorf("nfqws2 not found at %s (run install_bin.sh or make)", r.Cfg.NFQWS2)
			return runErr
		}
		fw, err := firewall.Detect(r.Cfg.FWType, r.Info)
		if err != nil {
			runErr = err
			return runErr
		}
		r.FW = fw
		r.Bus.Info("firewall type is " + fw.Name())
		_ = fw.SweepLeftovers()
		if err := fw.CheckPrerequisites(r.Cfg.BaseQNum); err != nil {
			runErr = err
			return runErr
		}
	}

	if r.Cfg.EnableHTTP3 && !r.Cfg.Simulate && !r.Prober.Curl.SupportsHTTP3() {
		r.Bus.Warn("installed curl does not support --http3-only; HTTP/3 QUIC tests disabled")
		r.Cfg.EnableHTTP3 = false
	}

	// Fixed progress denominator: one step per planned strategy module per target.
	r.Progress.AddTotal(r.countModules())

	// 3. DNS check
	if !r.Cfg.SkipDNSCheck && !r.Cfg.Simulate {
		r.Bus.Phase("checking DNS")
		dnsRes := dns.CheckSpoofing(ctx, r.Cfg.DNSCheckDNS, r.Cfg.DNSCheckDom)
		for _, m := range dnsRes.Messages {
			if strings.Contains(m, "HIJACK") || strings.Contains(m, "MISMATCH") {
				r.Bus.Warn(m)
			} else {
				r.Bus.Info(m)
			}
		}
		if dnsRes.Spoofed && !r.Cfg.SecureDNS {
			r.Resolver.SecureDNS = true
		}
		if r.Resolver.SecureDNS {
			r.Bus.Phase("searching working DoH server")
			if _, err := r.Resolver.FindWorkingDoH(ctx, func(m string) { r.Bus.Info(m) }); err != nil {
				runErr = err
				return runErr
			}
		}
	}

	extraLua := strategy.ExtraLuaForSuite(r.Cfg)

	// 4. Main scan loop: IPv -> Protocols. Selected domains form a pool that is
	// rotated round-robin across strategy attempts instead of scanned separately.
	for _, ipv := range r.Cfg.IPVs {
		if ctx.Err() != nil {
			runErr = ctx.Err()
			return runErr
		}

		if !r.Cfg.SkipIPBlock && !r.Cfg.Simulate {
			if r.Cfg.EnableHTTP {
				for _, dom := range r.Cfg.Domains {
					r.checkPortBlock(ctx, ipv, dom, r.Cfg.HTTPPort)
				}
			}
			if r.Cfg.EnableHTTPSTLS12 || r.Cfg.EnableHTTPSTLS13 {
				for _, dom := range r.Cfg.Domains {
					r.checkPortBlock(ctx, ipv, dom, r.Cfg.HTTPSPort)
				}
			}
		}

		if r.Cfg.EnableHTTP {
			r.checkKind(ctx, ipv, probe.KindHTTP, r.Cfg.HTTPPort, "tcp", extraLua)
		}
		if r.Cfg.EnableHTTPSTLS12 {
			r.checkKind(ctx, ipv, probe.KindHTTPSTLS12, r.Cfg.HTTPSPort, "tcp", extraLua)
		}
		if r.Cfg.EnableHTTPSTLS13 {
			r.checkKind(ctx, ipv, probe.KindHTTPSTLS13, r.Cfg.HTTPSPort, "tcp", extraLua)
		}
		if r.Cfg.EnableHTTP3 {
			r.checkKind(ctx, ipv, probe.KindHTTP3, r.Cfg.QUICPort, "udp", extraLua)
		}
	}

	return nil
}

// countModules returns the number of strategy modules planned for all protocol targets.
func (r *Runner) countModules() int {
	perIP := 0
	if r.Cfg.EnableHTTP {
		perIP += strategy.ModuleCount(r.Cfg, probe.KindHTTP)
	}
	if r.Cfg.EnableHTTPSTLS12 {
		perIP += strategy.ModuleCount(r.Cfg, probe.KindHTTPSTLS12)
	}
	if r.Cfg.EnableHTTPSTLS13 {
		perIP += strategy.ModuleCount(r.Cfg, probe.KindHTTPSTLS13)
	}
	if r.Cfg.EnableHTTP3 {
		perIP += strategy.ModuleCount(r.Cfg, probe.KindHTTP3)
	}
	return perIP * len(r.Cfg.IPVs)
}

// Cleanup ensures firewall rules are removed on normal exit or signal interruption.
func (r *Runner) Cleanup() {
	if r.FW == nil {
		return
	}
	for _, ipv := range r.Cfg.IPVs {
		_ = r.FW.UnprepareTCP(ipv, r.Cfg.HTTPPort)
		_ = r.FW.UnprepareTCP(ipv, r.Cfg.HTTPSPort)
		_ = r.FW.UnprepareUDP(ipv, r.Cfg.QUICPort)
	}
}

func (r *Runner) checkPortBlock(ctx context.Context, ipv int, dom string, port int) {
	r.Bus.Phase(fmt.Sprintf("port block tests ipv%d %s:%d", ipv, dom, port))
	ips, err := r.Resolver.ResolveAll(ctx, ipv, dom)
	if err != nil || len(ips) == 0 {
		r.Bus.Info(fmt.Sprintf("ipv%d %s does not resolve", ipv, dom))
		return
	}
	for _, ip := range ips {
		if err := r.Prober.TCPConnect(ctx, ip, port, 2*time.Second); err == nil {
			r.Bus.Info(fmt.Sprintf("%s:%d connects", ip, port))
		} else {
			r.Bus.Info(fmt.Sprintf("%s:%d does not connect (%v)", ip, port, err))
		}
	}
}

func (r *Runner) checkIPBlock(ctx context.Context, ipv int, dom string, kind probe.TestKind, port int) {
	r.Bus.Info("- IP block tests (requires manual interpretation)")
	unbIP, err := r.Resolver.ResolveOne(ctx, ipv, r.Cfg.UnblockedDom)
	if err != nil {
		r.Bus.Info(fmt.Sprintf("%s does not resolve; skipping IP block test", r.Cfg.UnblockedDom))
		return
	}
	res := r.Prober.Probe(ctx, probe.Request{Kind: kind, IPv: ipv, Domain: r.Cfg.UnblockedDom, Port: port, SubstIP: unbIP})
	if !res.OK {
		r.Bus.Info(fmt.Sprintf("%s is not available; skipping IP block test", r.Cfg.UnblockedDom))
		return
	}
	r1 := r.Prober.Probe(ctx, probe.Request{Kind: kind, IPv: ipv, Domain: dom, Port: port, SubstIP: unbIP, Detail: true})
	r.Bus.Info(fmt.Sprintf("> %s on %s (%s): ok=%v code=%d %s", dom, unbIP, r.Cfg.UnblockedDom, r1.OK, r1.Code, strings.ReplaceAll(r1.Detail, "\n", " | ")))

	if blockedIPs, err := r.Resolver.ResolveAll(ctx, ipv, dom); err == nil {
		for _, bip := range blockedIPs {
			r2 := r.Prober.Probe(ctx, probe.Request{Kind: kind, IPv: ipv, Domain: r.Cfg.UnblockedDom, Port: port, SubstIP: bip, Detail: true})
			r.Bus.Info(fmt.Sprintf("> %s on %s (%s): ok=%v code=%d %s", r.Cfg.UnblockedDom, bip, dom, r2.OK, r2.Code, strings.ReplaceAll(r2.Detail, "\n", " | ")))
		}
	}
}

// prepareDomains runs the no-bypass prolog for every selected domain and returns
// the pool that actually needs DPI bypass testing for this protocol.
func (r *Runner) prepareDomains(ctx context.Context, ipv int, kind probe.TestKind, port int, proto, testWithIPv string) []string {
	if ctx.Err() != nil {
		return nil
	}
	if r.Cfg.Simulate {
		return append([]string(nil), r.Cfg.Domains...)
	}

	r.Bus.Info("- checking without DPI bypass (round-robin domain pool)")
	var usable []string
	for _, dom := range r.Cfg.Domains {
		if ctx.Err() != nil {
			return nil
		}
		ip, err := r.Resolver.ResolveOne(ctx, ipv, dom)
		var res probe.Result
		if err != nil {
			res = probe.Result{OK: false, Code: 6, Message: err.Error()}
		} else {
			res = r.Prober.Probe(ctx, probe.Request{Kind: kind, IPv: ipv, Domain: dom, Port: port, SubstIP: ip})
		}
		if res.OK {
			r.Bus.Info(fmt.Sprintf("%s: !!!!! AVAILABLE without bypass !!!!!", dom))
			r.Report.Append(dom, testWithIPv, "working without bypass")
			if r.Cfg.ScanLevel != config.ScanForce {
				continue
			}
		} else {
			r.Bus.Info(fmt.Sprintf("%s: UNAVAILABLE code=%d %s", dom, res.Code, res.Message))
			if !probe.HasReasonToContinue(res.Code) {
				r.Report.Append(dom, testWithIPv, "test aborted, no reason to continue. code "+probe.TranslateCode(res.Code))
				continue
			}
		}

		if proto == "tcp" && !r.Cfg.SkipIPBlock {
			r.checkIPBlock(ctx, ipv, dom, kind, port)
		}
		usable = append(usable, dom)
	}
	return usable
}

func (r *Runner) checkKind(ctx context.Context, ipv int, kind probe.TestKind, port int, proto string, extraLua []string) {
	steps := strategy.ModuleCount(r.Cfg, kind)
	var rc *strategy.RunContext
	defer func() {
		if rc != nil {
			rc.Finish()
		} else {
			// Target aborted before any module ran; count the planned steps as skipped.
			r.Progress.Advance(steps)
		}
	}()

	if ctx.Err() != nil {
		return
	}
	testWithIPv := fmt.Sprintf("%s ipv%d", kind, ipv)
	r.Bus.Phase(fmt.Sprintf("%s (round-robin domains)", testWithIPv))

	domains := r.prepareDomains(ctx, ipv, kind, port, proto, testWithIPv)
	if len(domains) == 0 {
		if ctx.Err() == nil {
			r.Bus.Info(fmt.Sprintf("%s: no domains require DPI bypass testing", testWithIPv))
		}
		return
	}

	if r.Cfg.SkipPKTWS {
		return
	}

	// Determine effective concurrency: curl/HTTP3 cannot set SO_MARK so use 1 worker.
	effWorkers := r.Cfg.Workers
	if kind == probe.KindHTTP3 || r.Cfg.UseCurl {
		effWorkers = 1
	}

	// Prepare firewall redirection for the union of all pool domains.
	if !r.Cfg.Simulate && r.FW != nil {
		var ips []string
		var usable []string
		for _, dom := range domains {
			domIPs, err := r.Resolver.ResolveAll(ctx, ipv, dom)
			if err != nil || len(domIPs) == 0 {
				r.Bus.Warn(fmt.Sprintf("cannot resolve %s for ipv%d: %v", dom, ipv, err))
				continue
			}
			usable = append(usable, dom)
			ips = append(ips, domIPs...)
		}
		if len(usable) == 0 {
			return
		}
		domains = usable
		ips = dedupeStrings(ips)

		r.Bus.Info(fmt.Sprintf("preparing nfqws2 redirection (%s, workers=%d, %d domain(s))", r.FW.Name(), effWorkers, len(domains)))
		if proto == "tcp" {
			if err := r.FW.PrepareTCP(ipv, port, ips, r.Cfg.BaseQNum, effWorkers); err != nil {
				r.Bus.Warn("firewall prepare failed: " + err.Error())
				return
			}
			defer func() {
				r.Bus.Info("clearing nfqws2 redirection")
				_ = r.FW.UnprepareTCP(ipv, port)
			}()
		} else {
			if err := r.FW.PrepareUDP(ipv, port, ips, r.Cfg.BaseQNum, effWorkers); err != nil {
				r.Bus.Warn("firewall prepare failed: " + err.Error())
				return
			}
			defer func() {
				r.Bus.Info("clearing nfqws2 redirection")
				_ = r.FW.UnprepareUDP(ipv, port)
			}()
		}
	}

	pool := worker.NewPool(r.Cfg, r.Resolver, r.Prober, r.Report, r.Bus, effWorkers)
	rc = &strategy.RunContext{
		Cfg:      r.Cfg,
		Pool:     pool,
		Bus:      r.Bus,
		Progress: r.Progress,
		State:    &strategy.State{},
		Target: worker.Target{
			Domains:       domains,
			IPv:           ipv,
			Kind:          kind,
			Port:          port,
			ExtraLuaFiles: extraLua,
		},
	}
	rc.SetSteps(steps)

	strategy.RunSuite(ctx, rc)

	poolLabel := strings.Join(domains, "+")
	if rc.FirstWin != "" {
		r.Bus.Info(fmt.Sprintf("!!!!! %s: working strategy found for ipv%d [%s] : nfqws2 %s !!!!!", kind, ipv, poolLabel, rc.FirstWin))
	} else if ctx.Err() == nil {
		r.Bus.Info(fmt.Sprintf("%s: nfqws2 strategy for ipv%d [%s] not found", kind, ipv, poolLabel))
		r.Report.Append(poolLabel, testWithIPv, "nfqws2 not working")
	}
}

func dedupeStrings(in []string) []string {
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}
