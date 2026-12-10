package worker

import (
	"context"
	"fmt"
	"math/rand/v2"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/bol-van/zapret2/go-blockcheck/internal/config"
	"github.com/bol-van/zapret2/go-blockcheck/internal/dns"
	"github.com/bol-van/zapret2/go-blockcheck/internal/events"
	"github.com/bol-van/zapret2/go-blockcheck/internal/firewall"
	"github.com/bol-van/zapret2/go-blockcheck/internal/pktws"
	"github.com/bol-van/zapret2/go-blockcheck/internal/probe"
	"github.com/bol-van/zapret2/go-blockcheck/internal/report"
)

// Job represents a single strategy to test against a target domain/protocol.
type Job struct {
	Args    []string
	Display string
}

// Target describes the current protocol/port and the domain pool used round-robin.
type Target struct {
	Domains       []string
	IPv           int
	Kind          probe.TestKind
	Port          int
	Module        string
	ExtraLuaFiles []string
}

// BatchResult summarizes the outcome of running a batch of strategy jobs.
type BatchResult struct {
	AnyOK       bool
	FirstWinner string
	Winners     []string
}

// Pool executes strategy batches across 1..N isolated nfqws2 worker slots.
type Pool struct {
	Cfg      *config.Config
	Resolver *dns.Resolver
	Prober   probe.Prober
	Report   *report.Collector
	Bus      *events.Bus
	Workers  int

	// domainSeq hands out the starting domain index for each tested strategy.
	domainSeq atomic.Int64
}

func NewPool(cfg *config.Config, resolver *dns.Resolver, prober probe.Prober, rep *report.Collector, bus *events.Bus, workers int) *Pool {
	if workers < 1 {
		workers = 1
	}
	return &Pool{
		Cfg:      cfg,
		Resolver: resolver,
		Prober:   prober,
		Report:   rep,
		Bus:      bus,
		Workers:  workers,
	}
}

// RunBatch executes jobs across up to Pool.Workers isolated worker slots.
// If stopOnFirst is true, remaining unstarted jobs in this batch are cancelled as soon as any job succeeds.
func (p *Pool) RunBatch(ctx context.Context, target Target, jobs []Job, stopOnFirst bool) BatchResult {
	if len(jobs) == 0 || len(target.Domains) == 0 {
		return BatchResult{}
	}

	workers := p.Workers
	if workers > len(jobs) {
		workers = len(jobs)
	}
	if workers < 1 {
		workers = 1
	}

	batchCtx, cancelBatch := context.WithCancel(ctx)
	defer cancelBatch()

	jobCh := make(chan Job, len(jobs))
	for _, j := range jobs {
		jobCh <- j
	}
	close(jobCh)

	var (
		mu  sync.Mutex
		res BatchResult
		wg  sync.WaitGroup
	)

	for slot := 0; slot < workers; slot++ {
		wg.Add(1)
		go func(slot int) {
			defer wg.Done()
			qnum := p.Cfg.BaseQNum + slot
			var wmark uint32
			if p.Workers > 1 {
				wmark = firewall.WorkerMark(slot)
			}

			for job := range jobCh {
				if batchCtx.Err() != nil {
					return
				}
				// Rotate the starting domain per strategy so consecutive probes and
				// parallel workers are spread across the whole pool.
				base := int(p.domainSeq.Add(1)) - 1
				ok, code, msg, dur, usedDomains := p.runOne(batchCtx, slot, qnum, wmark, target, job, base)
				domainLabel := strings.Join(usedDomains, "+")

				p.Bus.Emit(events.Event{
					Kind:       events.KindProbeResult,
					Domain:     domainLabel,
					IPv:        target.IPv,
					TestName:   string(target.Kind),
					Module:     target.Module,
					WorkerSlot: slot,
					Strategy:   job.Display,
					OK:         ok,
					Code:       code,
					Message:    msg,
					Duration:   dur,
				})

				if ok {
					fullStrategy := p.formatFullStrategy(job.Args)
					p.Report.Append(domainLabel, fmt.Sprintf("%s ipv%d", target.Kind, target.IPv), "nfqws2 "+fullStrategy)

					mu.Lock()
					res.AnyOK = true
					if res.FirstWinner == "" {
						res.FirstWinner = fullStrategy
					}
					res.Winners = append(res.Winners, fullStrategy)
					mu.Unlock()

					if stopOnFirst {
						cancelBatch()
						return
					}
				}
			}

			p.Bus.Emit(events.Event{
				Kind:       events.KindWorkerState,
				WorkerSlot: slot,
				Status:     "idle",
			})
		}(slot)
	}

	wg.Wait()
	return res
}

func (p *Pool) runOne(ctx context.Context, slot, qnum int, wmark uint32, target Target, job Job, domainBase int) (bool, int, string, time.Duration, []string) {
	start := time.Now()
	plannedDomains := rotateDomains(target.Domains, domainBase, max(1, p.Cfg.Repeats))
	p.Bus.Emit(events.Event{
		Kind:       events.KindWorkerState,
		WorkerSlot: slot,
		Strategy:   job.Display,
		Status:     "starting",
	})

	if p.Cfg.Simulate {
		// Short deterministic-feeling jitter for TUI/plain testing without root or network
		select {
		case <-time.After(time.Duration(15+rand.IntN(35)) * time.Millisecond):
		case <-ctx.Done():
			return false, 28, "cancelled", time.Since(start), plannedDomains
		}
		if rand.IntN(100) < p.Cfg.SimSuccessRate {
			return true, 0, "SIMULATED OK", time.Since(start), plannedDomains
		}
		return false, 7, "SIMULATED FAIL", time.Since(start), plannedDomains
	}

	inst, err := pktws.Start(ctx, p.Cfg, qnum, job.Args, target.ExtraLuaFiles)
	if err != nil {
		return false, 2, err.Error(), time.Since(start), plannedDomains
	}
	defer inst.Kill()

	p.Bus.Emit(events.Event{
		Kind:       events.KindWorkerState,
		WorkerSlot: slot,
		Strategy:   job.Display,
		Status:     "probing",
	})

	return p.runRepeats(ctx, wmark, target, domainBase)
}

// rotateDomains returns the domains used by consecutive attempts of one strategy.
// Each repeat moves to the next domain (A→B→C) and wraps around the pool.
func rotateDomains(domains []string, base, repeats int) []string {
	if len(domains) == 0 || repeats <= 0 {
		return nil
	}
	used := make([]string, 0, repeats)
	for i := 0; i < repeats; i++ {
		used = append(used, domains[(base+i)%len(domains)])
	}
	return used
}

func (p *Pool) runRepeats(ctx context.Context, wmark uint32, target Target, domainBase int) (bool, int, string, time.Duration, []string) {
	start := time.Now()
	repeats := max(1, p.Cfg.Repeats)
	domains := rotateDomains(target.Domains, domainBase, repeats)
	if len(domains) == 0 {
		return false, 6, "no domains to test", time.Since(start), nil
	}

	if p.Cfg.ParallelRepeats && repeats > 1 {
		results := make([]probe.Result, repeats)
		var wg sync.WaitGroup
		for i := 0; i < repeats; i++ {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				dom := domains[idx]
				ip, err := p.Resolver.ResolveOne(ctx, target.IPv, dom)
				if err != nil {
					results[idx] = probe.Result{OK: false, Code: 6, Message: err.Error()}
					return
				}
				results[idx] = p.Prober.Probe(ctx, probe.Request{
					Kind:       target.Kind,
					IPv:        target.IPv,
					Domain:     dom,
					Port:       target.Port,
					SubstIP:    ip,
					WorkerMark: wmark,
				})
			}(i)
		}
		wg.Wait()
		for _, r := range results {
			if !r.OK {
				return false, r.Code, r.Message, time.Since(start), domains
			}
		}
		return true, 0, "", time.Since(start), domains
	}

	lastCode := 0
	lastMsg := ""
	allOK := true
	attempted := make([]string, 0, repeats)
	for i := 0; i < repeats; i++ {
		if ctx.Err() != nil {
			return false, 28, "cancelled", time.Since(start), attempted
		}
		dom := domains[i]
		attempted = append(attempted, dom)
		ip, err := p.Resolver.ResolveOne(ctx, target.IPv, dom)
		if err != nil {
			return false, 6, err.Error(), time.Since(start), attempted
		}
		r := p.Prober.Probe(ctx, probe.Request{
			Kind:       target.Kind,
			IPv:        target.IPv,
			Domain:     dom,
			Port:       target.Port,
			SubstIP:    ip,
			WorkerMark: wmark,
		})
		if !r.OK {
			allOK = false
			lastCode = r.Code
			lastMsg = r.Message
			if p.Cfg.ScanLevel == config.ScanQuick || p.Cfg.ScanLevel == config.ScanVeryQuick {
				break
			}
		}
	}
	return allOK, lastCode, lastMsg, time.Since(start), attempted
}

func (p *Pool) formatFullStrategy(args []string) string {
	parts := make([]string, 0, len(p.Cfg.ExtraPre)+len(args)+len(p.Cfg.ExtraPost))
	parts = append(parts, p.Cfg.ExtraPre...)
	parts = append(parts, args...)
	parts = append(parts, p.Cfg.ExtraPost...)
	return strings.TrimSpace(strings.Join(parts, " "))
}
