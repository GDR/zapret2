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

// Target describes the current domain/protocol/port being scanned.
type Target struct {
	Domain        string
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

	completed atomic.Int64
	total     atomic.Int64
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

func (p *Pool) AddTotal(n int) {
	p.total.Add(int64(n))
}

// RunBatch executes jobs across up to Pool.Workers isolated worker slots.
// If stopOnFirst is true, remaining unstarted jobs in this batch are cancelled as soon as any job succeeds.
func (p *Pool) RunBatch(ctx context.Context, target Target, jobs []Job, stopOnFirst bool) BatchResult {
	if len(jobs) == 0 {
		return BatchResult{}
	}
	p.AddTotal(len(jobs))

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
		mu      sync.Mutex
		res     BatchResult
		wg      sync.WaitGroup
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
				ok, code, msg, dur := p.runOne(batchCtx, slot, qnum, wmark, target, job)
				doneCount := int(p.completed.Add(1))
				totCount := int(p.total.Load())

				p.Bus.Emit(events.Event{
					Kind:       events.KindProbeResult,
					Domain:     target.Domain,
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
				p.Bus.Emit(events.Event{
					Kind:      events.KindProgress,
					Completed: doneCount,
					Total:     totCount,
				})

				if ok {
					fullStrategy := p.formatFullStrategy(job.Args)
					p.Report.Append(target.Domain, fmt.Sprintf("%s ipv%d", target.Kind, target.IPv), "nfqws2 "+fullStrategy)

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

func (p *Pool) runOne(ctx context.Context, slot, qnum int, wmark uint32, target Target, job Job) (bool, int, string, time.Duration) {
	start := time.Now()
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
			return false, 28, "cancelled", time.Since(start)
		}
		if rand.IntN(100) < p.Cfg.SimSuccessRate {
			return true, 0, "SIMULATED OK", time.Since(start)
		}
		return false, 7, "SIMULATED FAIL", time.Since(start)
	}

	inst, err := pktws.Start(ctx, p.Cfg, qnum, job.Args, target.ExtraLuaFiles)
	if err != nil {
		return false, 2, err.Error(), time.Since(start)
	}
	defer inst.Kill()

	p.Bus.Emit(events.Event{
		Kind:       events.KindWorkerState,
		WorkerSlot: slot,
		Strategy:   job.Display,
		Status:     "probing",
	})

	return p.runRepeats(ctx, wmark, target)
}

func (p *Pool) runRepeats(ctx context.Context, wmark uint32, target Target) (bool, int, string, time.Duration) {
	start := time.Now()
	repeats := max(1, p.Cfg.Repeats)

	if p.Cfg.ParallelRepeats && repeats > 1 {
		results := make([]probe.Result, repeats)
		var wg sync.WaitGroup
		for i := 0; i < repeats; i++ {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				ip, err := p.Resolver.ResolveOne(ctx, target.IPv, target.Domain)
				if err != nil {
					results[idx] = probe.Result{OK: false, Code: 6, Message: err.Error()}
					return
				}
				results[idx] = p.Prober.Probe(ctx, probe.Request{
					Kind:       target.Kind,
					IPv:        target.IPv,
					Domain:     target.Domain,
					Port:       target.Port,
					SubstIP:    ip,
					WorkerMark: wmark,
				})
			}(i)
		}
		wg.Wait()
		for _, r := range results {
			if !r.OK {
				return false, r.Code, r.Message, time.Since(start)
			}
		}
		return true, 0, "", time.Since(start)
	}

	lastCode := 0
	lastMsg := ""
	allOK := true
	for i := 0; i < repeats; i++ {
		if ctx.Err() != nil {
			return false, 28, "cancelled", time.Since(start)
		}
		ip, err := p.Resolver.ResolveOne(ctx, target.IPv, target.Domain)
		if err != nil {
			return false, 6, err.Error(), time.Since(start)
		}
		r := p.Prober.Probe(ctx, probe.Request{
			Kind:       target.Kind,
			IPv:        target.IPv,
			Domain:     target.Domain,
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
	return allOK, lastCode, lastMsg, time.Since(start)
}

func (p *Pool) formatFullStrategy(args []string) string {
	parts := make([]string, 0, len(p.Cfg.ExtraPre)+len(args)+len(p.Cfg.ExtraPost))
	parts = append(parts, p.Cfg.ExtraPre...)
	parts = append(parts, args...)
	parts = append(parts, p.Cfg.ExtraPost...)
	return strings.TrimSpace(strings.Join(parts, " "))
}
