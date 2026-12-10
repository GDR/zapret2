package strategy

import (
	"context"
	"strings"

	"github.com/bol-van/zapret2/go-blockcheck/internal/config"
	"github.com/bol-van/zapret2/go-blockcheck/internal/events"
	"github.com/bol-van/zapret2/go-blockcheck/internal/probe"
	"github.com/bol-van/zapret2/go-blockcheck/internal/worker"
)

// State tracks cross-module pruning flags (mirroring need_* variables in blockcheck2.d/standard).
type State struct {
	NeedMultisplit    bool
	NeedMultidisorder bool
	NeedFake          bool
	NeedFakedsplit    bool
	NeedFakeddisorder bool
	NeedHostfakesplit bool
}

// module couples a strategy module name with its implementation.
type module struct {
	name string
	fn   func(context.Context, *RunContext)
}

// RunContext carries dependencies for executing strategy modules on a single target.
type RunContext struct {
	Cfg      *config.Config
	Pool     *worker.Pool
	Bus      *events.Bus
	Progress *events.Progress
	Target   worker.Target
	State    *State
	FirstWin string

	stepsRemaining int
}

// SetSteps initializes the number of modules planned for this target.
func (rc *RunContext) SetSteps(n int) {
	rc.stepsRemaining = n
}

// Finish marks modules that were skipped (early abort) as completed so the
// overall progress bar still reaches 100%.
func (rc *RunContext) Finish() {
	if rc.Progress != nil && rc.stepsRemaining > 0 {
		rc.Progress.Advance(rc.stepsRemaining)
	}
	rc.stepsRemaining = 0
}

// RecordWinner records the first working strategy found for the target.
func (rc *RunContext) RecordWinner(w string) {
	if w != "" && rc.FirstWin == "" {
		rc.FirstWin = w
	}
}

// RunModule announces a module and runs its function if ctx is not cancelled.
func (rc *RunContext) RunModule(ctx context.Context, name string, fn func(context.Context, *RunContext)) {
	if ctx.Err() != nil {
		return
	}
	rc.Target.Module = name
	rc.Bus.Emit(events.Event{
		Kind:     events.KindModule,
		Domain:   strings.Join(rc.Target.Domains, ","),
		IPv:      rc.Target.IPv,
		TestName: string(rc.Target.Kind),
		Module:   name,
	})
	fn(ctx, rc)
	if rc.Progress != nil && rc.stepsRemaining > 0 {
		rc.stepsRemaining--
		rc.Progress.Advance(1)
	}
}

func (rc *RunContext) RunBatch(ctx context.Context, jobs []worker.Job, stopOnFirst bool) worker.BatchResult {
	res := rc.Pool.RunBatch(ctx, rc.Target, jobs, stopOnFirst)
	if res.FirstWinner != "" {
		rc.RecordWinner(res.FirstWinner)
	}
	return res
}

// MakeJob builds a worker.Job filtering out empty argument strings.
func MakeJob(args ...string) worker.Job {
	clean := make([]string, 0, len(args))
	for _, a := range args {
		if a != "" {
			clean = append(clean, a)
		}
	}
	return worker.Job{
		Args:    clean,
		Display: strings.Join(clean, " "),
	}
}

func ipvSuffix(ipv int) string {
	if ipv == 6 {
		return "6"
	}
	return ""
}

// RunSuite dispatches to standard, custom, or extended strategy suites.
func RunSuite(ctx context.Context, rc *RunContext) {
	switch rc.Cfg.TestSuite {
	case "custom":
		RunCustom(ctx, rc)
	case "extended":
		RunStandard(ctx, rc)
		RunExtended(ctx, rc)
	default:
		RunStandard(ctx, rc)
	}
}

// ModuleCount returns how many strategy modules RunSuite will execute for one target.
func ModuleCount(cfg *config.Config, kind probe.TestKind) int {
	switch cfg.TestSuite {
	case "custom":
		return 1
	case "extended":
		return len(standardModules(kind)) + len(extendedModules(kind))
	default:
		return len(standardModules(kind))
	}
}

// ExtraLuaForSuite returns extra --lua-init files required for the configured test suite.
func ExtraLuaForSuite(cfg *config.Config) []string {
	var files []string
	if cfg.TestSuite == "extended" {
		files = append(files, cfg.ZapretBase+"/lua/zapret-antidpi-ext.lua")
	}
	if cfg.ExtraLua != "" {
		files = append(files, cfg.ExtraLua)
	}
	return files
}

func isHTTPS(k probe.TestKind) bool {
	return k == probe.KindHTTPSTLS12 || k == probe.KindHTTPSTLS13
}
