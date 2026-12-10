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

// RunContext carries dependencies for executing strategy modules on a single target.
type RunContext struct {
	Cfg      *config.Config
	Pool     *worker.Pool
	Bus      *events.Bus
	Target   worker.Target
	State    *State
	FirstWin string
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
		Domain:   rc.Target.Domain,
		IPv:      rc.Target.IPv,
		TestName: string(rc.Target.Kind),
		Module:   name,
	})
	fn(ctx, rc)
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
