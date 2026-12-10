package strategy

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/bol-van/zapret2/go-blockcheck/internal/config"
	"github.com/bol-van/zapret2/go-blockcheck/internal/dns"
	"github.com/bol-van/zapret2/go-blockcheck/internal/events"
	"github.com/bol-van/zapret2/go-blockcheck/internal/probe"
	"github.com/bol-van/zapret2/go-blockcheck/internal/report"
	"github.com/bol-van/zapret2/go-blockcheck/internal/worker"
)

func TestSplitStrategyLine(t *testing.T) {
	line := `--payload tls_client_hello --lua-desync=luaexec:code="desync.pat=tls_mod(fake_default_tls,'rnd',desync.reasm_data)"`
	got := SplitStrategyLine(line)
	if len(got) != 3 {
		t.Fatalf("expected 3 tokens, got %d: %#v", len(got), got)
	}
	if got[2] != `lua-desync=luaexec:code=desync.pat=tls_mod(fake_default_tls,'rnd',desync.reasm_data)` &&
		got[2] != `--lua-desync=luaexec:code=desync.pat=tls_mod(fake_default_tls,'rnd',desync.reasm_data)` {
		t.Fatalf("unexpected token[2]: %q", got[2])
	}

	// Unescaped < and unbalanced quote falls back to whitespace split
	raw := `--payload=empty --out-range=s1<d1 --lua-desync=pktmod:ip_ttl=1`
	got2 := SplitStrategyLine(raw)
	if len(got2) != 3 || got2[1] != "--out-range=s1<d1" {
		t.Fatalf("unexpected fallback split: %#v", got2)
	}
}

func TestLoadCustomList(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "list_http.txt")
	content := "# comment\n\n--payload=http_req --lua-desync=http_hostcase\n--payload=http_req --lua-desync=http_methodeol\n"
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	jobs, err := LoadCustomList(p)
	if err != nil {
		t.Fatal(err)
	}
	if len(jobs) != 2 {
		t.Fatalf("expected 2 jobs, got %d", len(jobs))
	}
}

func TestSimulatedStandardAndExtendedRaceFree(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Simulate = true
	cfg.SimSuccessRate = 30
	cfg.ScanLevel = config.ScanVeryQuick
	cfg.MaxTTL = 2
	cfg.MaxAutoTTLDelta = 1
	cfg.Foolings46TCP = []string{"tcp_md5", "badsum"}
	cfg.Workers = 4

	bus := events.NewBus(4096)
	go func() {
		for range bus.Ch {
		}
	}()
	defer bus.Close()

	rep := report.NewCollector(1)
	pool := worker.NewPool(cfg, dns.NewResolver(false, "", nil, 0), probe.NewNativeProber(cfg), rep, bus, cfg.Workers)

	rc := &RunContext{
		Cfg:   cfg,
		Pool:  pool,
		Bus:   bus,
		State: &State{},
		Target: worker.Target{
			Domains: []string{"example.com"},
			IPv:     4,
			Kind:    probe.KindHTTPSTLS13,
			Port:    443,
		},
	}

	RunStandard(context.Background(), rc)
	RunExtended(context.Background(), rc)

	if len(rep.Summary()) == 0 {
		t.Fatal("expected at least one simulated summary result")
	}
}
