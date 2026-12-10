package runner

import (
	"testing"

	"github.com/bol-van/zapret2/go-blockcheck/internal/config"
	"github.com/bol-van/zapret2/go-blockcheck/internal/events"
)

func TestCountModulesIgnoresDomainPoolSize(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.TestSuite = "standard"
	cfg.IPVs = []int{4}
	cfg.Domains = []string{"a.example", "b.example", "c.example"}
	cfg.EnableHTTP = true
	cfg.EnableHTTPSTLS12 = true
	cfg.EnableHTTPSTLS13 = false
	cfg.EnableHTTP3 = false

	r := New(cfg, events.NewBus(1))
	if got, want := r.countModules(), 23; got != want {
		t.Fatalf("countModules() = %d, want %d (12 HTTP + 11 TLS1.2 modules)", got, want)
	}
}
