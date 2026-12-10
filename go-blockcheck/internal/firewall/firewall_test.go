package firewall

import (
	"strings"
	"testing"

	"github.com/bol-van/zapret2/go-blockcheck/internal/config"
)

func TestWorkerMarkDisjointFromDesyncMark(t *testing.T) {
	for slot := 0; slot < 32; slot++ {
		wm := WorkerMark(slot)
		if wm&config.DesyncMark != 0 {
			t.Fatalf("slot %d mark 0x%x overlaps DesyncMark 0x%x", slot, wm, config.DesyncMark)
		}
		if wm&config.WorkerMarkMask != wm {
			t.Fatalf("slot %d mark 0x%x not covered by mask 0x%x", slot, wm, config.WorkerMarkMask)
		}
	}
}

func TestBuildNFTablesScriptSingleAndMultiWorker(t *testing.T) {
	single := BuildNFTablesScript("blockcheck2-42", "tcp", 4, 443, []string{"1.2.3.4", "5.6.7.8"}, 2000, 1)
	if !strings.Contains(single, "ip daddr {1.2.3.4,5.6.7.8}") {
		t.Fatalf("missing IPv4 daddr set:\n%s", single)
	}
	if !strings.Contains(single, "queue num 2000") {
		t.Fatalf("missing queue num 2000:\n%s", single)
	}
	if strings.Contains(single, "0x20000001") {
		t.Fatalf("single worker should not filter by worker mark:\n%s", single)
	}

	multi := BuildNFTablesScript("blockcheck2-42", "tcp", 6, 443, []string{"2001:db8::1"}, 2000, 3)
	for _, want := range []string{
		"ip6 daddr {2001:db8::1}",
		"icmpv6 type time-exceeded",
		"0x20000001", "queue num 2000",
		"0x20000002", "queue num 2001",
		"0x20000003", "queue num 2002",
		"ct mark and 0x2000ffff == 0x20000003 queue num 2002",
	} {
		if !strings.Contains(multi, want) {
			t.Fatalf("multi-worker script missing %q:\n%s", want, multi)
		}
	}
}
