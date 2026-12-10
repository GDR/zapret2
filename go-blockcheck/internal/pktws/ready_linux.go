//go:build linux

package pktws

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

const nfqueueProcPath = "/proc/net/netfilter/nfnetlink_queue"

// waitQueueReady polls /proc/net/netfilter/nfnetlink_queue every 2ms until qnum appears,
// replacing blockcheck2.sh's hardcoded 100ms minsleep (~5-15ms typical startup).
func waitQueueReady(ctx context.Context, qnum int, done <-chan error, timeout time.Duration) error {
	// If procfs file isn't readable (e.g. restricted container), fall back to short sleep.
	if _, err := os.Stat(nfqueueProcPath); err != nil {
		select {
		case err := <-done:
			return fmt.Errorf("nfqws2 exited prematurely: %v", err)
		case <-time.After(100 * time.Millisecond):
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}

	deadline := time.NewTimer(timeout)
	defer deadline.Stop()
	ticker := time.NewTicker(2 * time.Millisecond)
	defer ticker.Stop()

	qStr := strconv.Itoa(qnum)
	for {
		if queueExists(qStr) {
			return nil
		}
		select {
		case err := <-done:
			return fmt.Errorf("nfqws2 exited before binding queue %d: %v", qnum, err)
		case <-ctx.Done():
			return ctx.Err()
		case <-deadline.C:
			// Queue did not appear in procfs within timeout; proceed anyway if process is alive.
			return nil
		case <-ticker.C:
		}
	}
}

func queueExists(qStr string) bool {
	b, err := os.ReadFile(nfqueueProcPath)
	if err != nil {
		return false
	}
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) > 0 && fields[0] == qStr {
			return true
		}
	}
	return false
}
