//go:build !linux

package pktws

import (
	"context"
	"fmt"
	"time"
)

func waitQueueReady(ctx context.Context, _ int, done <-chan error, _ time.Duration) error {
	select {
	case err := <-done:
		return fmt.Errorf("nfqws2 exited prematurely: %v", err)
	case <-time.After(100 * time.Millisecond):
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
