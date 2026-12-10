//go:build !linux

package firewall

import (
	"fmt"
	"runtime"

	"github.com/bol-van/zapret2/go-blockcheck/internal/sysinfo"
)

// Detect returns an error on non-Linux hosts unless running in SIMULATE / SKIP_PKTWS mode.
func Detect(_ string, _ sysinfo.Info) (Firewall, error) {
	return nil, fmt.Errorf("firewall backend is not yet implemented for %s (Linux nftables/iptables supported; use -simulate or -skip-pktws for dry runs)", runtime.GOOS)
}
