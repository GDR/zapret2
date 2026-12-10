package firewall

import (
	"fmt"
	"strings"

	"github.com/bol-van/zapret2/go-blockcheck/internal/config"
)

// Firewall abstracts OS-specific packet redirection to nfqws2/dvtws2/winws2.
type Firewall interface {
	Name() string
	CheckPrerequisites(qnum int) error
	IP6DefragDisable() bool
	SweepLeftovers() error
	PrepareTCP(ipv int, port int, ips []string, baseQnum int, workers int) error
	UnprepareTCP(ipv int, port int) error
	PrepareUDP(ipv int, port int, ips []string, baseQnum int, workers int) error
	UnprepareUDP(ipv int, port int) error
}

// WorkerMark returns the unique SO_MARK for worker slot (0-based), disjoint from DesyncMark.
func WorkerMark(slot int) uint32 {
	return config.WorkerMarkBase | uint32(slot+1)
}

// BuildNFTablesScript builds an atomic `nft -f -` script for the given table, protocol,
// IP version, port, target IPs, base queue number, and worker count.
// When workers == 1, matches all traffic to target IPs/port (compatible with curl & native).
// When workers > 1, isolates each worker slot via SO_MARK (postnat) and ct mark (prenat).
func BuildNFTablesScript(table, proto string, ipv, port int, ips []string, baseQnum, workers int) string {
	ipver := ""
	if ipv == 6 {
		ipver = "6"
	}
	iplist := strings.Join(ips, ",")
	desync := fmt.Sprintf("0x%x", config.DesyncMark)

	var b strings.Builder
	fmt.Fprintf(&b, "add table inet %s\n", table)
	fmt.Fprintf(&b, "add chain inet %s postnat { type filter hook postrouting priority 102; }\n", table)
	fmt.Fprintf(&b, "add chain inet %s prenat { type filter hook prerouting priority -102; }\n", table)
	fmt.Fprintf(&b, "add chain inet %s predefrag { type filter hook output priority -402; }\n", table)
	fmt.Fprintf(&b, "add rule inet %s predefrag meta nfproto ipv%d mark and %s != 0 notrack\n", table, ipv, desync)

	if ipv == 4 {
		fmt.Fprintf(&b, "add rule inet %s prenat icmp type time-exceeded ct mark and %s != 0 drop\n", table, desync)
		fmt.Fprintf(&b, "add rule inet %s prenat icmp type time-exceeded ct state invalid drop\n", table)
	} else {
		fmt.Fprintf(&b, "add rule inet %s prenat icmpv6 type time-exceeded ct mark and %s != 0 drop\n", table, desync)
		fmt.Fprintf(&b, "add rule inet %s prenat icmpv6 type time-exceeded ct state invalid drop\n", table)
	}

	if workers <= 1 {
		fmt.Fprintf(&b, "add rule inet %s postnat meta nfproto ipv%d %s dport %d mark and %s == 0 ip%s daddr {%s} ct mark set ct mark or %s queue num %d\n",
			table, ipv, proto, port, desync, ipver, iplist, desync, baseQnum)
		if proto == "tcp" {
			fmt.Fprintf(&b, "add rule inet %s prenat meta nfproto ipv%d tcp sport %d tcp flags & (syn | ack) == (syn | ack) ip%s saddr {%s} queue num %d\n",
				table, ipv, port, ipver, iplist, baseQnum)
		}
	} else {
		mask := fmt.Sprintf("0x%x", config.WorkerMarkMask)
		for w := 0; w < workers; w++ {
			wmark := WorkerMark(w)
			wmarkHex := fmt.Sprintf("0x%x", wmark)
			combinedHex := fmt.Sprintf("0x%x", config.DesyncMark|wmark)
			qnum := baseQnum + w
			fmt.Fprintf(&b, "add rule inet %s postnat meta nfproto ipv%d %s dport %d mark and %s == 0 mark and %s == %s ip%s daddr {%s} ct mark set ct mark or %s queue num %d\n",
				table, ipv, proto, port, desync, mask, wmarkHex, ipver, iplist, combinedHex, qnum)
			if proto == "tcp" {
				fmt.Fprintf(&b, "add rule inet %s prenat meta nfproto ipv%d tcp sport %d tcp flags & (syn | ack) == (syn | ack) ip%s saddr {%s} ct mark and %s == %s queue num %d\n",
					table, ipv, port, ipver, iplist, mask, wmarkHex, qnum)
			}
		}
	}
	return b.String()
}
