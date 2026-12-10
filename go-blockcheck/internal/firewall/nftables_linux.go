//go:build linux

package firewall

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"

	"github.com/bol-van/zapret2/go-blockcheck/internal/sysinfo"
)

// Detect selects nftables or iptables on Linux (matching common/fwtype.sh).
func Detect(override string, info sysinfo.Info) (Firewall, error) {
	ft := strings.TrimSpace(override)
	if ft == "" {
		_, hasNFT := exec.LookPath("nft")
		_, hasIPT := exec.LookPath("iptables")
		_, hasIP6T := exec.LookPath("ip6tables")
		_, hasFW4 := os.Stat("/sbin/fw4")

		if info.OpenWrtRelease != "" {
			if hasFW4 == nil && hasNFT == nil {
				ft = "nftables"
			} else if hasIPT == nil && hasIP6T == nil {
				ft = "iptables"
			}
		} else {
			if hasNFT == nil && info.LinuxMinVersion(4, 16) {
				ft = "nftables"
			} else if hasIPT == nil && hasIP6T == nil {
				ft = "iptables"
			}
		}
	}

	pid := os.Getpid()
	switch ft {
	case "nftables":
		return &NFTables{table: fmt.Sprintf("blockcheck2-%d", pid)}, nil
	case "iptables":
		return NewIPTables(pid, info), nil
	default:
		return nil, fmt.Errorf("firewall type %q not supported on linux (install nft or iptables)", ft)
	}
}

// NFTables implements Firewall using Linux nftables (`nft`).
type NFTables struct {
	table string
}

func (n *NFTables) Name() string           { return "nftables" }
func (n *NFTables) IP6DefragDisable() bool { return true }

func (n *NFTables) CheckPrerequisites(qnum int) error {
	if _, err := exec.LookPath("nft"); err != nil {
		return errors.New("nft does not exist; please install nftables")
	}
	testTable := n.table + "_test"
	_ = exec.Command("nft", "delete", "table", testTable).Run()
	script := fmt.Sprintf("add table %s\nadd chain %s test\nadd rule %s test queue num %d bypass\n", testTable, testTable, testTable, qnum)
	cmd := exec.Command("nft", "-f", "-")
	cmd.Stdin = strings.NewReader(script)
	out, err := cmd.CombinedOutput()
	_ = exec.Command("nft", "delete", "table", testTable).Run()
	if err != nil {
		return fmt.Errorf("nftables queue support is not available: %v (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (n *NFTables) SweepLeftovers() error {
	out, err := exec.Command("nft", "list", "tables").Output()
	if err != nil {
		return nil
	}
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if !strings.HasPrefix(line, "table inet blockcheck2-") {
			continue
		}
		parts := strings.Split(line, "-")
		pidStr := parts[len(parts)-1]
		pid, err := strconv.Atoi(pidStr)
		if err != nil || pid <= 0 {
			continue
		}
		if !pidAlive(pid) {
			fields := strings.Fields(line)
			if len(fields) == 3 {
				_ = exec.Command("nft", "delete", fields[0], fields[1], fields[2]).Run()
			}
		}
	}
	return nil
}

func (n *NFTables) PrepareTCP(ipv int, port int, ips []string, baseQnum int, workers int) error {
	return n.apply("tcp", ipv, port, ips, baseQnum, workers)
}

func (n *NFTables) PrepareUDP(ipv int, port int, ips []string, baseQnum int, workers int) error {
	return n.apply("udp", ipv, port, ips, baseQnum, workers)
}

func (n *NFTables) apply(proto string, ipv, port int, ips []string, baseQnum, workers int) error {
	// Ensure clean slate before atomic load
	_ = exec.Command("nft", "delete", "table", "inet", n.table).Run()
	script := BuildNFTablesScript(n.table, proto, ipv, port, ips, baseQnum, workers)
	cmd := exec.Command("nft", "-f", "-")
	cmd.Stdin = strings.NewReader(script)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("nft apply failed: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (n *NFTables) UnprepareTCP(ipv int, port int) error {
	_ = exec.Command("nft", "delete", "table", "inet", n.table).Run()
	return nil
}

func (n *NFTables) UnprepareUDP(ipv int, port int) error {
	_ = exec.Command("nft", "delete", "table", "inet", n.table).Run()
	return nil
}

func pidAlive(pid int) bool {
	p, err := os.FindProcess(pid)
	if err != nil {
		return false
	}
	err = p.Signal(syscall.Signal(0))
	return err == nil || errors.Is(err, syscall.EPERM)
}
