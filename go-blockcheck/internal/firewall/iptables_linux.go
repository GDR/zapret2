//go:build linux

package firewall

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"os/exec"
	"strconv"
	"strings"

	"github.com/bol-van/zapret2/go-blockcheck/internal/config"
	"github.com/bol-van/zapret2/go-blockcheck/internal/sysinfo"
)

// IPTables implements Firewall using iptables / ip6tables.
type IPTables struct {
	pid              int
	outChain         string
	inChain          string
	comment          string
	ip6DefragDisable bool
}

func NewIPTables(pid int, info sysinfo.Info) *IPTables {
	ipt := &IPTables{
		pid:      pid,
		outChain: fmt.Sprintf("blockcheck2_output_%d", pid),
		inChain:  fmt.Sprintf("blockcheck2_input_%d", pid),
		comment:  fmt.Sprintf("blockcheck2_%d", pid),
	}
	if info.LinuxMinVersion(4, 16) {
		if exec.Command("ip6tables", "-nL", "-t", "raw").Run() == nil {
			if exec.Command("ip6tables", "-A", "OUTPUT", "-m", "frag").Run() == nil {
				_ = exec.Command("ip6tables", "-D", "OUTPUT", "-m", "frag").Run()
				ipt.ip6DefragDisable = true
			}
		}
	}
	return ipt
}

func (i *IPTables) Name() string           { return "iptables" }
func (i *IPTables) IP6DefragDisable() bool { return i.ip6DefragDisable }

func (i *IPTables) bin(ipv int) string {
	if ipv == 6 {
		return "ip6tables"
	}
	return "iptables"
}

func (i *IPTables) CheckPrerequisites(qnum int) error {
	for _, b := range []string{"iptables", "ip6tables"} {
		if _, err := exec.LookPath(b); err != nil {
			return fmt.Errorf("%s does not exist; please install", b)
		}
	}
	args := []string{"-A", "OUTPUT", "-t", "mangle", "-p", "255", "-j", "NFQUEUE", "--queue-num", strconv.Itoa(qnum), "--queue-bypass"}
	if err := exec.Command("iptables", args...).Run(); err != nil {
		return errors.New("NFQUEUE iptables target is missing; please install modules")
	}
	args[0] = "-D"
	_ = exec.Command("iptables", args...).Run()
	return nil
}

func (i *IPTables) SweepLeftovers() error {
	for _, b := range []string{"iptables", "ip6tables"} {
		out, err := exec.Command(b, "-t", "mangle", "-S").Output()
		if err != nil {
			continue
		}
		chains := make(map[string]bool)
		sc := bufio.NewScanner(bytes.NewReader(out))
		for sc.Scan() {
			line := sc.Text()
			for _, prefix := range []string{"blockcheck2_input_", "blockcheck2_output_"} {
				idx := strings.Index(line, prefix)
				if idx < 0 {
					continue
				}
				rest := line[idx:]
				chain := strings.Fields(rest)[0]
				pidStr := strings.TrimPrefix(chain, prefix)
				pid, err := strconv.Atoi(pidStr)
				if err != nil || pid <= 0 || pidAlive(pid) {
					continue
				}
				chains[chain] = true
				if strings.HasPrefix(line, "-A INPUT -j "+chain) {
					_ = exec.Command(b, "-t", "mangle", "-D", "INPUT", "-j", chain).Run()
				} else if strings.HasPrefix(line, "-A OUTPUT -j "+chain) {
					_ = exec.Command(b, "-t", "mangle", "-D", "OUTPUT", "-j", chain).Run()
				}
			}
		}
		for ch := range chains {
			_ = exec.Command(b, "-t", "mangle", "-F", ch).Run()
			_ = exec.Command(b, "-t", "mangle", "-X", ch).Run()
		}
	}
	return nil
}

func (i *IPTables) iptInsert(bin string, args ...string) {
	check := append([]string{"-C"}, args...)
	if exec.Command(bin, check...).Run() != nil {
		ins := append([]string{"-I"}, args...)
		_ = exec.Command(bin, ins...).Run()
	}
}

func (i *IPTables) iptDelete(bin string, args ...string) {
	check := append([]string{"-C"}, args...)
	if exec.Command(bin, check...).Run() == nil {
		del := append([]string{"-D"}, args...)
		_ = exec.Command(bin, del...).Run()
	}
}

func (i *IPTables) auxScheme(add bool, ipv int, proto string, port int) {
	bin := i.bin(ipv)
	fn := i.iptDelete
	if add {
		fn = i.iptInsert
	}
	desync := fmt.Sprintf("0x%x/0x%x", config.DesyncMark, config.DesyncMark)
	portStr := strconv.Itoa(port)

	if proto == "tcp" {
		fn(bin, "INPUT", "-p", proto, "--sport", portStr, "!", "--syn", "-m", "comment", "--comment", i.comment, "-j", "ACCEPT")
	}
	if ipv == 6 {
		fn(bin, "INPUT", "-p", "icmpv6", "-m", "icmp6", "--icmpv6-type", "time-exceeded", "-m", "connmark", "--mark", desync, "-m", "comment", "--comment", i.comment, "-j", "DROP")
	} else {
		fn(bin, "INPUT", "-p", "icmp", "-m", "icmp", "--icmp-type", "time-exceeded", "-m", "connmark", "--mark", desync, "-m", "comment", "--comment", i.comment, "-j", "DROP")
	}
	fn(bin, "OUTPUT", "-p", proto, "--dport", portStr, "-m", "conntrack", "--ctstate", "INVALID", "-m", "comment", "--comment", i.comment, "-j", "ACCEPT")
	if ipv == 6 && i.ip6DefragDisable {
		fn(bin, "OUTPUT", "-t", "raw", "-p", proto, "-m", "frag", "-m", "comment", "--comment", i.comment, "-j", "CT", "--notrack")
	} else if ipv == 4 {
		fn(bin, "OUTPUT", "-f", "-m", "comment", "--comment", i.comment, "-j", "ACCEPT")
	}
	fn(bin, "OUTPUT", "-t", "raw", "-m", "mark", "--mark", desync, "-m", "comment", "--comment", i.comment, "-j", "CT", "--notrack")
}

func (i *IPTables) prepareCommon(proto string, ipv, port int, ips []string, baseQnum, workers int) error {
	bin := i.bin(ipv)
	desync := fmt.Sprintf("0x%x/0x%x", config.DesyncMark, config.DesyncMark)
	desyncVal := fmt.Sprintf("0x%x", config.DesyncMark)
	portStr := strconv.Itoa(port)

	_ = exec.Command(bin, "-t", "mangle", "-N", i.outChain).Run()
	_ = exec.Command(bin, "-t", "mangle", "-F", i.outChain).Run()
	i.iptInsert(bin, "OUTPUT", "-t", "mangle", "-j", i.outChain)

	_ = exec.Command(bin, "-t", "mangle", "-A", i.outChain, "-m", "mark", "--mark", desync, "-j", "RETURN").Run()
	_ = exec.Command(bin, "-t", "mangle", "-A", i.outChain, "!", "-p", proto, "-j", "RETURN").Run()
	_ = exec.Command(bin, "-t", "mangle", "-A", i.outChain, "-p", proto, "!", "--dport", portStr, "-j", "RETURN").Run()

	if workers <= 1 {
		qStr := strconv.Itoa(baseQnum)
		for _, ip := range ips {
			_ = exec.Command(bin, "-t", "mangle", "-A", i.outChain, "-d", ip, "-j", "CONNMARK", "--or-mark", desyncVal).Run()
			_ = exec.Command(bin, "-t", "mangle", "-A", i.outChain, "-d", ip, "-j", "NFQUEUE", "--queue-num", qStr).Run()
		}
	} else {
		for w := 0; w < workers; w++ {
			wmark := WorkerMark(w)
			wmatch := fmt.Sprintf("0x%x/0x%x", wmark, config.WorkerMarkMask)
			orMark := fmt.Sprintf("0x%x", config.DesyncMark|wmark)
			qStr := strconv.Itoa(baseQnum + w)
			for _, ip := range ips {
				_ = exec.Command(bin, "-t", "mangle", "-A", i.outChain, "-d", ip, "-m", "mark", "--mark", wmatch, "-j", "CONNMARK", "--or-mark", orMark).Run()
				_ = exec.Command(bin, "-t", "mangle", "-A", i.outChain, "-d", ip, "-m", "mark", "--mark", wmatch, "-j", "NFQUEUE", "--queue-num", qStr).Run()
			}
		}
	}

	i.auxScheme(true, ipv, proto, port)
	return nil
}

func (i *IPTables) PrepareTCP(ipv int, port int, ips []string, baseQnum int, workers int) error {
	if err := i.prepareCommon("tcp", ipv, port, ips, baseQnum, workers); err != nil {
		return err
	}
	bin := i.bin(ipv)
	portStr := strconv.Itoa(port)

	_ = exec.Command(bin, "-t", "mangle", "-N", i.inChain).Run()
	_ = exec.Command(bin, "-t", "mangle", "-F", i.inChain).Run()
	i.iptInsert(bin, "INPUT", "-t", "mangle", "-j", i.inChain)
	_ = exec.Command(bin, "-t", "mangle", "-A", i.inChain, "!", "-p", "tcp", "-j", "RETURN").Run()
	_ = exec.Command(bin, "-t", "mangle", "-A", i.inChain, "-p", "tcp", "!", "--sport", portStr, "-j", "RETURN").Run()
	_ = exec.Command(bin, "-t", "mangle", "-A", i.inChain, "-p", "tcp", "!", "--tcp-flags", "SYN,ACK", "SYN,ACK", "-j", "RETURN").Run()

	if workers <= 1 {
		qStr := strconv.Itoa(baseQnum)
		for _, ip := range ips {
			_ = exec.Command(bin, "-t", "mangle", "-A", i.inChain, "-s", ip, "-j", "NFQUEUE", "--queue-num", qStr).Run()
		}
	} else {
		for w := 0; w < workers; w++ {
			wmark := WorkerMark(w)
			wmatch := fmt.Sprintf("0x%x/0x%x", wmark, config.WorkerMarkMask)
			qStr := strconv.Itoa(baseQnum + w)
			for _, ip := range ips {
				_ = exec.Command(bin, "-t", "mangle", "-A", i.inChain, "-s", ip, "-m", "connmark", "--mark", wmatch, "-j", "NFQUEUE", "--queue-num", qStr).Run()
			}
		}
	}
	return nil
}

func (i *IPTables) UnprepareTCP(ipv int, port int) error {
	_ = i.UnprepareUDP(ipv, port) // same outChain + aux cleanup with tcp
	i.auxScheme(false, ipv, "tcp", port)
	bin := i.bin(ipv)
	i.iptDelete(bin, "INPUT", "-t", "mangle", "-j", i.inChain)
	_ = exec.Command(bin, "-t", "mangle", "-F", i.inChain).Run()
	_ = exec.Command(bin, "-t", "mangle", "-X", i.inChain).Run()
	return nil
}

func (i *IPTables) PrepareUDP(ipv int, port int, ips []string, baseQnum int, workers int) error {
	return i.prepareCommon("udp", ipv, port, ips, baseQnum, workers)
}

func (i *IPTables) UnprepareUDP(ipv int, port int) error {
	i.auxScheme(false, ipv, "udp", port)
	bin := i.bin(ipv)
	i.iptDelete(bin, "OUTPUT", "-t", "mangle", "-j", i.outChain)
	_ = exec.Command(bin, "-t", "mangle", "-F", i.outChain).Run()
	_ = exec.Command(bin, "-t", "mangle", "-X", i.outChain).Run()
	return nil
}
