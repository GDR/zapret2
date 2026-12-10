package sysinfo

import (
	"bufio"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
)

// Info holds detected host environment metadata.
type Info struct {
	OS             string
	Arch           string
	Kernel         string
	KernelMajor    int
	KernelMinor    int
	Distro         string
	OpenWrtRelease string
	Virtualization string
	RunningBypass  []string
}

var linuxVerRe = regexp.MustCompile(`Linux version (\d+)\.(\d+)`)

// Detect gathers OS, kernel, distro, virtualization, and running bypass process info.
func Detect() Info {
	info := Info{
		OS:   runtime.GOOS,
		Arch: runtime.GOARCH,
	}

	if b, err := os.ReadFile("/proc/version"); err == nil {
		info.Kernel = strings.TrimSpace(string(b))
		if m := linuxVerRe.FindStringSubmatch(info.Kernel); len(m) == 3 {
			info.KernelMajor, _ = strconv.Atoi(m[1])
			info.KernelMinor, _ = strconv.Atoi(m[2])
		}
	} else if out, err := exec.Command("uname", "-a").Output(); err == nil {
		info.Kernel = strings.TrimSpace(string(out))
	}

	if f, err := os.Open("/etc/os-release"); err == nil {
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			line := sc.Text()
			if v, ok := strings.CutPrefix(line, "PRETTY_NAME="); ok {
				info.Distro = strings.Trim(v, `"`)
			} else if v, ok := strings.CutPrefix(line, "OPENWRT_RELEASE="); ok {
				info.OpenWrtRelease = strings.Trim(v, `"`)
			}
		}
		_ = f.Close()
	}

	info.Virtualization = detectVirt()
	info.RunningBypass = detectRunningBypass()
	return info
}

// LinuxMinVersion checks whether the detected Linux kernel is >= major.minor.
func (i Info) LinuxMinVersion(major, minor int) bool {
	if i.OS != "linux" {
		return false
	}
	return i.KernelMajor > major || (i.KernelMajor == major && i.KernelMinor >= minor)
}

func detectVirt() string {
	if runtime.GOOS != "linux" {
		return ""
	}
	if p, err := exec.LookPath("systemd-detect-virt"); err == nil {
		out, _ := exec.Command(p, "--vm").Output()
		if s := strings.TrimSpace(strings.ToLower(string(out))); s != "" {
			return s
		}
	}
	if b, err := os.ReadFile("/sys/class/dmi/id/product_name"); err == nil {
		prod := strings.TrimSpace(string(b))
		for _, v := range []string{"KVM", "QEMU", "VMware", "VMW", "VirtualBox", "Xen", "Bochs", "Parallels", "BHYVE", "Hyper-V"} {
			if strings.HasPrefix(prod, v) {
				return strings.ToLower(v)
			}
		}
	}
	return ""
}

func detectRunningBypass() []string {
	if runtime.GOOS != "linux" {
		return nil
	}
	targets := map[string]bool{"nfqws2": true, "nfqws": true, "tpws": true}
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil
	}
	found := make(map[string]bool)
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		if _, err := strconv.Atoi(e.Name()); err != nil {
			continue
		}
		b, err := os.ReadFile(filepath.Join("/proc", e.Name(), "comm"))
		if err != nil {
			continue
		}
		name := strings.TrimSpace(string(b))
		if targets[name] {
			found[name] = true
		}
	}
	var out []string
	for k := range found {
		out = append(out, k)
	}
	return out
}
