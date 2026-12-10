package probe

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/bol-van/zapret2/go-blockcheck/internal/config"
	"github.com/bol-van/zapret2/go-blockcheck/internal/dns"
)

// CurlProber invokes external curl for HTTP/3 QUIC or when --use-curl is requested.
type CurlProber struct {
	Cfg *config.Config
}

func NewCurlProber(cfg *config.Config) *CurlProber {
	return &CurlProber{Cfg: cfg}
}

// SupportsHTTP3 checks whether the installed curl supports --http3-only.
func (c *CurlProber) SupportsHTTP3() bool {
	cmd := exec.Command(c.Cfg.Curl, "--connect-to", "127.0.0.1::", "-o", "/dev/null", "--max-time", "1", "--http3-only", "http://127.0.0.1:65535")
	err := cmd.Run()
	if err == nil {
		return true
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		// Exit code 2 means unknown option --http3-only; exit code 3 means HTTP/3 supported
		return exitErr.ExitCode() != 2
	}
	return false
}

func (c *CurlProber) Probe(ctx context.Context, req Request) Result {
	start := time.Now()
	host, _ := dns.StripURI(req.Domain)
	ip := req.SubstIP
	if ip == "" {
		return Result{OK: false, Code: 6, Message: "could not resolve host", Duration: time.Since(start)}
	}
	if strings.Contains(ip, ":") {
		ip = "[" + ip + "]"
	}

	timeout := c.Cfg.CurlMaxTime
	if req.Kind == KindHTTP3 {
		timeout = c.Cfg.CurlMaxTimeQUIC
	}
	maxSec := strconv.Itoa(max(1, int(timeout.Seconds())))

	connectTo := fmt.Sprintf("%s::%s:%d", host, ip, req.Port)
	args := []string{"--connect-to", connectTo, "-Ss", "-A", c.Cfg.UserAgent, "--max-time", maxSec, "-o", "/dev/null"}
	if c.Cfg.CurlVerbose {
		args = append(args, "-v")
	}

	scheme := "https"
	switch req.Kind {
	case KindHTTP:
		scheme = "http"
		args = append(args, "-D", "-")
	case KindHTTPSTLS12:
		if !c.Cfg.CurlHTTPSGet {
			args = append(args, "-I")
		}
		args = append(args, "--tlsv1.2", "--tls-max", "1.2")
	case KindHTTPSTLS13:
		if !c.Cfg.CurlHTTPSGet {
			args = append(args, "-I")
		}
		args = append(args, "--tlsv1.3", "--tls-max", "1.3")
	case KindHTTP3:
		if !c.Cfg.CurlHTTPSGet {
			args = append(args, "-I")
		}
		args = append(args, "--http3-only")
	}
	args = append(args, c.Cfg.CurlOpt...)
	args = append(args, fmt.Sprintf("%s://%s", scheme, req.Domain))

	cmd := exec.CommandContext(ctx, c.Cfg.Curl, args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	dur := time.Since(start)

	if err != nil {
		code := 7
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			code = exitErr.ExitCode()
		} else if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			code = 28
		}
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = err.Error()
		}
		return Result{OK: false, Code: code, Message: msg, Duration: dur}
	}

	if req.Kind == KindHTTP {
		hdr := strings.ReplaceAll(stdout.String(), "\r", "")
		lines := strings.Split(hdr, "\n")
		var statusCode int
		var location string
		if len(lines) > 0 {
			fields := strings.Fields(lines[0])
			if len(fields) >= 2 {
				statusCode, _ = strconv.Atoi(fields[1])
			}
		}
		for _, l := range lines[1:] {
			if strings.HasPrefix(strings.ToLower(l), "location:") {
				location = strings.TrimSpace(l[len("location:"):])
				break
			}
		}
		if req.Detail {
			detail := ""
			if len(lines) > 0 {
				detail = lines[0]
			}
			if location != "" {
				detail += "\nLocation: " + location
			}
			return Result{OK: true, Code: 0, Detail: detail, Duration: dur}
		}
		if (statusCode == 301 || statusCode == 302 || statusCode == 307 || statusCode == 308) && IsSuspiciousRedirect(req.Domain, location) {
			return Result{OK: false, Code: 254, Message: fmt.Sprintf("suspicious redirection %d to : %s", statusCode, location), Duration: dur}
		}
		if statusCode == 400 {
			return Result{OK: false, Code: 254, Message: "http code 400. likely the server receives fakes.", Duration: dur}
		}
	}

	return Result{OK: true, Code: 0, Duration: dur}
}

func (c *CurlProber) TCPConnect(ctx context.Context, ip string, port int, timeout time.Duration) error {
	d := &net.Dialer{Timeout: timeout}
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(ip, strconv.Itoa(port)))
	if err != nil {
		return err
	}
	_ = conn.Close()
	return nil
}
