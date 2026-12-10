package probe

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/bol-van/zapret2/go-blockcheck/internal/config"
	"github.com/bol-van/zapret2/go-blockcheck/internal/dns"
)

// NativeProber executes HTTP, HTTPS TLS 1.2, HTTPS TLS 1.3, and TCP connect probes
// natively in Go (zero subprocess overhead, supports Linux SO_MARK isolation).
// For HTTP/3 QUIC (or when UseCurl is true), it delegates to CurlProber.
type NativeProber struct {
	Cfg        *config.Config
	Curl       *CurlProber
	PadHeaders [][2]string
}

func NewNativeProber(cfg *config.Config) *NativeProber {
	return &NativeProber{
		Cfg:        cfg,
		Curl:       NewCurlProber(cfg),
		PadHeaders: BuildPadHeaders(cfg.CurlPad, cfg.PadMaxHeader),
	}
}

func (p *NativeProber) TCPConnect(ctx context.Context, ip string, port int, timeout time.Duration) error {
	d := &net.Dialer{Timeout: timeout}
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(ip, strconv.Itoa(port)))
	if err != nil {
		return err
	}
	_ = conn.Close()
	return nil
}

func (p *NativeProber) Probe(ctx context.Context, req Request) Result {
	if req.Kind == KindHTTP3 || p.Cfg.UseCurl {
		return p.Curl.Probe(ctx, req)
	}

	start := time.Now()
	defer func() {
		if p.Cfg.Pace > 0 {
			if rem := p.Cfg.Pace - time.Since(start); rem > 0 {
				select {
				case <-time.After(rem):
				case <-ctx.Done():
				}
			}
		}
	}()

	host, path := dns.StripURI(req.Domain)
	if path == "" {
		path = "/"
	}
	targetIP := req.SubstIP
	if targetIP == "" {
		return Result{OK: false, Code: 6, Message: "could not resolve host", Duration: time.Since(start)}
	}

	timeout := p.Cfg.CurlMaxTime
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	pctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	dialAddr := net.JoinHostPort(targetIP, strconv.Itoa(req.Port))
	network := "tcp4"
	if req.IPv == 6 {
		network = "tcp6"
	}

	dialer := &net.Dialer{
		Timeout: timeout,
		Control: applySocketMark(req.WorkerMark),
	}

	scheme := "http"
	method := http.MethodGet
	var tlsCfg *tls.Config

	switch req.Kind {
	case KindHTTP:
		scheme = "http"
		method = http.MethodGet
	case KindHTTPSTLS12:
		scheme = "https"
		if !p.Cfg.CurlHTTPSGet {
			method = http.MethodHead
		}
		tlsCfg = &tls.Config{
			ServerName: host,
			MinVersion: tls.VersionTLS12,
			MaxVersion: tls.VersionTLS12,
		}
	case KindHTTPSTLS13:
		scheme = "https"
		if !p.Cfg.CurlHTTPSGet {
			method = http.MethodHead
		}
		tlsCfg = &tls.Config{
			ServerName: host,
			MinVersion: tls.VersionTLS13,
			MaxVersion: tls.VersionTLS13,
		}
	}

	tr := &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(c context.Context, _, _ string) (net.Conn, error) {
			return dialer.DialContext(c, network, dialAddr)
		},
		TLSClientConfig:       tlsCfg,
		TLSHandshakeTimeout:   timeout,
		ResponseHeaderTimeout: timeout,
		ForceAttemptHTTP2:     false,
	}
	defer tr.CloseIdleConnections()

	client := &http.Client{
		Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	rawURL := fmt.Sprintf("%s://%s%s", scheme, host, path)
	httpReq, err := http.NewRequestWithContext(pctx, method, rawURL, nil)
	if err != nil {
		return Result{OK: false, Code: 3, Message: err.Error(), Duration: time.Since(start)}
	}
	httpReq.Host = host
	if p.Cfg.UserAgent != "" {
		httpReq.Header.Set("User-Agent", p.Cfg.UserAgent)
	}
	for _, h := range p.PadHeaders {
		httpReq.Header.Set(h[0], h[1])
	}

	resp, err := client.Do(httpReq)
	if err != nil {
		return classifyNetErr(err, time.Since(start))
	}
	defer resp.Body.Close()

	// Read up to ReadLimitBytes (default 100KB) to catch mid-stream DPI blocks (e.g. 16KB stalls).
	// Reaching io.EOF earlier is fine for small pages; timeouts/resets fail the probe.
	readLimit := p.Cfg.ReadLimitBytes
	if readLimit <= 0 {
		readLimit = 102400
	}
	if method != http.MethodHead {
		if _, err := io.CopyN(io.Discard, resp.Body, readLimit); err != nil && !errors.Is(err, io.EOF) {
			return classifyNetErr(err, time.Since(start))
		}
	}

	dur := time.Since(start)
	if req.Kind == KindHTTP {
		if req.Detail {
			var b strings.Builder
			fmt.Fprintf(&b, "%s %s", resp.Proto, resp.Status)
			if loc := resp.Header.Get("Location"); loc != "" {
				fmt.Fprintf(&b, "\nLocation: %s", loc)
			}
			return Result{OK: true, Code: 0, Detail: b.String(), Duration: dur}
		}
		if resp.StatusCode == 301 || resp.StatusCode == 302 || resp.StatusCode == 307 || resp.StatusCode == 308 {
			loc := resp.Header.Get("Location")
			if IsSuspiciousRedirect(req.Domain, loc) {
				return Result{
					OK:       false,
					Code:     254,
					Message:  fmt.Sprintf("suspicious redirection %d to : %s", resp.StatusCode, loc),
					Duration: dur,
				}
			}
		}
		if resp.StatusCode == 400 {
			return Result{
				OK:       false,
				Code:     254,
				Message:  "http code 400. likely the server receives fakes.",
				Duration: dur,
			}
		}
	}

	return Result{OK: true, Code: 0, Duration: dur}
}

func classifyNetErr(err error, dur time.Duration) Result {
	if errors.Is(err, context.DeadlineExceeded) {
		return Result{OK: false, Code: 28, Message: "operation timed out", Duration: dur}
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return Result{OK: false, Code: 28, Message: "operation timed out", Duration: dur}
	}
	msg := err.Error()
	lower := strings.ToLower(msg)
	if strings.Contains(lower, "tls:") || strings.Contains(lower, "x509:") || strings.Contains(lower, "handshake") || strings.Contains(lower, "eof") && strings.Contains(lower, "tls") {
		return Result{OK: false, Code: 35, Message: msg, Duration: dur}
	}
	if strings.Contains(lower, "connection refused") || strings.Contains(lower, "no route") || strings.Contains(lower, "network is unreachable") {
		return Result{OK: false, Code: 7, Message: msg, Duration: dur}
	}
	if strings.Contains(lower, "connection reset") || strings.Contains(lower, "broken pipe") || strings.Contains(lower, "eof") {
		return Result{OK: false, Code: 56, Message: msg, Duration: dur}
	}
	return Result{OK: false, Code: 7, Message: msg, Duration: dur}
}
