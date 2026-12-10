package probe

import (
	"context"
	"fmt"
	"strings"
	"time"
)

// TestKind identifies the protocol test type (matching blockcheck2.sh curl_test_* names).
type TestKind string

const (
	KindHTTP       TestKind = "curl_test_http"
	KindHTTPSTLS12 TestKind = "curl_test_https_tls12"
	KindHTTPSTLS13 TestKind = "curl_test_https_tls13"
	KindHTTP3      TestKind = "curl_test_http3"
)

// Result holds the outcome of a single probe attempt.
type Result struct {
	OK       bool
	Code     int // 0=ok, 6=dns, 7=connect, 28=timeout, 35=tls, 254=suspicious redirect or HTTP 400
	Message  string
	Detail   string // HTTP status line + Location when detail=true
	Duration time.Duration
}

// Request describes one probe execution.
type Request struct {
	Kind       TestKind
	IPv        int
	Domain     string // may include /path
	Port       int
	SubstIP    string // resolved or explicit IP to connect to
	WorkerMark uint32 // Linux SO_MARK (0 = unset)
	Detail     bool
}

// Prober executes network probes.
type Prober interface {
	Probe(ctx context.Context, req Request) Result
	TCPConnect(ctx context.Context, ip string, port int, timeout time.Duration) error
}

// HasReasonToContinue mirrors blockcheck2.sh curl_has_reason_to_continue.
func HasReasonToContinue(code int) bool {
	switch code {
	case 1, 2, 3, 4, 6, 27:
		return false
	default:
		return true
	}
}

// TranslateCode returns a human-readable description matching blockcheck2.sh.
func TranslateCode(code int) string {
	switch code {
	case 0:
		return "0: ok"
	case 1:
		return "1: unsupported protocol"
	case 2:
		return "2: early initialization code failed"
	case 3:
		return "3: the URL was not properly formatted"
	case 4:
		return "4: feature not supported"
	case 5:
		return "5: could not resolve proxy"
	case 6:
		return "6: could not resolve host"
	case 7:
		return "7: could not connect"
	case 8:
		return "8: invalid server reply"
	case 9:
		return "9: remote access denied"
	case 27:
		return "27: out of memory"
	case 28:
		return "28: operation timed out"
	case 35:
		return "35: SSL connect error"
	case 254:
		return "254: suspicious redirect or HTTP 400"
	default:
		return fmt.Sprintf("%d", code)
	}
}

// BuildPadHeaders creates X-Pad-NNNN headers matching blockcheck2.sh apply_header_padfile.
func BuildPadHeaders(totalBytes, maxPerHeader int) [][2]string {
	if totalBytes < 14 {
		return nil
	}
	if maxPerHeader <= 0 {
		maxPerHeader = 4000
	}
	var out [][2]string
	left := totalBytes
	n := 1
	for left >= 14 {
		left -= 14
		size := left
		if size > maxPerHeader {
			size = maxPerHeader
		}
		left -= size
		if left < 14 {
			size += left
			left = 0
		}
		out = append(out, [2]string{
			fmt.Sprintf("X-Pad-%04d", n),
			strings.Repeat("A", size),
		})
		n++
	}
	return out
}

// IsSuspiciousRedirect returns true if a 301/302/307/308 Location points to a different domain.
func IsSuspiciousRedirect(domain, location string) bool {
	loc := strings.ToLower(strings.TrimSpace(location))
	if !strings.HasPrefix(loc, "http://") && !strings.HasPrefix(loc, "https://") {
		return false
	}
	dom := strings.ToLower(domain)
	if i := strings.IndexByte(dom, '/'); i >= 0 {
		dom = dom[:i]
	}
	// Strip scheme
	rest := loc
	if i := strings.Index(rest, "://"); i >= 0 {
		rest = rest[i+3:]
	}
	hostPart := rest
	if i := strings.IndexByte(hostPart, '/'); i >= 0 {
		hostPart = hostPart[:i]
	}
	if i := strings.IndexByte(hostPart, ':'); i >= 0 {
		hostPart = hostPart[:i]
	}
	return hostPart != dom && !strings.HasSuffix(hostPart, "."+dom)
}
