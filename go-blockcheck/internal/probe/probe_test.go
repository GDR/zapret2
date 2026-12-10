package probe

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/bol-van/zapret2/go-blockcheck/internal/config"
)

func TestIsSuspiciousRedirect(t *testing.T) {
	if !IsSuspiciousRedirect("rutracker.org", "http://warning.isp.ru/blocked") {
		t.Fatal("expected cross-domain redirect to be flagged suspicious")
	}
	if IsSuspiciousRedirect("rutracker.org", "https://www.rutracker.org/forum/") {
		t.Fatal("same-domain subdomain redirect should be allowed")
	}
	if IsSuspiciousRedirect("rutracker.org", "/login") {
		t.Fatal("relative redirect should be allowed")
	}
}

func TestBuildPadHeaders(t *testing.T) {
	hdrs := BuildPadHeaders(5000, 2000)
	if len(hdrs) < 2 {
		t.Fatalf("expected >= 2 pad headers, got %d", len(hdrs))
	}
	if hdrs[0][0] != "X-Pad-0001" {
		t.Fatalf("unexpected first header name: %s", hdrs[0][0])
	}
}

func TestNativeProberHTTPStatuses(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/ok", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) })
	mux.HandleFunc("/bad", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(400) })
	mux.HandleFunc("/redir-evil", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://blockpage.isp.invalid/", http.StatusFound)
	})
	mux.HandleFunc("/redir-ok", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://example.com/next", http.StatusMovedPermanently)
	})

	srv := httptest.NewServer(mux)
	defer srv.Close()
	host, portStr, _ := net.SplitHostPort(srv.Listener.Addr().String())
	port, _ := strconv.Atoi(portStr)

	cfg := config.DefaultConfig()
	cfg.CurlMaxTime = 2 * time.Second
	p := NewNativeProber(cfg)

	rOK := p.Probe(context.Background(), Request{Kind: KindHTTP, IPv: 4, Domain: "example.com/ok", Port: port, SubstIP: host})
	if !rOK.OK || rOK.Code != 0 {
		t.Fatalf("expected OK, got %+v", rOK)
	}

	rBad := p.Probe(context.Background(), Request{Kind: KindHTTP, IPv: 4, Domain: "example.com/bad", Port: port, SubstIP: host})
	if rBad.OK || rBad.Code != 254 {
		t.Fatalf("expected HTTP 400 -> code 254, got %+v", rBad)
	}

	rEvil := p.Probe(context.Background(), Request{Kind: KindHTTP, IPv: 4, Domain: "example.com/redir-evil", Port: port, SubstIP: host})
	if rEvil.OK || rEvil.Code != 254 {
		t.Fatalf("expected suspicious redirect -> code 254, got %+v", rEvil)
	}

	rGoodRedir := p.Probe(context.Background(), Request{Kind: KindHTTP, IPv: 4, Domain: "example.com/redir-ok", Port: port, SubstIP: host})
	if !rGoodRedir.OK {
		t.Fatalf("expected same-domain redirect OK, got %+v", rGoodRedir)
	}
}

func TestNativeProberDetects16KBStall(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "102400")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(make([]byte, 16384))
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		// Stall until client times out (simulating 16KB TSPU block)
		<-r.Context().Done()
	}))
	defer srv.Close()

	host, portStr, _ := net.SplitHostPort(srv.Listener.Addr().String())
	port, _ := strconv.Atoi(portStr)

	cfg := config.DefaultConfig()
	cfg.CurlMaxTime = 300 * time.Millisecond
	cfg.ReadLimitBytes = 102400
	p := NewNativeProber(cfg)

	res := p.Probe(context.Background(), Request{Kind: KindHTTP, IPv: 4, Domain: "example.com", Port: port, SubstIP: host})
	if res.OK || res.Code != 28 {
		t.Fatalf("expected 16KB stall to fail with timeout code 28, got %+v", res)
	}
}

func TestNativeProberTLSVersions(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS13}
	srv.StartTLS()
	defer srv.Close()

	// Self-signed httptest cert will produce x509 error (code 35) confirming TLS handshake ran
	host, portStr, _ := net.SplitHostPort(srv.Listener.Addr().String())
	port, _ := strconv.Atoi(portStr)

	cfg := config.DefaultConfig()
	cfg.CurlMaxTime = 2 * time.Second
	p := NewNativeProber(cfg)

	res := p.Probe(context.Background(), Request{Kind: KindHTTPSTLS13, IPv: 4, Domain: "example.com", Port: port, SubstIP: host})
	if res.Code != 35 {
		t.Fatalf("expected TLS cert verification code 35 against self-signed test server, got %+v", res)
	}
}
