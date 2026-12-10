package dns

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestStripURI(t *testing.T) {
	h, p := StripURI("rutracker.org/forum/index.php")
	if h != "rutracker.org" || p != "/forum/index.php" {
		t.Fatalf("got host=%q path=%q", h, p)
	}
	h, p = StripURI("example.com")
	if h != "example.com" || p != "" {
		t.Fatalf("got host=%q path=%q", h, p)
	}
}

func TestBuildQueryAndParseResponse(t *testing.T) {
	q, err := BuildQuery("example.com", typeA)
	if err != nil {
		t.Fatalf("BuildQuery: %v", err)
	}
	// Construct a response echoing question + 1 compressed A answer (93.184.216.34)
	resp := append([]byte(nil), q...)
	binary.BigEndian.PutUint16(resp[2:4], 0x8180) // QR=1, RD=1, RA=1
	binary.BigEndian.PutUint16(resp[6:8], 1)      // ANCOUNT=1
	// Pointer to offset 12 (0xC00C), TYPE=A, CLASS=IN, TTL=60, RDLEN=4, RDATA=93.184.216.34
	resp = append(resp, 0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 93, 184, 216, 34)

	ips, err := ParseResponse(resp, typeA)
	if err != nil {
		t.Fatalf("ParseResponse: %v", err)
	}
	if len(ips) != 1 || ips[0] != "93.184.216.34" {
		t.Fatalf("unexpected ips: %v", ips)
	}
}

func TestResolveDoH(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Content-Type") != "application/dns-message" {
			w.WriteHeader(http.StatusUnsupportedMediaType)
			return
		}
		q, _ := io.ReadAll(r.Body)
		resp := append([]byte(nil), q...)
		binary.BigEndian.PutUint16(resp[2:4], 0x8180)
		binary.BigEndian.PutUint16(resp[6:8], 1)
		ip6 := net.ParseIP("2001:db8::1").To16()
		resp = append(resp, 0xC0, 0x0C, 0, 28, 0, 1, 0, 0, 0, 60, 0, 16)
		resp = append(resp, ip6...)
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(resp)
	}))
	defer srv.Close()

	res := NewResolver(true, srv.URL, []string{srv.URL}, 2*time.Second)
	ips, err := res.ResolveAll(context.Background(), 6, "example.com")
	if err != nil {
		t.Fatalf("ResolveAll DoH: %v", err)
	}
	if len(ips) != 1 || ips[0] != "2001:db8::1" {
		t.Fatalf("unexpected DoH ips: %v", ips)
	}
}
