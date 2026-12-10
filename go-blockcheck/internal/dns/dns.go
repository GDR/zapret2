package dns

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	typeA    uint16 = 1
	typeAAAA uint16 = 28
	classIN  uint16 = 1
)

// Resolver caches DNS lookups and supports both system DNS and DoH (RFC 8484).
type Resolver struct {
	mu         sync.RWMutex
	cache      map[string][]string // key: "<ipv>:<host>"
	SecureDNS  bool
	DOHServer  string
	DOHServers []string
	DOHTimeout time.Duration
	HTTPClient *http.Client
}

func NewResolver(secureDNS bool, dohServer string, dohServers []string, dohTimeout time.Duration) *Resolver {
	if dohTimeout <= 0 {
		dohTimeout = 2 * time.Second
	}
	return &Resolver{
		cache:      make(map[string][]string),
		SecureDNS:  secureDNS,
		DOHServer:  dohServer,
		DOHServers: dohServers,
		DOHTimeout: dohTimeout,
		HTTPClient: &http.Client{Timeout: dohTimeout},
	}
}

// StripURI returns the hostname portion of a "host/path" domain string.
func StripURI(domain string) (host, path string) {
	if i := strings.IndexByte(domain, '/'); i >= 0 {
		return domain[:i], domain[i:]
	}
	return domain, ""
}

// ResolveAll returns all cached (or freshly resolved) IPs for host and IP version (4 or 6).
func (r *Resolver) ResolveAll(ctx context.Context, ipv int, domain string) ([]string, error) {
	host, _ := StripURI(domain)
	// Literal IP shortcut
	if ip := net.ParseIP(strings.Trim(host, "[]")); ip != nil {
		if (ipv == 4 && ip.To4() != nil) || (ipv == 6 && ip.To4() == nil) {
			return []string{ip.String()}, nil
		}
		return nil, fmt.Errorf("literal IP %s does not match ipv%d", host, ipv)
	}

	key := fmt.Sprintf("%d:%s", ipv, strings.ToLower(host))
	r.mu.RLock()
	if ips, ok := r.cache[key]; ok && len(ips) > 0 {
		out := make([]string, len(ips))
		copy(out, ips)
		r.mu.RUnlock()
		return out, nil
	}
	r.mu.RUnlock()

	var (
		ips []string
		err error
	)
	if r.SecureDNS {
		if r.DOHServer == "" {
			return nil, errors.New("secure DNS enabled but no DoH server configured")
		}
		ips, err = r.ResolveDoH(ctx, ipv, host, r.DOHServer)
	} else {
		ips, err = ResolveSystem(ctx, ipv, host)
	}
	if err != nil {
		return nil, err
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("no ipv%d records for %s", ipv, host)
	}

	r.mu.Lock()
	r.cache[key] = ips
	r.mu.Unlock()

	out := make([]string, len(ips))
	copy(out, ips)
	return out, nil
}

// ResolveOne returns a random resolved IP for host (matching blockcheck2.sh mdig_resolve).
func (r *Resolver) ResolveOne(ctx context.Context, ipv int, domain string) (string, error) {
	ips, err := r.ResolveAll(ctx, ipv, domain)
	if err != nil {
		return "", err
	}
	return ips[rand.IntN(len(ips))], nil
}

// ResolveSystem resolves A or AAAA records using the OS resolver.
func ResolveSystem(ctx context.Context, ipv int, host string) ([]string, error) {
	network := "ip4"
	if ipv == 6 {
		network = "ip6"
	}
	addrs, err := net.DefaultResolver.LookupIP(ctx, network, host)
	if err != nil {
		return nil, err
	}
	seen := make(map[string]bool, len(addrs))
	var out []string
	for _, a := range addrs {
		if ipv == 4 && a.To4() == nil {
			continue
		}
		if ipv == 6 && a.To4() != nil {
			continue
		}
		s := a.String()
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out, nil
}

// ResolveServer queries a specific UDP DNS server (e.g. "8.8.8.8") for A/AAAA records.
func ResolveServer(ctx context.Context, ipv int, host, server string) ([]string, error) {
	qtype := typeA
	if ipv == 6 {
		qtype = typeAAAA
	}
	query, err := BuildQuery(host, qtype)
	if err != nil {
		return nil, err
	}
	addr := server
	if _, _, err := net.SplitHostPort(addr); err != nil {
		addr = net.JoinHostPort(server, "53")
	}

	dialer := &net.Dialer{Timeout: 2 * time.Second}
	conn, err := dialer.DialContext(ctx, "udp", addr)
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	} else {
		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	}

	if _, err := conn.Write(query); err != nil {
		return nil, err
	}
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, err
	}
	return ParseResponse(buf[:n], qtype)
}

// ResolveDoH performs an RFC 8484 POST application/dns-message lookup.
func (r *Resolver) ResolveDoH(ctx context.Context, ipv int, host, serverURL string) ([]string, error) {
	qtype := typeA
	if ipv == 6 {
		qtype = typeAAAA
	}
	query, err := BuildQuery(host, qtype)
	if err != nil {
		return nil, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, serverURL, bytes.NewReader(query))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")

	resp, err := r.HTTPClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("DoH HTTP status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 65536))
	if err != nil {
		return nil, err
	}
	return ParseResponse(body, qtype)
}

// FindWorkingDoH probes DOHServers until one resolves iana.org.
func (r *Resolver) FindWorkingDoH(ctx context.Context, logf func(string)) (string, error) {
	if r.DOHServer != "" {
		return r.DOHServer, nil
	}
	for _, s := range r.DOHServers {
		ips, err := r.ResolveDoH(ctx, 4, "iana.org", s)
		if err == nil && len(ips) > 0 {
			if logf != nil {
				logf(fmt.Sprintf("%s : OK", s))
			}
			r.DOHServer = s
			return s, nil
		}
		if logf != nil {
			logf(fmt.Sprintf("%s : FAIL", s))
		}
	}
	return "", errors.New("all DoH servers failed")
}

// CheckResult describes the outcome of the DNS spoofing/hijack check.
type CheckResult struct {
	Working      bool
	Spoofed      bool
	PublicDNS    string
	Messages     []string
}

// CheckSpoofing mirrors blockcheck2.sh check_dns_(): compares system resolver
// against a working public DNS and verifies IP uniqueness across checkDomains.
func CheckSpoofing(ctx context.Context, publicServers, checkDomains []string) CheckResult {
	res := CheckResult{}

	// 1. Verify system DNS works
	if ips, err := ResolveSystem(ctx, 4, "iana.org"); err != nil || len(ips) == 0 {
		res.Messages = append(res.Messages, "-- DNS is not working. It's either misconfigured or blocked or you don't have inet access.")
		return res
	}
	res.Working = true
	res.Messages = append(res.Messages, "system DNS is working")

	// 2. Find a working public DNS
	var pubDNS string
	for _, s := range publicServers {
		cctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		ips, err := ResolveServer(cctx, 4, "iana.org", s)
		cancel()
		if err == nil && len(ips) > 0 {
			pubDNS = s
			break
		}
	}
	res.PublicDNS = pubDNS

	var allResolved []string
	if pubDNS != "" {
		res.Messages = append(res.Messages, fmt.Sprintf("comparing system resolver to public DNS : %s", pubDNS))
		for _, dom := range checkDomains {
			sysIPs, err1 := ResolveSystem(ctx, 4, dom)
			cctx, cancel := context.WithTimeout(ctx, 2*time.Second)
			pubIPs, err2 := ResolveServer(cctx, 4, dom, pubDNS)
			cancel()
			if err1 != nil || err2 != nil {
				res.Messages = append(res.Messages, fmt.Sprintf("%s : lookup error", dom))
				continue
			}
			pubSet := make(map[string]bool, len(pubIPs))
			for _, ip := range pubIPs {
				pubSet[ip] = true
			}
			mismatch := false
			for _, ip := range sysIPs {
				if !pubSet[ip] {
					mismatch = true
					break
				}
			}
			if mismatch {
				res.Spoofed = true
				res.Messages = append(res.Messages,
					fmt.Sprintf("%s : MISMATCH (system=%v, %s=%v)", dom, sysIPs, pubDNS, pubIPs),
					"-- POSSIBLE DNS HIJACK DETECTED. ZAPRET WILL NOT HELP YOU IN CASE DNS IS SPOOFED !!!",
					"-- DNS CHANGE OR DNSCRYPT MAY BE REQUIRED",
				)
				return res
			}
			res.Messages = append(res.Messages, fmt.Sprintf("%s : OK", dom))
			allResolved = append(allResolved, sysIPs...)
		}
	} else {
		res.Messages = append(res.Messages, "no working public DNS was found. looks like public DNS blocked.")
		for _, dom := range checkDomains {
			if sysIPs, err := ResolveSystem(ctx, 4, dom); err == nil {
				allResolved = append(allResolved, sysIPs...)
			}
		}
	}

	// 3. Check resolved IP uniqueness
	if len(allResolved) == 0 {
		res.Working = false
		res.Messages = append(res.Messages, "-- DNS is not working. It's either misconfigured or blocked or you don't have inet access.")
		return res
	}
	counts := make(map[string]int, len(allResolved))
	var dups []string
	for _, ip := range allResolved {
		counts[ip]++
		if counts[ip] == 2 {
			dups = append(dups, ip)
		}
	}
	if len(dups) > 0 {
		res.Spoofed = true
		res.Messages = append(res.Messages,
			fmt.Sprintf("system dns resolver returned non-unique IPs: %v", dups),
			"-- POSSIBLE DNS HIJACK DETECTED. ZAPRET WILL NOT HELP YOU IN CASE DNS IS SPOOFED !!!",
		)
		return res
	}
	res.Messages = append(res.Messages, "all resolved IPs are unique", "-- DNS looks good")
	return res
}

// BuildQuery constructs a minimal RFC 1035 DNS query message.
func BuildQuery(host string, qtype uint16) ([]byte, error) {
	host = strings.TrimSuffix(strings.TrimSpace(host), ".")
	if host == "" {
		return nil, errors.New("empty hostname")
	}
	var buf bytes.Buffer
	// Header: ID, Flags (RD=1 -> 0x0100), QDCOUNT=1, AN/NS/AR=0
	id := uint16(rand.Uint32())
	_ = binary.Write(&buf, binary.BigEndian, [6]uint16{id, 0x0100, 1, 0, 0, 0})

	for _, label := range strings.Split(host, ".") {
		if len(label) == 0 || len(label) > 63 {
			return nil, fmt.Errorf("invalid DNS label %q", label)
		}
		buf.WriteByte(byte(len(label)))
		buf.WriteString(label)
	}
	buf.WriteByte(0)
	_ = binary.Write(&buf, binary.BigEndian, qtype)
	_ = binary.Write(&buf, binary.BigEndian, classIN)
	return buf.Bytes(), nil
}

// ParseResponse extracts all A (qtype=1) or AAAA (qtype=28) records from a DNS wire message.
func ParseResponse(msg []byte, wantType uint16) ([]string, error) {
	if len(msg) < 12 {
		return nil, errors.New("DNS response too short")
	}
	if rcode := msg[3] & 0x0F; rcode != 0 {
		return nil, fmt.Errorf("DNS error rcode=%d", rcode)
	}
	qdCount := int(binary.BigEndian.Uint16(msg[4:6]))
	anCount := int(binary.BigEndian.Uint16(msg[6:8]))

	off := 12
	for i := 0; i < qdCount; i++ {
		var err error
		off, err = skipName(msg, off)
		if err != nil {
			return nil, err
		}
		if off+4 > len(msg) {
			return nil, errors.New("truncated DNS question")
		}
		off += 4 // QTYPE + QCLASS
	}

	var ips []string
	seen := make(map[string]bool)
	for i := 0; i < anCount; i++ {
		var err error
		off, err = skipName(msg, off)
		if err != nil {
			return nil, err
		}
		if off+10 > len(msg) {
			return nil, errors.New("truncated DNS answer header")
		}
		rtype := binary.BigEndian.Uint16(msg[off : off+2])
		rdlen := int(binary.BigEndian.Uint16(msg[off+8 : off+10]))
		off += 10
		if off+rdlen > len(msg) {
			return nil, errors.New("truncated DNS rdata")
		}
		rdata := msg[off : off+rdlen]
		off += rdlen

		if rtype == wantType {
			if wantType == typeA && len(rdata) == 4 {
				s := net.IP(rdata).String()
				if !seen[s] {
					seen[s] = true
					ips = append(ips, s)
				}
			} else if wantType == typeAAAA && len(rdata) == 16 {
				s := net.IP(rdata).String()
				if !seen[s] {
					seen[s] = true
					ips = append(ips, s)
				}
			}
		}
	}
	return ips, nil
}

func skipName(msg []byte, off int) (int, error) {
	for {
		if off >= len(msg) {
			return 0, errors.New("DNS name out of bounds")
		}
		l := msg[off]
		if l == 0 {
			return off + 1, nil
		}
		// Compression pointer (top two bits set)
		if l&0xC0 == 0xC0 {
			if off+2 > len(msg) {
				return 0, errors.New("truncated DNS pointer")
			}
			return off + 2, nil
		}
		off += 1 + int(l)
	}
}
