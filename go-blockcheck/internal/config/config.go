package config

import (
	"bufio"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const (
	DesyncMark     uint32 = 0x10000000
	WorkerMarkBase uint32 = 0x20000000
	WorkerMarkMask uint32 = 0x2000FFFF
)

// ScanLevel controls how aggressively blockcheck2 prunes strategy variations.
type ScanLevel string

const (
	ScanVeryQuick ScanLevel = "veryquick"
	ScanQuick     ScanLevel = "quick"
	ScanStandard  ScanLevel = "standard"
	ScanForce     ScanLevel = "force"
)

// Config holds all runtime settings, mirroring blockcheck2.sh env vars plus CLI flags.
type Config struct {
	ZapretBase      string
	ZapretRW        string
	ZapretConfig    string
	Blockcheck2Dir  string
	NFQWS2          string
	Curl            string
	ExtraLua        string
	WSUID           string
	WSGID           string
	FWType          string
	BaseQNum        int

	TestSuite       string // standard, custom, extended
	Domains         []string
	IPVs            []int // [4], [6], or [4, 6]
	EnableHTTP      bool
	EnableHTTPSTLS12 bool
	EnableHTTPSTLS13 bool
	EnableHTTP3     bool
	ScanLevel       ScanLevel
	Repeats         int
	ParallelRepeats bool
	Workers         int
	Batch           bool
	Plain           bool
	ForceTUI        bool
	UseCurl         bool
	Simulate        bool
	SimSuccessRate  int

	SkipDNSCheck    bool
	SkipIPBlock     bool
	SkipPKTWS       bool
	SecureDNS       bool
	DOHServer       string
	DOHServers      []string
	DNSCheckDNS     []string
	DNSCheckDom     []string
	UnblockedDom    string

	HTTPPort        int
	HTTPSPort       int
	QUICPort        int
	UserAgent       string
	CurlMaxTime     time.Duration
	CurlMaxTimeQUIC time.Duration
	CurlMaxTimeDOH  time.Duration
	CurlPad         int
	PadMaxHeader    int
	CurlHTTPSGet    bool
	ReadLimitBytes  int64
	CurlVerbose     bool
	CurlCmd         bool
	CurlOpt         []string
	Pace            time.Duration

	// Strategy tuning variables (blockcheck2.d/standard/def.inc & env)
	Foolings46TCP    []string
	Foolings6TCP     []string
	FoolingsUDP      []string
	Foolings6UDP     []string
	FakeRepeats      int
	MinTTL           int
	MaxTTL           int
	MinAutoTTLDelta  int
	MaxAutoTTLDelta  int
	Multidisorder    string
	FakeHTTP         string
	FakeHTTPS        string
	FakeQUIC         string
	SeqovlPatHTTP    string
	SeqovlPatHTTPS   string
	FakedPatHTTP     string
	FakedPatHTTPS    string
	Hostfake         string

	// Custom list file overrides
	ListHTTP       string
	ListHTTPSTLS12 string
	ListHTTPSTLS13 string
	ListQUIC       string

	// Extra args prepended/appended to every nfqws2 invocation
	ExtraPre  []string
	ExtraPost []string

	// NOTEST_* skip toggles
	NoTest map[string]bool

	// Tracks which interactive parameters were explicitly supplied via env/CLI
	Explicit map[string]bool
}

// DefaultConfig loads defaults, then overlays config file and environment variables.
func DefaultConfig() *Config {
	base := detectZapretBase()
	rw := envOr("ZAPRET_RW", base)
	cfgPath := envOr("ZAPRET_CONFIG", filepath.Join(rw, "config"))
	fileEnv := parseSimpleEnvFile(cfgPath)

	get := func(key, def string) string {
		if v, ok := os.LookupEnv(key); ok {
			return v
		}
		if v, ok := fileEnv[key]; ok {
			return v
		}
		return def
	}
	getBool := func(key string, def bool) bool {
		v := strings.TrimSpace(get(key, ""))
		if v == "" {
			return def
		}
		return v == "1" || strings.EqualFold(v, "true") || strings.EqualFold(v, "yes")
	}
	getInt := func(key string, def int) int {
		v := strings.TrimSpace(get(key, ""))
		if v == "" {
			return def
		}
		n, err := strconv.Atoi(v)
		if err != nil {
			return def
		}
		return n
	}

	pid := os.Getpid()
	defaultQnum := (pid % 64536) + 1000
	if defaultQnum > 65000 {
		defaultQnum = 1000 + (pid % 60000)
	}

	explicit := make(map[string]bool)
	for _, k := range []string{
		"TEST", "DOMAINS", "IPVS", "ENABLE_HTTP", "ENABLE_HTTPS_TLS12",
		"ENABLE_HTTPS_TLS13", "ENABLE_HTTP3", "REPEATS", "PARALLEL",
		"SCANLEVEL", "WORKERS",
	} {
		if v, ok := os.LookupEnv(k); ok && v != "" {
			explicit[k] = true
		}
	}

	curlMaxSec := getInt("CURL_MAX_TIME", 2)
	curlMaxQuicSec := getInt("CURL_MAX_TIME_QUIC", curlMaxSec)
	curlMaxDohSec := getInt("CURL_MAX_TIME_DOH", 2)

	domainsStr := get("DOMAINS", get("DOMAINS_DEFAULT", "rutracker.org"))
	ipvsStr := get("IPVS", "4")

	c := &Config{
		ZapretBase:       base,
		ZapretRW:         rw,
		ZapretConfig:     cfgPath,
		Blockcheck2Dir:   filepath.Join(base, "blockcheck2.d"),
		NFQWS2:           get("NFQWS2", filepath.Join(base, "nfq2", "nfqws2")),
		Curl:             get("CURL", "curl"),
		ExtraLua:         get("EXTRA_LUA", ""),
		WSUID:            get("WS_UID", "1"),
		WSGID:            get("WS_GID", "3003"),
		FWType:           get("FWTYPE", ""),
		BaseQNum:         getInt("QNUM", defaultQnum),
		TestSuite:        get("TEST", get("TEST_DEFAULT", "standard")),
		Domains:          strings.Fields(domainsStr),
		IPVs:             ParseIPVs(ipvsStr),
		EnableHTTP:       getBool("ENABLE_HTTP", true),
		EnableHTTPSTLS12: getBool("ENABLE_HTTPS_TLS12", true),
		EnableHTTPSTLS13: getBool("ENABLE_HTTPS_TLS13", false),
		EnableHTTP3:      getBool("ENABLE_HTTP3", false),
		ScanLevel:        ScanLevel(get("SCANLEVEL", string(ScanStandard))),
		Repeats:          max(1, getInt("REPEATS", 1)),
		ParallelRepeats:  getBool("PARALLEL", false),
		Workers:          max(1, getInt("WORKERS", 4)),
		Batch:            getBool("BATCH", false),
		Plain:            getBool("PLAIN", false),
		UseCurl:          getBool("USE_CURL", false),
		Simulate:         getBool("SIMULATE", false),
		SimSuccessRate:   getInt("SIM_SUCCESS_RATE", 10),
		SkipDNSCheck:     getBool("SKIP_DNSCHECK", false),
		SkipIPBlock:      getBool("SKIP_IPBLOCK", false),
		SkipPKTWS:        getBool("SKIP_PKTWS", false),
		SecureDNS:        getBool("SECURE_DNS", false),
		DOHServer:        get("DOH_SERVER", ""),
		DOHServers: strings.Fields(get("DOH_SERVERS",
			"https://cloudflare-dns.com/dns-query https://dns.google/dns-query https://dns.quad9.net/dns-query https://dns.adguard.com/dns-query https://common.dot.dns.yandex.net/dns-query")),
		DNSCheckDNS:  strings.Fields(get("DNSCHECK_DNS", "8.8.8.8 1.1.1.1 77.88.8.1")),
		DNSCheckDom:  strings.Fields(get("DNSCHECK_DOM", "pornhub.com ej.ru rutracker.org www.torproject.org bbc.com")),
		UnblockedDom: get("UNBLOCKED_DOM", "iana.org"),

		HTTPPort:        getInt("HTTP_PORT", 80),
		HTTPSPort:       getInt("HTTPS_PORT", 443),
		QUICPort:        getInt("QUIC_PORT", 443),
		UserAgent:       get("USER_AGENT", "Mozilla"),
		CurlMaxTime:     time.Duration(curlMaxSec) * time.Second,
		CurlMaxTimeQUIC: time.Duration(curlMaxQuicSec) * time.Second,
		CurlMaxTimeDOH:  time.Duration(curlMaxDohSec) * time.Second,
		CurlPad:         getInt("CURL_PAD", 0),
		PadMaxHeader:    getInt("PAD_MAX_HEADER", 4000),
		CurlHTTPSGet:    getBool("CURL_HTTPS_GET", true),
		ReadLimitBytes:  int64(getInt("READ_BYTES", 102400)),
		CurlVerbose:     getBool("CURL_VERBOSE", false),
		CurlCmd:         getBool("CURL_CMD", false),
		CurlOpt:         strings.Fields(get("CURL_OPT", "")),
		Pace:            time.Duration(getInt("PACE", 0)) * time.Millisecond,

		Foolings46TCP: strings.Fields(get("FOOLINGS46_TCP",
			"tcp_md5 badsum tcp_seq=-3000 tcp_seq=1000000 tcp_ack=-66000:tcp_ts_up tcp_ts=-1000 tcp_flags_unset=ACK tcp_flags_set=SYN")),
		Foolings6TCP: strings.Fields(get("FOOLINGS6_TCP",
			"ip6_hopbyhop ip6_hopbyhop:ip6_hopbyhop2 ip6_destopt ip6_routing ip6_ah")),
		FoolingsUDP:     strings.Fields(get("FOOLINGS_UDP", "badsum")),
		FakeRepeats:     max(1, getInt("FAKE_REPEATS", 1)),
		MinTTL:          getInt("MIN_TTL", 1),
		MaxTTL:          getInt("MAX_TTL", 12),
		MinAutoTTLDelta: getInt("MIN_AUTOTTL_DELTA", 1),
		MaxAutoTTLDelta: getInt("MAX_AUTOTTL_DELTA", 5),
		Multidisorder:   get("MULTIDISORDER", "multidisorder"),
		FakeHTTP:        get("FAKE_HTTP", ""),
		FakeHTTPS:       get("FAKE_HTTPS", ""),
		FakeQUIC:        get("FAKE_QUIC", ""),
		SeqovlPatHTTP:   get("SEQOVL_PATTERN_HTTP", ""),
		SeqovlPatHTTPS:  get("SEQOVL_PATTERN_HTTPS", ""),
		FakedPatHTTP:    get("FAKED_PATTERN_HTTP", ""),
		FakedPatHTTPS:   get("FAKED_PATTERN_HTTPS", ""),
		Hostfake:        get("HOSTFAKE", ""),

		ListHTTP:       get("LIST_HTTP", ""),
		ListHTTPSTLS12: get("LIST_HTTPS_TLS12", ""),
		ListHTTPSTLS13: get("LIST_HTTPS_TLS13", ""),
		ListQUIC:       get("LIST_QUIC", ""),

		NoTest:   make(map[string]bool),
		Explicit: explicit,
	}

	c.Foolings6UDP = strings.Fields(get("FOOLINGS6_UDP", strings.Join(c.Foolings6TCP, " ")))

	// Collect PKTWS_EXTRA_PRE / PKTWS_EXTRA_PRE_1..9 and POST
	if pre := strings.TrimSpace(get("PKTWS_EXTRA_PRE", "")); pre != "" {
		c.ExtraPre = append(c.ExtraPre, strings.Fields(pre)...)
	}
	for i := 1; i <= 9; i++ {
		if v := get("PKTWS_EXTRA_PRE_"+strconv.Itoa(i), ""); v != "" {
			c.ExtraPre = append(c.ExtraPre, v)
		}
	}
	if post := strings.TrimSpace(get("PKTWS_EXTRA_POST", "")); post != "" {
		c.ExtraPost = append(c.ExtraPost, strings.Fields(post)...)
	}
	for i := 1; i <= 9; i++ {
		if v := get("PKTWS_EXTRA_POST_"+strconv.Itoa(i), ""); v != "" {
			c.ExtraPost = append(c.ExtraPost, v)
		}
	}

	// Collect NOTEST_* flags
	notestKeys := []string{
		"NOTEST_BASIC_HTTP", "NOTEST_MISC_HTTP", "NOTEST_MISC_HTTPS",
		"NOTEST_OOB_HTTP", "NOTEST_OOB_HTTPS",
		"NOTEST_MULTI_HTTP", "NOTEST_MULTI_HTTPS",
		"NOTEST_SEQOVL_HTTP", "NOTEST_SEQOVL_HTTPS",
		"NOTEST_SYNDATA_HTTP", "NOTEST_SYNDATA_HTTPS",
		"NOTEST_FAKE_HTTP", "NOTEST_FAKE_HTTPS",
		"NOTEST_FAKED_HTTP", "NOTEST_FAKED_HTTPS",
		"NOTEST_HOSTFAKE_HTTP", "NOTEST_HOSTFAKE_HTTPS",
		"NOTEST_FAKE_MULTI_HTTP", "NOTEST_FAKE_MULTI_HTTPS",
		"NOTEST_FAKE_FAKED_HTTP", "NOTEST_FAKE_FAKED_HTTPS",
		"NOTEST_FAKE_HOSTFAKE_HTTP", "NOTEST_FAKE_HOSTFAKE_HTTPS",
		"NOTEST_QUIC",
	}
	for _, k := range notestKeys {
		if getBool(k, false) {
			c.NoTest[k] = true
		}
	}

	return c
}

// ParseIPVs parses "4", "6", "46", or "4 6" into a slice of IP versions.
func ParseIPVs(s string) []int {
	s = strings.TrimSpace(s)
	switch s {
	case "4":
		return []int{4}
	case "6":
		return []int{6}
	case "46", "4 6", "6 4", "4,6", "6,4":
		return []int{4, 6}
	default:
		return []int{4}
	}
}

// FoolingsTCP returns TCP fooling list for the given IP version.
func (c *Config) FoolingsTCP(ipv int) []string {
	out := make([]string, 0, len(c.Foolings46TCP)+len(c.Foolings6TCP))
	out = append(out, c.Foolings46TCP...)
	if ipv == 6 {
		out = append(out, c.Foolings6TCP...)
	}
	return out
}

// FoolingsUDPFor returns UDP fooling list for the given IP version.
func (c *Config) FoolingsUDPFor(ipv int) []string {
	out := make([]string, 0, len(c.FoolingsUDP)+len(c.Foolings6UDP))
	out = append(out, c.FoolingsUDP...)
	if ipv == 6 {
		out = append(out, c.Foolings6UDP...)
	}
	return out
}

// TTLRange returns MIN_TTL..MAX_TTL, or empty if MAX_TTL == 0.
func (c *Config) TTLRange() []int {
	if c.MaxTTL <= 0 || c.MinTTL > c.MaxTTL {
		return nil
	}
	res := make([]int, 0, c.MaxTTL-c.MinTTL+1)
	for i := c.MinTTL; i <= c.MaxTTL; i++ {
		res = append(res, i)
	}
	return res
}

// AutoTTLRange returns MIN_AUTOTTL_DELTA..MAX_AUTOTTL_DELTA, or empty if MAX_AUTOTTL_DELTA == 0.
func (c *Config) AutoTTLRange() []int {
	if c.MaxAutoTTLDelta <= 0 || c.MinAutoTTLDelta > c.MaxAutoTTLDelta {
		return nil
	}
	res := make([]int, 0, c.MaxAutoTTLDelta-c.MinAutoTTLDelta+1)
	for i := c.MinAutoTTLDelta; i <= c.MaxAutoTTLDelta; i++ {
		res = append(res, i)
	}
	return res
}

func envOr(k, def string) string {
	if v, ok := os.LookupEnv(k); ok && v != "" {
		return v
	}
	return def
}

func detectZapretBase() string {
	if v := os.Getenv("ZAPRET_BASE"); v != "" {
		return v
	}
	// Try executable directory and its parent(s) looking for lua/zapret-lib.lua
	candidates := []string{}
	if exe, err := os.Executable(); err == nil {
		dir := filepath.Dir(exe)
		candidates = append(candidates, dir, filepath.Dir(dir), filepath.Dir(filepath.Dir(dir)))
	}
	if cwd, err := os.Getwd(); err == nil {
		candidates = append(candidates, cwd, filepath.Dir(cwd))
	}
	for _, d := range candidates {
		if _, err := os.Stat(filepath.Join(d, "lua", "zapret-lib.lua")); err == nil {
			return d
		}
	}
	if cwd, err := os.Getwd(); err == nil {
		return cwd
	}
	return "."
}

func parseSimpleEnvFile(path string) map[string]string {
	m := make(map[string]string)
	f, err := os.Open(path)
	if err != nil {
		return m
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.TrimPrefix(line, "export ")
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		if len(v) >= 2 && ((v[0] == '"' && v[len(v)-1] == '"') || (v[0] == '\'' && v[len(v)-1] == '\'')) {
			v = v[1 : len(v)-1]
		}
		m[k] = v
	}
	return m
}
