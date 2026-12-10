package strategy

import (
	"context"
	"fmt"
	"strings"

	"github.com/bol-van/zapret2/go-blockcheck/internal/config"
	"github.com/bol-van/zapret2/go-blockcheck/internal/probe"
	"github.com/bol-van/zapret2/go-blockcheck/internal/worker"
)

const wssizeArg = "--lua-desync=wssize:wsize=1:scale=6"

var (
	splitsHTTP = []string{"method+2", "midsld", "method+2,midsld"}
	splitsTLS  = []string{
		"2", "1", "sniext+1", "sniext+4", "host+1", "midsld",
		"1,midsld", "1,midsld,1220", "1,sniext+1,host+1,midsld-2,midsld,midsld+2,endhost-1",
	}
	splitsFakedTLS = []string{
		"2", "1", "sniext+1", "sniext+4", "host+1", "midsld",
		"1,midsld", "1,sniext+1,host+1,midsld-2,midsld,midsld+2,endhost-1",
	}
)

// RunStandard executes all 13 blockcheck2.d/standard modules in exact order.
func RunStandard(ctx context.Context, rc *RunContext) {
	switch rc.Target.Kind {
	case probe.KindHTTP:
		rc.RunModule(ctx, "standard/10-http-basic", mod10HTTPBasic)
		rc.RunModule(ctx, "standard/15-misc", mod15Misc)
		rc.RunModule(ctx, "standard/17-oob", mod17OOB)
		rc.RunModule(ctx, "standard/20-multi", mod20Multi)
		rc.RunModule(ctx, "standard/23-seqovl", mod23Seqovl)
		rc.RunModule(ctx, "standard/24-syndata", mod24Syndata)
		rc.RunModule(ctx, "standard/25-fake", mod25Fake)
		rc.RunModule(ctx, "standard/30-faked", mod30Faked)
		rc.RunModule(ctx, "standard/35-hostfake", mod35Hostfake)
		rc.RunModule(ctx, "standard/50-fake-multi", mod50FakeMulti)
		rc.RunModule(ctx, "standard/55-fake-faked", mod55FakeFaked)
		rc.RunModule(ctx, "standard/60-fake-hostfake", mod60FakeHostfake)
	case probe.KindHTTPSTLS12, probe.KindHTTPSTLS13:
		rc.RunModule(ctx, "standard/15-misc", mod15Misc)
		rc.RunModule(ctx, "standard/17-oob", mod17OOB)
		rc.RunModule(ctx, "standard/20-multi", mod20Multi)
		rc.RunModule(ctx, "standard/23-seqovl", mod23Seqovl)
		rc.RunModule(ctx, "standard/24-syndata", mod24Syndata)
		rc.RunModule(ctx, "standard/25-fake", mod25Fake)
		rc.RunModule(ctx, "standard/30-faked", mod30Faked)
		rc.RunModule(ctx, "standard/35-hostfake", mod35Hostfake)
		rc.RunModule(ctx, "standard/50-fake-multi", mod50FakeMulti)
		rc.RunModule(ctx, "standard/55-fake-faked", mod55FakeFaked)
		rc.RunModule(ctx, "standard/60-fake-hostfake", mod60FakeHostfake)
	case probe.KindHTTP3:
		rc.RunModule(ctx, "standard/90-quic", mod90QUIC)
	}
}

func fakeHTTPBlob(cfg *config.Config) (name, blobArg string) {
	if cfg.FakeHTTP != "" {
		return "fake_http", "--blob=fake_http:@" + cfg.FakeHTTP
	}
	return "fake_default_http", ""
}

func fakeHTTPSBlob(cfg *config.Config) (name, blobArg string) {
	if cfg.FakeHTTPS != "" {
		return "fake_tls", "--blob=fake_tls:@" + cfg.FakeHTTPS
	}
	return "fake_default_tls", ""
}

func ackDropArgs(ipv int) []string {
	return []string{"--payload=empty", "--out-range=s1<d1", fmt.Sprintf("--lua-desync=pktmod:ip%s_ttl=1", ipvSuffix(ipv))}
}

func dupSynMD5Args() []string {
	return []string{"--payload=empty", "--out-range=<s1", "--lua-desync=send:tcp_md5"}
}

func appendArgs(base []string, extra ...string) []string {
	out := make([]string, 0, len(base)+len(extra))
	out = append(out, base...)
	for _, e := range extra {
		if e != "" {
			out = append(out, e)
		}
	}
	return out
}

// 10-http-basic.sh
func mod10HTTPBasic(ctx context.Context, rc *RunContext) {
	if rc.Cfg.NoTest["NOTEST_BASIC_HTTP"] {
		rc.Bus.Info("SKIPPED")
		return
	}
	var jobs []worker.Job
	for _, s := range []string{"http_hostcase", "http_hostcase:spell=hoSt", "http_domcase", "http_methodeol", "http_unixeol"} {
		jobs = append(jobs, MakeJob("--payload=http_req", "--lua-desync="+s))
	}
	rc.RunBatch(ctx, jobs, false)
}

// 15-misc.sh
func mod15Misc(ctx context.Context, rc *RunContext) {
	if rc.Target.Kind == probe.KindHTTP {
		if rc.Cfg.NoTest["NOTEST_MISC_HTTP"] {
			rc.Bus.Info("SKIPPED")
			return
		}
		for _, rep := range []int{1, 20, 100, 260} {
			jobs := []worker.Job{
				MakeJob("--payload=http_req", fmt.Sprintf("--lua-desync=tcpseg:pos=0,method+2:ip_id=rnd:repeats=%d", rep)),
				MakeJob("--payload=http_req", fmt.Sprintf("--lua-desync=tcpseg:pos=0,midsld:ip_id=rnd:repeats=%d", rep)),
			}
			res := rc.RunBatch(ctx, jobs, false)
			if res.AnyOK && rc.Cfg.ScanLevel != config.ScanForce {
				break
			}
		}
		return
	}
	if rc.Cfg.NoTest["NOTEST_MISC_HTTPS"] {
		rc.Bus.Info("SKIPPED")
		return
	}
	for _, rep := range []int{1, 20, 100, 260} {
		jobs := []worker.Job{
			MakeJob("--payload=tls_client_hello", fmt.Sprintf("--lua-desync=tcpseg:pos=0,1:ip_id=rnd:repeats=%d", rep)),
			MakeJob("--payload=tls_client_hello", fmt.Sprintf("--lua-desync=tcpseg:pos=0,midsld:ip_id=rnd:repeats=%d", rep)),
		}
		res := rc.RunBatch(ctx, jobs, false)
		if res.AnyOK && rc.Cfg.ScanLevel != config.ScanForce {
			break
		}
	}
}

// 17-oob.sh
func mod17OOB(ctx context.Context, rc *RunContext) {
	if rc.Target.Kind == probe.KindHTTP && rc.Cfg.NoTest["NOTEST_OOB_HTTP"] {
		rc.Bus.Info("SKIPPED")
		return
	}
	if isHTTPS(rc.Target.Kind) && rc.Cfg.NoTest["NOTEST_OOB_HTTPS"] {
		rc.Bus.Info("SKIPPED")
		return
	}
	var jobs []worker.Job
	for _, urp := range []string{"b", "0", "2", "midsld"} {
		jobs = append(jobs, MakeJob("--in-range=-s1", "--lua-desync=oob:urp="+urp))
	}
	rc.RunBatch(ctx, jobs, false)
}

// 20-multi.sh
func mod20Multi(ctx context.Context, rc *RunContext) {
	if rc.Target.Kind == probe.KindHTTP {
		if rc.Cfg.NoTest["NOTEST_MULTI_HTTP"] {
			rc.Bus.Info("SKIPPED")
			return
		}
		runSimpleSplit(ctx, rc, "--payload=http_req", splitsHTTP, "")
		return
	}
	if rc.Cfg.NoTest["NOTEST_MULTI_HTTPS"] {
		rc.Bus.Info("SKIPPED")
		return
	}
	ok := runSimpleSplit(ctx, rc, "--payload=tls_client_hello", splitsTLS, "")
	if rc.Target.Kind == probe.KindHTTPSTLS12 && (!ok || rc.Cfg.ScanLevel == config.ScanForce) {
		msSave, mdSave := rc.State.NeedMultisplit, rc.State.NeedMultidisorder
		runSimpleSplit(ctx, rc, "--payload=tls_client_hello", splitsTLS, wssizeArg)
		rc.State.NeedMultisplit, rc.State.NeedMultidisorder = msSave, mdSave
	}
}

func runSimpleSplit(ctx context.Context, rc *RunContext, payload string, splits []string, pre string) bool {
	okAny := false
	for _, sf := range []string{"multisplit", "multidisorder"} {
		fn := sf
		if fn == "multidisorder" {
			fn = rc.Cfg.Multidisorder
		}
		var jobs []worker.Job
		for _, pos := range splits {
			jobs = append(jobs, MakeJob(pre, payload, fmt.Sprintf("--lua-desync=%s:pos=%s", fn, pos)))
		}
		res := rc.RunBatch(ctx, jobs, false)
		need := !res.AnyOK || rc.Cfg.ScanLevel == config.ScanForce
		if sf == "multisplit" {
			rc.State.NeedMultisplit = need
		} else {
			rc.State.NeedMultidisorder = need
		}
		if res.AnyOK {
			okAny = true
		}
	}
	return okAny
}

// 23-seqovl.sh
func mod23Seqovl(ctx context.Context, rc *RunContext) {
	if rc.Target.Kind == probe.KindHTTP {
		if rc.Cfg.NoTest["NOTEST_SEQOVL_HTTP"] {
			rc.Bus.Info("SKIPPED")
			return
		}
		pat, blobArg := "fake_default_http", ""
		if rc.Cfg.SeqovlPatHTTP != "" {
			pat = "seqovl_pat"
			blobArg = "--blob=" + pat + ":@" + rc.Cfg.SeqovlPatHTTP
		}
		p := "--payload=http_req"
		rc.RunBatch(ctx, []worker.Job{
			MakeJob(p, "--lua-desync=tcpseg:pos=0,-1:seqovl=1", "--lua-desync=drop"),
			MakeJob(blobArg, p, fmt.Sprintf("--lua-desync=tcpseg:pos=0,-1:seqovl=#%s:seqovl_pattern=%s", pat, pat), "--lua-desync=drop"),
		}, false)
		for _, sp := range []string{"method+2", "method+2,midsld"} {
			res := rc.RunBatch(ctx, []worker.Job{
				MakeJob(p, fmt.Sprintf("--lua-desync=multisplit:pos=%s:seqovl=1", sp)),
				MakeJob(blobArg, p, fmt.Sprintf("--lua-desync=multisplit:pos=%s:seqovl=#%s:seqovl_pattern=%s", sp, pat, pat)),
			}, false)
			if res.AnyOK && rc.Cfg.ScanLevel != config.ScanForce {
				break
			}
		}
		var djobs []worker.Job
		for _, pair := range [][2]string{{"method+1", "method+2"}, {"midsld-1", "midsld"}, {"method+1", "method+2,midsld"}} {
			djobs = append(djobs,
				MakeJob(p, fmt.Sprintf("--lua-desync=%s:pos=%s:seqovl=%s", rc.Cfg.Multidisorder, pair[1], pair[0])),
				MakeJob(blobArg, p, fmt.Sprintf("--lua-desync=%s:pos=%s:seqovl=%s:seqovl_pattern=%s", rc.Cfg.Multidisorder, pair[1], pair[0], pat)),
			)
		}
		rc.RunBatch(ctx, djobs, false)
		return
	}

	if rc.Cfg.NoTest["NOTEST_SEQOVL_HTTPS"] {
		rc.Bus.Info("SKIPPED")
		return
	}
	ok := runSeqovlTLS(ctx, rc, "")
	if rc.Target.Kind == probe.KindHTTPSTLS12 && (!ok || rc.Cfg.ScanLevel == config.ScanForce) {
		runSeqovlTLS(ctx, rc, wssizeArg)
	}
}

func runSeqovlTLS(ctx context.Context, rc *RunContext, pre string) bool {
	pat, blobArg := "fake_default_tls", ""
	if rc.Cfg.SeqovlPatHTTPS != "" {
		pat = "seqovl_pat"
		blobArg = "--blob=" + pat + ":@" + rc.Cfg.SeqovlPatHTTPS
	}
	rndMod := fmt.Sprintf("--lua-init=%s=tls_mod(%s,'rnd')", pat, pat)
	padencapMod := fmt.Sprintf("--lua-desync=luaexec:code=desync.patmod=tls_mod(%s,'rnd,dupsid,padencap',desync.reasm_data)", pat)
	p := "--payload=tls_client_hello"

	res1 := rc.RunBatch(ctx, []worker.Job{
		MakeJob(pre, p, "--lua-desync=tcpseg:pos=0,-1:seqovl=1", "--lua-desync=drop"),
		MakeJob(blobArg, rndMod, pre, p, fmt.Sprintf("--lua-desync=tcpseg:pos=0,-1:seqovl=#%s:seqovl_pattern=%s", pat, pat), "--lua-desync=drop"),
		MakeJob(blobArg, pre, p, padencapMod, "--lua-desync=tcpseg:pos=0,-1:seqovl=#patmod:seqovl_pattern=patmod", "--lua-desync=drop"),
	}, false)
	okAny := res1.AnyOK

	for _, sp := range []string{"10", "10,sniext+1", "10,sniext+4", "10,midsld"} {
		res := rc.RunBatch(ctx, []worker.Job{
			MakeJob(pre, p, fmt.Sprintf("--lua-desync=multisplit:pos=%s:seqovl=1", sp)),
			MakeJob(blobArg, rndMod, pre, p, fmt.Sprintf("--lua-desync=multisplit:pos=%s:seqovl=#%s:seqovl_pattern=%s", sp, pat, pat)),
			MakeJob(blobArg, pre, p, padencapMod, fmt.Sprintf("--lua-desync=multisplit:pos=%s:seqovl=#patmod:seqovl_pattern=patmod", sp)),
		}, false)
		if res.AnyOK {
			okAny = true
			if rc.Cfg.ScanLevel != config.ScanForce {
				break
			}
		}
	}

	var djobs []worker.Job
	for _, pair := range [][2]string{{"1", "2"}, {"sniext", "sniext+1"}, {"sniext+3", "sniext+4"}, {"midsld-1", "midsld"}, {"1", "2,midsld"}} {
		djobs = append(djobs,
			MakeJob(pre, p, fmt.Sprintf("--lua-desync=%s:pos=%s:seqovl=%s", rc.Cfg.Multidisorder, pair[1], pair[0])),
			MakeJob(blobArg, rndMod, pre, p, fmt.Sprintf("--lua-desync=%s:pos=%s:seqovl=%s:seqovl_pattern=%s", rc.Cfg.Multidisorder, pair[1], pair[0], pat)),
		)
	}
	if rc.RunBatch(ctx, djobs, false).AnyOK {
		okAny = true
	}
	return okAny
}

// 24-syndata.sh
func mod24Syndata(ctx context.Context, rc *RunContext) {
	if rc.Target.Kind == probe.KindHTTP {
		if rc.Cfg.NoTest["NOTEST_SYNDATA_HTTP"] {
			rc.Bus.Info("SKIPPED")
			return
		}
		var jobs []worker.Job
		for _, sp := range []string{"", "multisplit", rc.Cfg.Multidisorder} {
			var extra []string
			if sp != "" {
				extra = []string{"--payload=http_req", "--lua-desync=" + sp}
			}
			jobs = append(jobs,
				MakeJob(appendArgs([]string{"--lua-desync=syndata"}, extra...)...),
				MakeJob(appendArgs([]string{"--lua-desync=syndata:blob=fake_default_http"}, extra...)...),
			)
		}
		rc.RunBatch(ctx, jobs, false)
		return
	}

	if rc.Cfg.NoTest["NOTEST_SYNDATA_HTTPS"] {
		rc.Bus.Info("SKIPPED")
		return
	}
	ok := runSyndataTLS(ctx, rc, "")
	if rc.Target.Kind == probe.KindHTTPSTLS12 && (!ok || rc.Cfg.ScanLevel == config.ScanForce) {
		runSyndataTLS(ctx, rc, wssizeArg)
	}
}

func runSyndataTLS(ctx context.Context, rc *RunContext, pre string) bool {
	var jobs []worker.Job
	for _, sp := range []string{"", "multisplit", rc.Cfg.Multidisorder} {
		var extra []string
		if sp != "" {
			extra = []string{"--payload=tls_client_hello", "--lua-desync=" + sp}
		}
		for _, syn := range []string{
			"--lua-desync=syndata",
			"--lua-desync=syndata:blob=0x1603",
			"--lua-desync=syndata:blob=fake_default_tls:tls_mod=rnd,dupsid,rndsni",
			"--lua-desync=syndata:blob=fake_default_tls:tls_mod=rnd,dupsid,sni=google.com",
		} {
			jobs = append(jobs, MakeJob(appendArgs([]string{pre, syn}, extra...)...))
		}
	}
	return rc.RunBatch(ctx, jobs, false).AnyOK
}

// 25-fake.sh
func mod25Fake(ctx context.Context, rc *RunContext) {
	if rc.Target.Kind == probe.KindHTTP {
		if rc.Cfg.NoTest["NOTEST_FAKE_HTTP"] {
			rc.Bus.Info("SKIPPED")
			return
		}
		fakeName, blobArg := fakeHTTPBlob(rc.Cfg)
		ipvv := ipvSuffix(rc.Target.IPv)
		rep := rc.Cfg.FakeRepeats
		p := "--payload=http_req"
		ok := false

		for _, ttl := range rc.Cfg.TTLRange() {
			var jobs []worker.Job
			for _, ff := range []string{fakeName, "0x00000000"} {
				jobs = append(jobs,
					MakeJob(blobArg, p, fmt.Sprintf("--lua-desync=fake:blob=%s:ip%s_ttl=%d:repeats=%d", ff, ipvv, ttl, rep)),
					MakeJob(appendArgs([]string{blobArg, p, fmt.Sprintf("--lua-desync=fake:blob=%s:ip%s_ttl=%d:repeats=%d", ff, ipvv, ttl, rep)}, ackDropArgs(rc.Target.IPv)...)...),
				)
			}
			if rc.RunBatch(ctx, jobs, rc.Cfg.ScanLevel == config.ScanVeryQuick).AnyOK {
				ok = true
				break
			}
		}

		var foolJobs []worker.Job
		for _, fool := range rc.Cfg.FoolingsTCP(rc.Target.IPv) {
			for _, ff := range []string{fakeName, "0x00000000"} {
				foolJobs = append(foolJobs, MakeJob(blobArg, p, fmt.Sprintf("--lua-desync=fake:blob=%s:%s:repeats=%d", ff, fool, rep)))
				if strings.Contains(fool, "tcp_md5") {
					foolJobs = append(foolJobs, MakeJob(appendArgs([]string{blobArg, p, fmt.Sprintf("--lua-desync=fake:blob=%s:%s:repeats=%d", ff, fool, rep)}, dupSynMD5Args()...)...))
				}
			}
		}
		if rc.RunBatch(ctx, foolJobs, rc.Cfg.ScanLevel == config.ScanVeryQuick).AnyOK {
			ok = true
		}

		for _, attl := range rc.Cfg.AutoTTLRange() {
			var jobs []worker.Job
			for _, ff := range []string{fakeName, "0x00000000"} {
				jobs = append(jobs,
					MakeJob(blobArg, p, fmt.Sprintf("--lua-desync=fake:blob=%s:ip%s_autottl=-%d,3-20:repeats=%d", ff, ipvv, attl, rep)),
					MakeJob(appendArgs([]string{blobArg, p, fmt.Sprintf("--lua-desync=fake:blob=%s:ip%s_autottl=-%d,3-20:repeats=%d", ff, ipvv, attl, rep)}, ackDropArgs(rc.Target.IPv)...)...),
				)
			}
			if rc.RunBatch(ctx, jobs, rc.Cfg.ScanLevel == config.ScanVeryQuick).AnyOK {
				ok = true
				if rc.Cfg.ScanLevel == config.ScanVeryQuick {
					break
				}
			}
		}

		rc.State.NeedFake = !ok && rc.Cfg.ScanLevel != config.ScanForce
		return
	}

	if rc.Cfg.NoTest["NOTEST_FAKE_HTTPS"] {
		rc.Bus.Info("SKIPPED")
		return
	}
	ok := runFakeHTTPS(ctx, rc, "", "")
	if rc.Target.Kind == probe.KindHTTPSTLS12 && (!ok || rc.Cfg.ScanLevel == config.ScanForce) {
		nfSave := rc.State.NeedFake
		runFakeHTTPS(ctx, rc, wssizeArg, "")
		rc.State.NeedFake = nfSave
	}
}

func buildFakeHTTPSVary(cfg *config.Config, fooling, pre string, extraSuffix []string, post []string) []worker.Job {
	fakeName, blobArg := fakeHTTPSBlob(cfg)
	rep := cfg.FakeRepeats
	p := "--payload=tls_client_hello"

	makeVariants := func(tail []string) []worker.Job {
		var jobs []worker.Job
		add := func(b string, mid ...string) {
			args := appendArgs([]string{b, pre, p}, mid...)
			args = append(args, extraSuffix...)
			args = append(args, tail...)
			jobs = append(jobs, MakeJob(args...))
		}
		add(blobArg, fmt.Sprintf("--lua-desync=fake:blob=%s:%s:repeats=%d", fakeName, fooling, rep))
		add("", fmt.Sprintf("--lua-desync=fake:blob=0x00000000:%s:repeats=%d", fooling, rep))
		add(blobArg,
			fmt.Sprintf("--lua-desync=fake:blob=0x00000000:%s:repeats=%d", fooling, rep),
			fmt.Sprintf("--lua-desync=fake:blob=%s:%s:tls_mod=rnd,dupsid:repeats=%d", fakeName, fooling, rep),
		)
		add(blobArg, fmt.Sprintf("--lua-desync=multisplit:blob=%s:%s:pos=2:nodrop:repeats=%d", fakeName, fooling, rep))
		add(blobArg, fmt.Sprintf("--lua-desync=fake:blob=%s:%s:tls_mod=rnd,dupsid,padencap:repeats=%d", fakeName, fooling, rep))
		return jobs
	}

	jobs := makeVariants(post)
	if strings.Contains(fooling, "tcp_md5") {
		jobs = append(jobs, makeVariants(appendArgs(post, dupSynMD5Args()...))...)
	}
	return jobs
}

func runFakeHTTPS(ctx context.Context, rc *RunContext, pre, extraDesync string) bool {
	ipvv := ipvSuffix(rc.Target.IPv)
	var extra []string
	if extraDesync != "" {
		extra = []string{extraDesync}
	}
	ok := false
	vq := rc.Cfg.ScanLevel == config.ScanVeryQuick

	for _, ttl := range rc.Cfg.TTLRange() {
		fool := fmt.Sprintf("ip%s_ttl=%d", ipvv, ttl)
		jobs := buildFakeHTTPSVary(rc.Cfg, fool, pre, extra, nil)
		jobs = append(jobs, buildFakeHTTPSVary(rc.Cfg, fool, pre, extra, ackDropArgs(rc.Target.IPv))...)
		if rc.RunBatch(ctx, jobs, vq).AnyOK {
			ok = true
			break
		}
	}

	var foolJobs []worker.Job
	for _, fool := range rc.Cfg.FoolingsTCP(rc.Target.IPv) {
		foolJobs = append(foolJobs, buildFakeHTTPSVary(rc.Cfg, fool, pre, extra, nil)...)
	}
	if rc.RunBatch(ctx, foolJobs, vq).AnyOK {
		ok = true
	}

	for _, attl := range rc.Cfg.AutoTTLRange() {
		fool := fmt.Sprintf("ip%s_autottl=-%d,3-20", ipvv, attl)
		jobs := buildFakeHTTPSVary(rc.Cfg, fool, pre, extra, nil)
		jobs = append(jobs, buildFakeHTTPSVary(rc.Cfg, fool, pre, extra, ackDropArgs(rc.Target.IPv))...)
		if rc.RunBatch(ctx, jobs, vq).AnyOK {
			ok = true
			if vq {
				break
			}
		}
	}

	if extraDesync == "" {
		rc.State.NeedFake = !ok && rc.Cfg.ScanLevel != config.ScanForce
	}
	return ok
}

// 30-faked.sh
func mod30Faked(ctx context.Context, rc *RunContext) {
	if rc.Target.Kind == probe.KindHTTP {
		if rc.Cfg.NoTest["NOTEST_FAKED_HTTP"] {
			rc.Bus.Info("SKIPPED")
			return
		}
		runFaked(ctx, rc, "http_req", splitsHTTP, rc.Cfg.FakedPatHTTP, "")
		return
	}
	if rc.Cfg.NoTest["NOTEST_FAKED_HTTPS"] {
		rc.Bus.Info("SKIPPED")
		return
	}
	ok := runFaked(ctx, rc, "tls_client_hello", splitsFakedTLS, rc.Cfg.FakedPatHTTPS, "")
	if rc.Target.Kind == probe.KindHTTPSTLS12 && (!ok || rc.Cfg.ScanLevel == config.ScanForce) {
		fsSave, fdSave := rc.State.NeedFakedsplit, rc.State.NeedFakeddisorder
		runFaked(ctx, rc, "tls_client_hello", splitsFakedTLS, rc.Cfg.FakedPatHTTPS, wssizeArg)
		rc.State.NeedFakedsplit, rc.State.NeedFakeddisorder = fsSave, fdSave
	}
}

func runFaked(ctx context.Context, rc *RunContext, payloadType string, splits []string, pattern, pre string) bool {
	var splitfs []string
	if rc.State.NeedMultisplit || rc.Cfg.ScanLevel == config.ScanForce {
		splitfs = append(splitfs, "fakedsplit")
	}
	if rc.State.NeedMultidisorder || rc.Cfg.ScanLevel == config.ScanForce {
		splitfs = append(splitfs, "fakeddisorder")
	}

	blobArg, patOpt := "", ""
	if pattern != "" {
		blobArg = "--blob=faked_pat:@" + pattern
		patOpt = "pattern=faked_pat:"
	}
	ipvv := ipvSuffix(rc.Target.IPv)
	rep := rc.Cfg.FakeRepeats
	p := "--payload=" + payloadType
	vq := rc.Cfg.ScanLevel == config.ScanVeryQuick
	okAny := false

	for _, sf := range splitfs {
		ok := false
		for _, ttl := range rc.Cfg.TTLRange() {
			var jobs []worker.Job
			for _, sp := range splits {
				d := fmt.Sprintf("--lua-desync=%s:%spos=%s:ip%s_ttl=%d:repeats=%d", sf, patOpt, sp, ipvv, ttl, rep)
				jobs = append(jobs,
					MakeJob(blobArg, pre, p, d),
					MakeJob(appendArgs([]string{blobArg, pre, p, d}, ackDropArgs(rc.Target.IPv)...)...),
				)
			}
			if rc.RunBatch(ctx, jobs, vq).AnyOK {
				ok = true
				break
			}
		}

		var foolJobs []worker.Job
		for _, fool := range rc.Cfg.FoolingsTCP(rc.Target.IPv) {
			for _, sp := range splits {
				foolJobs = append(foolJobs, MakeJob(blobArg, pre, p, fmt.Sprintf("--lua-desync=%s:%spos=%s:%s", sf, patOpt, sp, fool)))
				if strings.Contains(fool, "tcp_md5") {
					foolJobs = append(foolJobs, MakeJob(appendArgs([]string{blobArg, pre, p, fmt.Sprintf("--lua-desync=%s:%spos=%s:%s:repeats=%d", sf, patOpt, sp, fool, rep)}, dupSynMD5Args()...)...))
				}
			}
		}
		if rc.RunBatch(ctx, foolJobs, vq).AnyOK {
			ok = true
		}

		for _, attl := range rc.Cfg.AutoTTLRange() {
			var jobs []worker.Job
			for _, sp := range splits {
				d := fmt.Sprintf("--lua-desync=%s:%spos=%s:ip%s_autottl=-%d,3-20:repeats=%d", sf, patOpt, sp, ipvv, attl, rep)
				jobs = append(jobs,
					MakeJob(blobArg, pre, p, d),
					MakeJob(appendArgs([]string{blobArg, pre, p, d}, ackDropArgs(rc.Target.IPv)...)...),
				)
			}
			if rc.RunBatch(ctx, jobs, vq).AnyOK {
				ok = true
				if vq {
					break
				}
			}
		}

		if !ok && rc.Cfg.ScanLevel != config.ScanForce {
			if sf == "fakedsplit" {
				rc.State.NeedFakedsplit = true
			} else {
				rc.State.NeedFakeddisorder = true
			}
		}
		if ok {
			okAny = true
			if vq {
				break
			}
		}
	}
	return okAny
}

// 35-hostfake.sh
func mod35Hostfake(ctx context.Context, rc *RunContext) {
	if rc.Target.Kind == probe.KindHTTP {
		if rc.Cfg.NoTest["NOTEST_HOSTFAKE_HTTP"] {
			rc.Bus.Info("SKIPPED")
			return
		}
		runHostfake(ctx, rc, "http_req", "", false)
		return
	}
	if rc.Cfg.NoTest["NOTEST_HOSTFAKE_HTTPS"] {
		rc.Bus.Info("SKIPPED")
		return
	}
	ok := runHostfake(ctx, rc, "tls_client_hello", "", false)
	if rc.Target.Kind == probe.KindHTTPSTLS12 && (!ok || rc.Cfg.ScanLevel == config.ScanForce) {
		hfSave := rc.State.NeedHostfakesplit
		runHostfake(ctx, rc, "tls_client_hello", wssizeArg, false)
		rc.State.NeedHostfakesplit = hfSave
	}
}

func buildHostfakeVary(cfg *config.Config, payload, fooling, pre string, withFakePrefix bool, fakeName, fakeBlob string, post []string) []worker.Job {
	hostOpt := ""
	if cfg.Hostfake != "" {
		hostOpt = "host=" + cfg.Hostfake + ":"
	}
	rep := cfg.FakeRepeats
	variants := []string{"", "nofake1:", "nofake2:", "midhost=midsld:", "nofake1:midhost=midsld:", "nofake2:midhost=midsld:"}

	makeList := func(tail []string) []worker.Job {
		var jobs []worker.Job
		for _, disorder := range []string{"", "disorder_after:"} {
			for _, v := range variants {
				hf := fmt.Sprintf("--lua-desync=hostfakesplit:%s%s%s%s:repeats=%d", hostOpt, disorder, v, fooling, rep)
				var args []string
				if withFakePrefix {
					args = appendArgs([]string{pre, fakeBlob, payload, fmt.Sprintf("--lua-desync=fake:blob=%s:%s:repeats=%d", fakeName, fooling, rep), hf}, tail...)
				} else {
					args = appendArgs([]string{pre, payload, hf}, tail...)
				}
				jobs = append(jobs, MakeJob(args...))
			}
		}
		return jobs
	}

	jobs := makeList(post)
	if strings.Contains(fooling, "tcp_md5") {
		jobs = append(jobs, makeList(appendArgs(post, dupSynMD5Args()...))...)
	}
	return jobs
}

func runHostfake(ctx context.Context, rc *RunContext, payloadType, pre string, withFakePrefix bool) bool {
	if withFakePrefix && !rc.State.NeedHostfakesplit && rc.Cfg.ScanLevel != config.ScanForce {
		return false
	}
	p := "--payload=" + payloadType
	ipvv := ipvSuffix(rc.Target.IPv)
	vq := rc.Cfg.ScanLevel == config.ScanVeryQuick

	fakeName, fakeBlob := fakeHTTPBlob(rc.Cfg)
	if payloadType == "tls_client_hello" {
		fakeName, fakeBlob = fakeHTTPSBlob(rc.Cfg)
	}

	if !withFakePrefix {
		rc.State.NeedHostfakesplit = false
	}
	ok := false

	for _, ttl := range rc.Cfg.TTLRange() {
		fool := fmt.Sprintf("ip%s_ttl=%d", ipvv, ttl)
		jobs := buildHostfakeVary(rc.Cfg, p, fool, pre, withFakePrefix, fakeName, fakeBlob, nil)
		jobs = append(jobs, buildHostfakeVary(rc.Cfg, p, fool, pre, withFakePrefix, fakeName, fakeBlob, ackDropArgs(rc.Target.IPv))...)
		if rc.RunBatch(ctx, jobs, vq).AnyOK {
			ok = true
			break
		}
	}

	var foolJobs []worker.Job
	for _, fool := range rc.Cfg.FoolingsTCP(rc.Target.IPv) {
		foolJobs = append(foolJobs, buildHostfakeVary(rc.Cfg, p, fool, pre, withFakePrefix, fakeName, fakeBlob, nil)...)
	}
	if rc.RunBatch(ctx, foolJobs, vq).AnyOK {
		ok = true
	}

	for _, attl := range rc.Cfg.AutoTTLRange() {
		fool := fmt.Sprintf("ip%s_autottl=-%d,3-20", ipvv, attl)
		jobs := buildHostfakeVary(rc.Cfg, p, fool, pre, withFakePrefix, fakeName, fakeBlob, nil)
		jobs = append(jobs, buildHostfakeVary(rc.Cfg, p, fool, pre, withFakePrefix, fakeName, fakeBlob, ackDropArgs(rc.Target.IPv))...)
		if rc.RunBatch(ctx, jobs, vq).AnyOK {
			ok = true
			if vq {
				break
			}
		}
	}

	if !withFakePrefix && !ok && rc.Cfg.ScanLevel != config.ScanForce {
		rc.State.NeedHostfakesplit = true
	}
	return ok
}

// 50-fake-multi.sh
func mod50FakeMulti(ctx context.Context, rc *RunContext) {
	if rc.Target.Kind == probe.KindHTTP {
		if rc.Cfg.NoTest["NOTEST_FAKE_MULTI_HTTP"] {
			rc.Bus.Info("SKIPPED")
			return
		}
		runFakeMultiHTTP(ctx, rc)
		return
	}
	if rc.Cfg.NoTest["NOTEST_FAKE_MULTI_HTTPS"] {
		rc.Bus.Info("SKIPPED")
		return
	}
	ok := runFakeMultiHTTPS(ctx, rc, "")
	if rc.Target.Kind == probe.KindHTTPSTLS12 && (!ok || rc.Cfg.ScanLevel == config.ScanForce) {
		runFakeMultiHTTPS(ctx, rc, wssizeArg)
	}
}

func runFakeMultiHTTP(ctx context.Context, rc *RunContext) {
	var splitfs []string
	if rc.State.NeedMultisplit || rc.Cfg.ScanLevel == config.ScanForce {
		splitfs = append(splitfs, "multisplit")
	}
	if rc.State.NeedMultidisorder || rc.Cfg.ScanLevel == config.ScanForce {
		splitfs = append(splitfs, rc.Cfg.Multidisorder)
	}
	fakeName, blobArg := fakeHTTPBlob(rc.Cfg)
	ipvv := ipvSuffix(rc.Target.IPv)
	rep := rc.Cfg.FakeRepeats
	p := "--payload=http_req"
	vq := rc.Cfg.ScanLevel == config.ScanVeryQuick

	for _, sf := range splitfs {
		for _, ttl := range rc.Cfg.TTLRange() {
			var jobs []worker.Job
			for _, sp := range splitsHTTP {
				for _, ff := range []string{fakeName, "0x00000000"} {
					f1 := fmt.Sprintf("--lua-desync=fake:blob=%s:ip%s_ttl=%d:repeats=%d", ff, ipvv, ttl, rep)
					s1 := fmt.Sprintf("--lua-desync=%s:pos=%s", sf, sp)
					jobs = append(jobs,
						MakeJob(blobArg, p, f1, s1),
						MakeJob(appendArgs([]string{blobArg, p, f1, s1}, ackDropArgs(rc.Target.IPv)...)...),
					)
				}
			}
			if rc.RunBatch(ctx, jobs, vq).AnyOK {
				break
			}
		}

		var foolJobs []worker.Job
		for _, fool := range rc.Cfg.FoolingsTCP(rc.Target.IPv) {
			for _, sp := range splitsHTTP {
				for _, ff := range []string{fakeName, "0x00000000"} {
					f1 := fmt.Sprintf("--lua-desync=fake:blob=%s:%s:repeats=%d", ff, fool, rep)
					s1 := fmt.Sprintf("--lua-desync=%s:pos=%s", sf, sp)
					foolJobs = append(foolJobs, MakeJob(blobArg, p, f1, s1))
					if strings.Contains(fool, "tcp_md5") {
						foolJobs = append(foolJobs, MakeJob(appendArgs([]string{blobArg, p, f1, s1}, dupSynMD5Args()...)...))
					}
				}
			}
		}
		rc.RunBatch(ctx, foolJobs, vq)

		for _, attl := range rc.Cfg.AutoTTLRange() {
			var jobs []worker.Job
			for _, sp := range splitsHTTP {
				for _, ff := range []string{fakeName, "0x00000000"} {
					f1 := fmt.Sprintf("--lua-desync=fake:blob=%s:ip%s_autottl=-%d,3-20:repeats=%d", ff, ipvv, attl, rep)
					s1 := fmt.Sprintf("--lua-desync=%s:pos=%s", sf, sp)
					jobs = append(jobs,
						MakeJob(blobArg, p, f1, s1),
						MakeJob(appendArgs([]string{blobArg, p, f1, s1}, ackDropArgs(rc.Target.IPv)...)...),
					)
				}
			}
			if rc.RunBatch(ctx, jobs, vq).AnyOK && vq {
				break
			}
		}
	}
}

func runFakeMultiHTTPS(ctx context.Context, rc *RunContext, pre string) bool {
	var splitfs []string
	if rc.State.NeedMultisplit || rc.Cfg.ScanLevel == config.ScanForce {
		splitfs = append(splitfs, "multisplit")
	}
	if rc.State.NeedMultidisorder || rc.Cfg.ScanLevel == config.ScanForce {
		splitfs = append(splitfs, rc.Cfg.Multidisorder)
	}
	okAny := false
	vq := rc.Cfg.ScanLevel == config.ScanVeryQuick
	for _, sf := range splitfs {
		for _, sp := range splitsTLS {
			if runFakeHTTPS(ctx, rc, pre, fmt.Sprintf("--lua-desync=%s:pos=%s", sf, sp)) {
				okAny = true
				if vq {
					return true
				}
			}
		}
	}
	return okAny
}

// 55-fake-faked.sh
func mod55FakeFaked(ctx context.Context, rc *RunContext) {
	if rc.Target.Kind == probe.KindHTTP {
		if rc.Cfg.NoTest["NOTEST_FAKE_FAKED_HTTP"] {
			rc.Bus.Info("SKIPPED")
			return
		}
		runFakeFakedHTTP(ctx, rc)
		return
	}
	if rc.Cfg.NoTest["NOTEST_FAKE_FAKED_HTTPS"] {
		rc.Bus.Info("SKIPPED")
		return
	}
	ok := runFakeFakedHTTPS(ctx, rc, "")
	if rc.Target.Kind == probe.KindHTTPSTLS12 && (!ok || rc.Cfg.ScanLevel == config.ScanForce) {
		runFakeFakedHTTPS(ctx, rc, wssizeArg)
	}
}

func runFakeFakedHTTP(ctx context.Context, rc *RunContext) {
	var splitfs []string
	if rc.State.NeedFakedsplit || rc.Cfg.ScanLevel == config.ScanForce {
		splitfs = append(splitfs, "fakedsplit")
	}
	if rc.State.NeedFakeddisorder || rc.Cfg.ScanLevel == config.ScanForce {
		splitfs = append(splitfs, "fakeddisorder")
	}
	fakeName, fakeBlob := fakeHTTPBlob(rc.Cfg)
	patBlob, patOpt := "", ""
	if rc.Cfg.FakedPatHTTP != "" {
		patBlob = "--blob=faked_pat:@" + rc.Cfg.FakedPatHTTP
		patOpt = "pattern=faked_pat:"
	}
	ipvv := ipvSuffix(rc.Target.IPv)
	rep := rc.Cfg.FakeRepeats
	p := "--payload=http_req"
	vq := rc.Cfg.ScanLevel == config.ScanVeryQuick

	for _, sf := range splitfs {
		ok := false
		for _, ttl := range rc.Cfg.TTLRange() {
			var jobs []worker.Job
			for _, sp := range splitsHTTP {
				for _, ff := range []string{fakeName, "0x00000000"} {
					f1 := fmt.Sprintf("--lua-desync=fake:blob=%s:ip%s_ttl=%d:repeats=%d", ff, ipvv, ttl, rep)
					s1 := fmt.Sprintf("--lua-desync=%s:%spos=%s:ip%s_ttl=%d:repeats=%d", sf, patOpt, sp, ipvv, ttl, rep)
					jobs = append(jobs,
						MakeJob(fakeBlob, patBlob, p, f1, s1),
						MakeJob(appendArgs([]string{fakeBlob, patBlob, p, f1, s1}, ackDropArgs(rc.Target.IPv)...)...),
					)
				}
			}
			if rc.RunBatch(ctx, jobs, vq).AnyOK {
				ok = true
				break
			}
		}

		var foolJobs []worker.Job
		for _, fool := range rc.Cfg.FoolingsTCP(rc.Target.IPv) {
			for _, sp := range splitsHTTP {
				for _, ff := range []string{fakeName, "0x00000000"} {
					f1 := fmt.Sprintf("--lua-desync=fake:blob=%s:%s:repeats=%d", ff, fool, rep)
					s1 := fmt.Sprintf("--lua-desync=%s:%spos=%s:%s:repeats=%d", sf, patOpt, sp, fool, rep)
					foolJobs = append(foolJobs, MakeJob(fakeBlob, patBlob, p, f1, s1))
					if strings.Contains(fool, "tcp_md5") {
						foolJobs = append(foolJobs, MakeJob(appendArgs([]string{fakeBlob, patBlob, p, f1, s1}, dupSynMD5Args()...)...))
					}
				}
			}
		}
		if rc.RunBatch(ctx, foolJobs, vq).AnyOK {
			ok = true
		}

		for _, attl := range rc.Cfg.AutoTTLRange() {
			var jobs []worker.Job
			for _, sp := range splitsHTTP {
				for _, ff := range []string{fakeName, "0x00000000"} {
					f1 := fmt.Sprintf("--lua-desync=fake:blob=%s:ip%s_autottl=-%d,3-20:repeats=%d", ff, ipvv, attl, rep)
					s1 := fmt.Sprintf("--lua-desync=%s:%spos=%s:ip%s_autottl=-%d,3-20:repeats=%d", sf, patOpt, sp, ipvv, attl, rep)
					jobs = append(jobs,
						MakeJob(fakeBlob, patBlob, p, f1, s1),
						MakeJob(appendArgs([]string{fakeBlob, patBlob, p, f1, s1}, ackDropArgs(rc.Target.IPv)...)...),
					)
				}
			}
			if rc.RunBatch(ctx, jobs, vq).AnyOK {
				ok = true
				if vq {
					break
				}
			}
		}
		if ok && vq {
			break
		}
	}
}

func runFakeFakedHTTPS(ctx context.Context, rc *RunContext, pre string) bool {
	var splitfs []string
	if rc.State.NeedFakedsplit || rc.Cfg.ScanLevel == config.ScanForce {
		splitfs = append(splitfs, "fakedsplit")
	}
	if rc.State.NeedFakeddisorder || rc.Cfg.ScanLevel == config.ScanForce {
		splitfs = append(splitfs, "fakeddisorder")
	}
	patBlob, patOpt := "", ""
	if rc.Cfg.FakedPatHTTPS != "" {
		patBlob = "--blob=faked_pat:@" + rc.Cfg.FakedPatHTTPS
		patOpt = "pattern=faked_pat:"
	}
	ipvv := ipvSuffix(rc.Target.IPv)
	vq := rc.Cfg.ScanLevel == config.ScanVeryQuick
	okAny := false

	for _, sf := range splitfs {
		ok := false
		for _, ttl := range rc.Cfg.TTLRange() {
			fool := fmt.Sprintf("ip%s_ttl=%d", ipvv, ttl)
			var jobs []worker.Job
			for _, sp := range splitsFakedTLS {
				suf := []string{fmt.Sprintf("--lua-desync=%s:%spos=%s:%s", sf, patOpt, sp, fool)}
				preWithPat := strings.TrimSpace(patBlob + " " + pre)
				jobs = append(jobs, buildFakeHTTPSVary(rc.Cfg, fool, preWithPat, suf, nil)...)
				jobs = append(jobs, buildFakeHTTPSVary(rc.Cfg, fool, preWithPat, suf, ackDropArgs(rc.Target.IPv))...)
			}
			if rc.RunBatch(ctx, jobs, vq).AnyOK {
				ok = true
				break
			}
		}

		var foolJobs []worker.Job
		for _, fool := range rc.Cfg.FoolingsTCP(rc.Target.IPv) {
			for _, sp := range splitsFakedTLS {
				suf := []string{fmt.Sprintf("--lua-desync=%s:%spos=%s:%s", sf, patOpt, sp, fool)}
				preWithPat := strings.TrimSpace(patBlob + " " + pre)
				foolJobs = append(foolJobs, buildFakeHTTPSVary(rc.Cfg, fool, preWithPat, suf, nil)...)
			}
		}
		if rc.RunBatch(ctx, foolJobs, vq).AnyOK {
			ok = true
		}

		for _, attl := range rc.Cfg.AutoTTLRange() {
			fool := fmt.Sprintf("ip%s_autottl=-%d,3-20", ipvv, attl)
			var jobs []worker.Job
			for _, sp := range splitsFakedTLS {
				suf := []string{fmt.Sprintf("--lua-desync=%s:%spos=%s:%s", sf, patOpt, sp, fool)}
				preWithPat := strings.TrimSpace(patBlob + " " + pre)
				jobs = append(jobs, buildFakeHTTPSVary(rc.Cfg, fool, preWithPat, suf, nil)...)
				jobs = append(jobs, buildFakeHTTPSVary(rc.Cfg, fool, preWithPat, suf, ackDropArgs(rc.Target.IPv))...)
			}
			if rc.RunBatch(ctx, jobs, vq).AnyOK {
				ok = true
				if vq {
					break
				}
			}
		}

		if ok {
			okAny = true
			if vq {
				break
			}
		}
	}
	return okAny
}

// 60-fake-hostfake.sh
func mod60FakeHostfake(ctx context.Context, rc *RunContext) {
	if rc.Target.Kind == probe.KindHTTP {
		if rc.Cfg.NoTest["NOTEST_FAKE_HOSTFAKE_HTTP"] {
			rc.Bus.Info("SKIPPED")
			return
		}
		runHostfake(ctx, rc, "http_req", "", true)
		return
	}
	if rc.Cfg.NoTest["NOTEST_FAKE_HOSTFAKE_HTTPS"] {
		rc.Bus.Info("SKIPPED")
		return
	}
	ok := runHostfake(ctx, rc, "tls_client_hello", "", true)
	if rc.Target.Kind == probe.KindHTTPSTLS12 && (!ok || rc.Cfg.ScanLevel == config.ScanForce) {
		runHostfake(ctx, rc, "tls_client_hello", wssizeArg, true)
	}
}

// 90-quic.sh
func mod90QUIC(ctx context.Context, rc *RunContext) {
	if rc.Cfg.NoTest["NOTEST_QUIC"] {
		rc.Bus.Info("SKIPPED")
		return
	}
	fakeName, fakeBlob := "fake_default_quic", ""
	if rc.Cfg.FakeQUIC != "" {
		fakeName = "fake_quic"
		fakeBlob = "--blob=" + fakeName + ":@" + rc.Cfg.FakeQUIC
	}
	p := "--payload=quic_initial"

	for _, rep := range []int{1, 2, 5, 10, 20} {
		if rc.RunBatch(ctx, []worker.Job{
			MakeJob(fakeBlob, p, fmt.Sprintf("--lua-desync=fake:blob=%s:repeats=%d", fakeName, rep)),
		}, false).AnyOK && rc.Cfg.ScanLevel != config.ScanForce {
			break
		}
	}

	if rc.Target.IPv == 6 {
		var jobs []worker.Job
		for _, fool := range []string{"ip6_hopbyhop", "ip6_destopt", "ip6_hopbyhop:ip6_destopt"} {
			jobs = append(jobs, MakeJob(p, "--lua-desync=send:"+fool, "--lua-desync=drop"))
		}
		rc.RunBatch(ctx, jobs, false)
	}

	for _, pos := range []int{8, 16, 32, 64} {
		if rc.RunBatch(ctx, []worker.Job{
			MakeJob(p, fmt.Sprintf("--lua-desync=send:ipfrag:ipfrag_pos_udp=%d", pos), "--lua-desync=drop"),
		}, false).AnyOK && rc.Cfg.ScanLevel != config.ScanForce {
			break
		}
	}

	for _, pos := range []int{8, 16, 32, 64} {
		if rc.RunBatch(ctx, []worker.Job{
			MakeJob(fakeBlob, p, fmt.Sprintf("--lua-desync=fake:blob=%s:repeats=%d", fakeName, rc.Cfg.FakeRepeats), fmt.Sprintf("--lua-desync=send:ipfrag:ipfrag_pos_udp=%d", pos), "--lua-desync=drop"),
		}, false).AnyOK && rc.Cfg.ScanLevel != config.ScanForce {
			break
		}
	}
}
