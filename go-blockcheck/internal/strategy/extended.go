package strategy

import (
	"context"
	"fmt"

	"github.com/bol-van/zapret2/go-blockcheck/internal/config"
	"github.com/bol-van/zapret2/go-blockcheck/internal/probe"
	"github.com/bol-van/zapret2/go-blockcheck/internal/worker"
)

// extendedModules returns the extended strategy modules for a target kind.
func extendedModules(kind probe.TestKind) []module {
	switch kind {
	case probe.KindHTTP:
		return []module{
			{"extended/70-ipfrag-tcp", extIPFragTCP},
			{"extended/75-rst-teardown", extRSTTeardown},
			{"extended/80-handshake", extHandshake},
			{"extended/85-custom-lua", extCustomLuaTCP},
		}
	case probe.KindHTTPSTLS12, probe.KindHTTPSTLS13:
		return []module{
			{"extended/70-ipfrag-tcp", extIPFragTCP},
			{"extended/72-fake-sni-mod", extFakeSNIMod},
			{"extended/75-rst-teardown", extRSTTeardown},
			{"extended/80-handshake", extHandshake},
			{"extended/85-custom-lua", extCustomLuaTCP},
		}
	case probe.KindHTTP3:
		return []module{
			{"extended/95-quic-ext", extQUIC},
		}
	}
	return nil
}

// RunExtended executes additional zapret2 strategies beyond standard/:
// 1. Unused zapret-antidpi.lua primitives (TCP ipfrag, ipfrag_disorder, rst, synack/synack_split, udplen, QUIC badsum, rndsni/sni fakes)
// 2. Custom Lua desync strategies from lua/zapret-antidpi-ext.lua (fin_teardown, syn_fool, win0_fake, quic_disorder_fake).
func RunExtended(ctx context.Context, rc *RunContext) {
	for _, m := range extendedModules(rc.Target.Kind) {
		rc.RunModule(ctx, m.name, m.fn)
	}
}

func extIPFragTCP(ctx context.Context, rc *RunContext) {
	payload := "--payload=http_req"
	if isHTTPS(rc.Target.Kind) {
		payload = "--payload=tls_client_hello"
	}
	var jobs []worker.Job
	for _, pos := range []int{24, 32, 48} {
		jobs = append(jobs,
			MakeJob(payload, fmt.Sprintf("--lua-desync=send:ipfrag:ipfrag_pos_tcp=%d", pos), "--lua-desync=drop"),
			MakeJob(payload, fmt.Sprintf("--lua-desync=send:ipfrag:ipfrag_disorder:ipfrag_pos_tcp=%d", pos), "--lua-desync=drop"),
		)
	}
	rc.RunBatch(ctx, jobs, rc.Cfg.ScanLevel == config.ScanVeryQuick)
}

func extFakeSNIMod(ctx context.Context, rc *RunContext) {
	ipvv := ipvSuffix(rc.Target.IPv)
	fakeName, fakeBlob := fakeHTTPSBlob(rc.Cfg)
	rep := rc.Cfg.FakeRepeats
	var jobs []worker.Job

	for _, sniMod := range []string{"rnd,dupsid,rndsni", "rnd,dupsid,sni=google.com"} {
		for _, fool := range rc.Cfg.FoolingsTCP(rc.Target.IPv) {
			jobs = append(jobs,
				MakeJob(fakeBlob, "--payload=tls_client_hello", fmt.Sprintf("--lua-desync=fake:blob=%s:%s:tls_mod=%s:repeats=%d", fakeName, fool, sniMod, rep)),
				MakeJob(fakeBlob, "--payload=tls_client_hello", fmt.Sprintf("--lua-desync=fake:blob=%s:%s:tls_mod=%s:repeats=%d", fakeName, fool, sniMod, rep), "--lua-desync=multisplit:pos=midsld"),
			)
		}
		for _, attl := range rc.Cfg.AutoTTLRange() {
			jobs = append(jobs,
				MakeJob(fakeBlob, "--payload=tls_client_hello", fmt.Sprintf("--lua-desync=fake:blob=%s:ip%s_autottl=-%d,3-20:tls_mod=%s:repeats=%d", fakeName, ipvv, attl, sniMod, rep)),
			)
		}
	}
	rc.RunBatch(ctx, jobs, rc.Cfg.ScanLevel == config.ScanVeryQuick)
}

func extRSTTeardown(ctx context.Context, rc *RunContext) {
	ipvv := ipvSuffix(rc.Target.IPv)
	payload := "--payload=http_req"
	if isHTTPS(rc.Target.Kind) {
		payload = "--payload=tls_client_hello"
	}
	var jobs []worker.Job
	for _, fool := range rc.Cfg.FoolingsTCP(rc.Target.IPv) {
		jobs = append(jobs,
			MakeJob(payload, fmt.Sprintf("--lua-desync=rst:%s", fool)),
			MakeJob(payload, fmt.Sprintf("--lua-desync=rst:rstack:%s", fool)),
		)
	}
	for _, attl := range rc.Cfg.AutoTTLRange() {
		jobs = append(jobs,
			MakeJob(payload, fmt.Sprintf("--lua-desync=rst:ip%s_autottl=-%d,3-20", ipvv, attl)),
			MakeJob(payload, fmt.Sprintf("--lua-desync=rst:rstack:ip%s_autottl=-%d,3-20", ipvv, attl)),
		)
	}
	rc.RunBatch(ctx, jobs, rc.Cfg.ScanLevel == config.ScanVeryQuick)
}

func extHandshake(ctx context.Context, rc *RunContext) {
	payload := "--payload=http_req"
	if isHTTPS(rc.Target.Kind) {
		payload = "--payload=tls_client_hello"
	}
	jobs := []worker.Job{
		MakeJob("--lua-desync=synack"),
		MakeJob("--lua-desync=synack_split:mode=syn"),
		MakeJob("--lua-desync=synack_split:mode=synack"),
		MakeJob("--lua-desync=synack_split:mode=acksyn"),
		MakeJob("--lua-desync=synack_split:mode=synack", payload, "--lua-desync=multisplit:pos=midsld"),
	}
	rc.RunBatch(ctx, jobs, rc.Cfg.ScanLevel == config.ScanVeryQuick)
}

func extCustomLuaTCP(ctx context.Context, rc *RunContext) {
	ipvv := ipvSuffix(rc.Target.IPv)
	payload := "--payload=http_req"
	if isHTTPS(rc.Target.Kind) {
		payload = "--payload=tls_client_hello"
	}
	var jobs []worker.Job
	for _, fool := range rc.Cfg.FoolingsTCP(rc.Target.IPv) {
		jobs = append(jobs,
			MakeJob(payload, fmt.Sprintf("--lua-desync=fin_teardown:%s", fool)),
			MakeJob(payload, fmt.Sprintf("--lua-desync=fin_teardown:finack:%s", fool)),
			MakeJob(fmt.Sprintf("--lua-desync=syn_fool:synfin:%s", fool)),
			MakeJob(payload, fmt.Sprintf("--lua-desync=win0_fake:%s", fool)),
		)
	}
	for _, attl := range rc.Cfg.AutoTTLRange() {
		jobs = append(jobs,
			MakeJob(payload, fmt.Sprintf("--lua-desync=fin_teardown:ip%s_autottl=-%d,3-20", ipvv, attl)),
			MakeJob(payload, fmt.Sprintf("--lua-desync=win0_fake:ip%s_autottl=-%d,3-20", ipvv, attl)),
		)
	}
	rc.RunBatch(ctx, jobs, rc.Cfg.ScanLevel == config.ScanVeryQuick)
}

func extQUIC(ctx context.Context, rc *RunContext) {
	if rc.Cfg.NoTest["NOTEST_QUIC"] {
		return
	}
	fakeName := "fake_default_quic"
	fakeBlob := ""
	if rc.Cfg.FakeQUIC != "" {
		fakeName = "fake_quic"
		fakeBlob = "--blob=" + fakeName + ":@" + rc.Cfg.FakeQUIC
	}
	payload := "--payload=quic_initial"
	var jobs []worker.Job

	for _, fool := range rc.Cfg.FoolingsUDPFor(rc.Target.IPv) {
		for _, rep := range []int{2, 6, 11} {
			jobs = append(jobs, MakeJob(fakeBlob, payload, fmt.Sprintf("--lua-desync=fake:blob=%s:%s:repeats=%d", fakeName, fool, rep)))
		}
	}
	for _, inc := range []int{2, 8, 32, 64} {
		jobs = append(jobs, MakeJob(payload, fmt.Sprintf("--lua-desync=udplen:increment=%d", inc)))
	}
	for _, pos := range []int{8, 16, 32, 64} {
		jobs = append(jobs,
			MakeJob(payload, fmt.Sprintf("--lua-desync=send:ipfrag:ipfrag_disorder:ipfrag_pos_udp=%d", pos), "--lua-desync=drop"),
			MakeJob(fakeBlob, payload, fmt.Sprintf("--lua-desync=quic_disorder_fake:blob=%s:pos=%d:badsum", fakeName, pos)),
		)
	}
	rc.RunBatch(ctx, jobs, rc.Cfg.ScanLevel == config.ScanVeryQuick)
}
