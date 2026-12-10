-- Custom extended anti-DPI Lua desync strategies for go-blockcheck (--test extended).
-- Uses standard zapret2 primitives from zapret-lib.lua / zapret-antidpi.lua.

-- Geneva-style TCB teardown using a fooled FIN (or FIN,ACK) before payload.
-- standard args : direction, payload, fooling, ip_id, rawsend, reconstruct, ipfrag
-- arg : finack - send FIN,ACK instead of FIN
function fin_teardown(ctx, desync)
	if not desync.dis.tcp then
		if not desync.dis.icmp then instance_cutoff_shim(ctx, desync) end
		return
	end
	direction_cutoff_opposite(ctx, desync)
	if direction_check(desync) and payload_check(desync) then
		if replay_first(desync) then
			local dis = deepcopy(desync.dis)
			dis.payload = ""
			dis.tcp.th_flags = TH_FIN + (desync.arg.finack and TH_ACK or 0)
			apply_fooling(desync, dis)
			apply_ip_id(desync, dis, nil, "none")
			DLOG("fin_teardown")
			rawsend_dissect_ipfrag(dis, desync_opts(desync))
		end
	end
end

-- Geneva-style fooled SYN (or SYN,FIN) injected alongside the real SYN.
-- standard args : fooling, ip_id, rawsend, reconstruct, ipfrag
-- arg : synfin - set SYN+FIN flags on the injected packet
function syn_fool(ctx, desync)
	if not desync.dis.tcp then
		if not desync.dis.icmp then instance_cutoff_shim(ctx, desync) end
		return
	end
	if bitand(desync.dis.tcp.th_flags, TH_SYN + TH_ACK) == TH_SYN then
		local dis = deepcopy(desync.dis)
		dis.payload = ""
		if desync.arg.synfin then
			dis.tcp.th_flags = TH_SYN + TH_FIN
		end
		apply_fooling(desync, dis)
		apply_ip_id(desync, dis, nil, "none")
		DLOG("syn_fool")
		rawsend_dissect_ipfrag(dis, desync_opts(desync))
	else
		instance_cutoff_shim(ctx, desync)
	end
end

-- Fooled zero-window ACK sent ahead of the first payload packet to confuse
-- DPI stream reassemblers that enforce TCP receive-window bounds.
-- standard args : direction, payload, fooling, ip_id, rawsend, reconstruct, ipfrag
function win0_fake(ctx, desync)
	if not desync.dis.tcp then
		if not desync.dis.icmp then instance_cutoff_shim(ctx, desync) end
		return
	end
	direction_cutoff_opposite(ctx, desync)
	if direction_check(desync) and payload_check(desync) then
		if replay_first(desync) then
			local dis = deepcopy(desync.dis)
			dis.payload = ""
			dis.tcp.th_flags = TH_ACK
			dis.tcp.th_win = 0
			apply_fooling(desync, dis)
			apply_ip_id(desync, dis, nil, "none")
			DLOG("win0_fake")
			rawsend_dissect_ipfrag(dis, desync_opts(desync))
		end
	end
end

-- Interleave fooled fake QUIC Initial packets around disordered IP fragments
-- of the real QUIC Initial packet.
-- standard args : direction, payload, fooling, ip_id, rawsend, reconstruct, ipfrag
-- arg : blob=<blob> - fake QUIC payload (defaults to fake_default_quic)
-- arg : pos=<num>   - ipfrag_pos_udp (multiple of 8, default 16)
function quic_disorder_fake(ctx, desync)
	if not desync.dis.udp then
		if not desync.dis.icmp then instance_cutoff_shim(ctx, desync) end
		return
	end
	direction_cutoff_opposite(ctx, desync)
	if direction_check(desync) and payload_check(desync) then
		if replay_first(desync) then
			local fdis = deepcopy(desync.dis)
			fdis.payload = blob(desync, desync.arg.blob, fake_default_quic)
			apply_fooling(desync, fdis)
			apply_ip_id(desync, fdis, nil, "none")
			DLOG("quic_disorder_fake: fake")
			rawsend_dissect(fdis, desync_opts(desync))

			local rdis = deepcopy(desync.dis)
			local opts = desync_opts(desync)
			opts.ipfrag = opts.ipfrag or {}
			opts.ipfrag.ipfrag = "ipfrag2"
			opts.ipfrag.ipfrag_disorder = true
			opts.ipfrag.ipfrag_pos_udp = tonumber(desync.arg.pos) or 16
			DLOG("quic_disorder_fake: real disordered ipfrag")
			if rawsend_dissect_ipfrag(rdis, opts) then
				return VERDICT_DROP
			end
		end
	end
end
