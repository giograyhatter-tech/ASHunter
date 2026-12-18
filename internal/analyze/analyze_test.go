package analyze

import (
	"testing"

	"github.com/giograyhatter-tech/ASHunter/internal/probe"
)

var params = Params{Ratio: 0.95, MinSample: 64}

func host(ip uint32, obs ...probe.Obs) *Host {
	h := &Host{IP: ip, Obs: map[string]probe.Obs{}}
	for _, o := range obs {
		o.IP = ip
		h.Obs[o.Probe] = o
	}
	return h
}

const base = uint32(203)<<24 | uint32(113)<<8 // 203.0.113.0

func TestEchoIsAlive(t *testing.T) {
	hosts := map[uint32]*Host{base + 1: host(base+1, probe.Obs{Probe: probe.ProbeICMP, State: "echo", TTL: 57})}
	blocks := map[uint32]*Block{base >> 8: {Total: 256, Settled: 1}}
	v := Analyze(hosts, blocks, params, false)[base+1]
	if v.State != Alive || v.Conf != "high" {
		t.Fatalf("got %+v", v)
	}
}

func TestCanaryOpenIsFiltered(t *testing.T) {
	hosts := map[uint32]*Host{base + 2: host(base+2,
		probe.Obs{Probe: "tcp:80", State: "open", TTL: 60},
		probe.Obs{Probe: probe.ProbeCanary, State: "open", TTL: 60})}
	blocks := map[uint32]*Block{base >> 8: {Total: 256, Settled: 256}}
	v := Analyze(hosts, blocks, params, true)[base+2]
	if v.State != Filtered {
		t.Fatalf("got %+v", v)
	}
}

func TestSaturatedBlockIsFiltered(t *testing.T) {
	hosts := map[uint32]*Host{}
	for i := uint32(0); i < 250; i++ {
		hosts[base+i] = host(base+i, probe.Obs{Probe: "tcp:80", State: "open", TTL: 60, Win: 1000, Opts: "M1460"})
	}
	// a real machine answering ping in the same block
	hosts[base+251] = host(base+251, probe.Obs{Probe: probe.ProbeICMP, State: "echo", TTL: 52},
		probe.Obs{Probe: "tcp:80", State: "open", TTL: 60, Win: 1000, Opts: "M1460"})
	blocks := map[uint32]*Block{base >> 8: {Total: 256, Settled: 256}}
	vs := Analyze(hosts, blocks, params, true)
	if vs[base+10].State != Filtered {
		t.Fatalf("synthetic responder not filtered: %+v", vs[base+10])
	}
	if vs[base+251].State != Alive {
		t.Fatalf("echo host must stay alive: %+v", vs[base+251])
	}
}

func TestPendingUntilSample(t *testing.T) {
	hosts := map[uint32]*Host{base + 3: host(base+3, probe.Obs{Probe: "tcp:443", State: "closed", TTL: 60})}
	blocks := map[uint32]*Block{base >> 8: {Total: 256, Settled: 10}}
	if v := Analyze(hosts, blocks, params, false)[base+3]; v.State != Pending {
		t.Fatalf("got %+v", v)
	}
	blocks[base>>8].Settled = 256
	if v := Analyze(hosts, blocks, params, true)[base+3]; v.State != Alive || v.Conf != "medium" {
		t.Fatalf("got %+v", v)
	}
}
