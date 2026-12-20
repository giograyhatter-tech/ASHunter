// Package analyze decides which IPs are alive, applying heuristics so that
// replies from a firewall/middlebox are not mistaken for real machines.
//
// Heuristics:
//  1. Canary port: a random high port no normal machine has open. If it
//     answers SYN-ACK, whoever replies is a firewall, SYN proxy or tarpit:
//     the TCP evidence of that IP is discarded.
//  2. Saturated block: if almost every settled IP of a /24 answers, and almost
//     all with the SAME TCP signature (states, TTL, window, options), it is one
//     device answering for the whole block: that signature is discarded.
//  3. Until a /24 has a big enough sample, IPs with TCP-only evidence stay
//     "pending" (they are not written to alives.txt).
//
// ICMP echo counts as strong evidence and is never discarded.
package analyze

import (
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/giograyhatter-tech/ASHunter/internal/cidr"
	"github.com/giograyhatter-tech/ASHunter/internal/probe"
)

const (
	Alive    = "alive"
	Filtered = "filtered"
	Pending  = "pending"
	Dead     = "dead"
)

type Host struct {
	IP  uint32
	Obs map[string]probe.Obs
}

type Block struct {
	Total   int // target IPs in the /24
	Settled int // IPs probed whose wait expired (first pass)
}

type Params struct {
	Ratio     float64
	MinSample int
}

type Verdict struct {
	State  string
	Conf   string // high | medium
	Reason string
	Open   []int
	Closed []int
}

// Analyze returns a verdict for every IP with at least one observation.
func Analyze(hosts map[uint32]*Host, blocks map[uint32]*Block, p Params, final bool) map[uint32]Verdict {
	byBlock := map[uint32][]*Host{}
	for ip, h := range hosts {
		byBlock[ip>>8] = append(byBlock[ip>>8], h)
	}
	out := make(map[uint32]Verdict, len(hosts))
	for b, hs := range byBlock {
		total, settled := 0, 0
		if blk := blocks[b]; blk != nil {
			total, settled = blk.Total, blk.Settled
		}
		sigs := map[uint32]string{}
		count := map[string]int{}
		responders := 0
		for _, h := range hs {
			if s := tcpSig(h); s != "" {
				responders++
				sigs[h.IP] = s
				count[s]++
			}
		}
		top, topN := "", 0
		for s, c := range count {
			if c > topN || (c == topN && s < top) {
				top, topN = s, c
			}
		}
		need := p.MinSample
		if total < need {
			need = total
		}
		ready := final || settled >= need
		saturated := false
		if total >= 8 && settled > 0 && settled >= need {
			saturated = float64(responders) >= p.Ratio*float64(settled) &&
				float64(topN) >= p.Ratio*float64(responders)
		}
		for _, h := range hs {
			out[h.IP] = judge(h, saturated && sigs[h.IP] == top, ready)
		}
	}
	return out
}

func tcpSig(h *Host) string {
	var parts []string
	for name, o := range h.Obs {
		if strings.HasPrefix(name, "tcp:") || strings.HasPrefix(name, "ack:") || name == probe.ProbeCanary {
			// What service answered (HTTP, TLS) is not part of it: only how.
			opts := o.Opts
			if opts == probe.KindHTTP || opts == probe.KindTLS {
				opts = ""
			}
			parts = append(parts, fmt.Sprintf("%s=%s/%d/%d/%s", name, o.State, o.TTL, o.Win, opts))
		}
	}
	sort.Strings(parts)
	return strings.Join(parts, "|")
}

func portOf(name string) int {
	i := strings.IndexByte(name, ':')
	n, _ := strconv.Atoi(name[i+1:])
	return n
}

func judge(h *Host, synthetic, ready bool) Verdict {
	var v Verdict
	echo, hasEcho := h.Obs[probe.ProbeICMP]
	ackRst := false
	canaryOpen := false
	for name, o := range h.Obs {
		switch {
		case strings.HasPrefix(name, "tcp:"):
			if o.State == "open" {
				v.Open = append(v.Open, portOf(name))
			} else {
				v.Closed = append(v.Closed, portOf(name))
			}
		case strings.HasPrefix(name, "ack:"):
			ackRst = true
		case name == probe.ProbeCanary:
			canaryOpen = o.State == "open"
		}
	}
	sort.Ints(v.Open)
	sort.Ints(v.Closed)
	tcpAny := len(v.Open) > 0 || len(v.Closed) > 0 || ackRst

	discard := ""
	switch {
	case canaryOpen:
		discard = "canary port open: something answers on any port"
	case synthetic:
		discard = "/24 saturated with identical TCP replies: firewall"
	}

	var reasons []string
	if hasEcho {
		reasons = append(reasons, "icmp echo")
	}
	if discard == "" {
		if len(v.Open) > 0 {
			reasons = append(reasons, "tcp open "+ints(v.Open))
		}
		if len(v.Closed) > 0 {
			reasons = append(reasons, "RST on "+ints(v.Closed))
		}
		if ackRst {
			reasons = append(reasons, "RST to ACK")
		}
	}
	if hasEcho && tcpAny && discard == "" {
		if mm := ttlMismatch(echo, h); mm != "" {
			reasons = append(reasons, mm)
		}
	}

	switch {
	case hasEcho:
		v.State, v.Conf = Alive, "high"
		if discard != "" {
			reasons = append(reasons, "TCP discarded ("+discard+")")
		}
	case discard != "":
		v.State, v.Reason = Filtered, discard
		return v
	case tcpAny && !ready:
		v.State, v.Reason = Pending, "waiting for a /24 sample"
		return v
	case len(v.Open) > 0:
		v.State, v.Conf = Alive, "high"
	case tcpAny:
		v.State, v.Conf = Alive, "medium"
	default:
		v.State = Dead
		if u, ok := h.Obs[probe.ProbeUnreach]; ok {
			v.Reason = fmt.Sprintf("icmp %s from %s", u.State, cidr.IPStr(u.Src))
		} else {
			v.Reason = "no reply"
		}
		return v
	}
	v.Reason = strings.Join(reasons, "; ")
	return v
}

// ttlMismatch detects a hop-count gap between ICMP and TCP: usually it means
// TCP is answered by a device in between.
func ttlMismatch(echo probe.Obs, h *Host) string {
	if echo.TTL == 0 {
		return ""
	}
	he := probe.InitialTTL(echo.TTL) - int(echo.TTL)
	for name, o := range h.Obs {
		if !strings.HasPrefix(name, "tcp:") || o.TTL == 0 {
			continue
		}
		ht := probe.InitialTTL(o.TTL) - int(o.TTL)
		if d := he - ht; d >= 3 || d <= -3 {
			return fmt.Sprintf("hops icmp=%d tcp=%d (possible middlebox)", he, ht)
		}
	}
	return ""
}

func ints(xs []int) string {
	s := make([]string, len(xs))
	for i, x := range xs {
		s[i] = strconv.Itoa(x)
	}
	return strings.Join(s, ",")
}
