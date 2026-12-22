package daemon

import (
	"encoding/json"
	"fmt"
	"sort"
	"time"

	"github.com/giograyhatter-tech/ASHunter/internal/analyze"
	"github.com/giograyhatter-tech/ASHunter/internal/cidr"
	"github.com/giograyhatter-tech/ASHunter/internal/output"
	"github.com/giograyhatter-tech/ASHunter/internal/probe"
	"github.com/giograyhatter-tech/ASHunter/internal/store"
)

// Rescan queues a new scan of the AS of scan #id with the options that scan
// used (ports, canary, ICMP, speeds, timeouts, passes, egress policy, firewall
// heuristic). The prefixes are those of the AS now and the order is new.
func (d *Daemon) Rescan(id int64, trigger string) (int64, Params, error) {
	r, err := d.st.GetRun(id)
	if err != nil {
		return 0, Params{}, fmt.Errorf("scan #%d does not exist", id)
	}
	var base Params
	if err := json.Unmarshal([]byte(r.Params), &base); err != nil {
		return 0, Params{}, fmt.Errorf("scan #%d: its options cannot be read: %v", id, err)
	}
	nid, err := d.enqueue(r.ASN, trigger, &base)
	if err != nil {
		return 0, Params{}, err
	}
	nr, err := d.st.GetRun(nid)
	if err != nil {
		return nid, base, nil
	}
	var p Params
	json.Unmarshal([]byte(nr.Params), &p)
	return nid, p, nil
}

// withOptions returns p (prefixes and order of now) with the options of
// base. Options base has no value for (scans from older versions) keep
// the value configured now.
func withOptions(p, base Params) Params {
	q := base
	q.Prefixes, q.Seed, q.PermA, q.PermB, q.EgressKey = p.Prefixes, p.Seed, p.PermA, p.PermB, ""
	if len(q.Ports) == 0 && q.AckPort == 0 && !q.ICMP {
		q.Ports, q.AckPort, q.ICMP = p.Ports, p.AckPort, p.ICMP
	}
	if q.Rate == 0 {
		q.Rate = p.Rate
	}
	if q.Wait == "" {
		q.Wait = p.Wait
	}
	if q.Timeout == "" {
		q.Timeout = p.Timeout
	}
	if q.Threads == 0 {
		q.Threads = p.Threads
	}
	if q.Egress == "" {
		q.Egress = p.Egress
	}
	if q.FWRatio == 0 {
		q.FWRatio = p.FWRatio
	}
	if q.FWMin == 0 {
		q.FWMin = p.FWMin
	}
	if q.EgressCheck == "" {
		q.EgressCheck = p.EgressCheck
	}
	if q.ProxyRate == 0 {
		q.ProxyRate = p.ProxyRate
	}
	if q.ProxyThreads == 0 {
		q.ProxyThreads = p.ProxyThreads
	}
	if q.ProxyTimeout == "" {
		q.ProxyTimeout = p.ProxyTimeout
	}
	return q
}

// Restore rewrites the folders of the AS of scan #id (alives.txt and
// metadata.json of every prefix) with what that finished scan found. It
// changes only the files: the scans, their results and the history stay as
// they are, and the next scan writes the folders again.
func (d *Daemon) Restore(id int64) (store.Run, int, int, error) {
	r, err := d.st.GetRun(id)
	if err != nil {
		return r, 0, 0, fmt.Errorf("scan #%d does not exist", id)
	}
	if r.Status != "done" {
		return r, 0, 0, fmt.Errorf("scan #%d is %s; only finished scans have results to write", id, r.Status)
	}
	if a, ok := d.st.ActiveRun(r.ASN); ok {
		return r, 0, 0, fmt.Errorf("AS%d has scan #%d %s, which writes the folders: wait for it or stop it", r.ASN, a.ID, a.Status)
	}
	var p Params
	if err := json.Unmarshal([]byte(r.Params), &p); err != nil {
		return r, 0, 0, fmt.Errorf("scan #%d: its options cannot be read: %v", id, err)
	}
	var prefixes []cidr.Prefix
	for _, s := range p.Prefixes {
		if pp, err := cidr.ParsePrefix(s); err == nil {
			prefixes = append(prefixes, pp)
		}
	}
	if len(prefixes) == 0 {
		return r, 0, 0, fmt.Errorf("scan #%d has no prefixes", id)
	}
	obs, err := d.st.LoadObs(id)
	if err != nil {
		return r, 0, 0, err
	}
	hosts := map[uint32]*analyze.Host{}
	for _, s := range obs {
		o, ok := fromStore(s)
		if !ok {
			continue
		}
		h := hosts[o.IP]
		if h == nil {
			h = &analyze.Host{IP: o.IP, Obs: map[string]probe.Obs{}}
			hosts[o.IP] = h
		}
		h.Obs[o.Probe] = o
	}
	first, _ := d.st.FirstSeen(r.ASN)
	list := func(verdict string) ([]output.HostInfo, error) {
		res, err := d.st.Results(id, verdict)
		if err != nil {
			return nil, err
		}
		var out []output.HostInfo
		for _, x := range res {
			ip, ok := cidr.ParseIP(x.IP)
			if !ok {
				continue
			}
			out = append(out, output.HostInfo{IP: ip, V: analyze.Verdict{State: verdict, Reason: x.Reason},
				H: hosts[ip], FirstSeen: first[x.IP]})
		}
		sort.Slice(out, func(a, b int) bool { return out[a].IP < out[b].IP })
		return out, nil
	}
	alive, err := list(analyze.Alive)
	if err != nil {
		return r, 0, 0, err
	}
	filtered, err := list(analyze.Filtered)
	if err != nil {
		return r, 0, 0, err
	}
	var st Stats
	json.Unmarshal([]byte(r.Stats), &st)
	info := output.ScanInfo{RunID: id, Status: "done", Egress: r.Egress, Reduced: st.Reduced,
		Started: time.Unix(r.Started, 0), Updated: time.Unix(r.Finished, 0)}
	if err := d.w.WriteTree(r.ASN, cidr.Tree(prefixes), alive, filtered, info); err != nil {
		return r, 0, 0, err
	}
	d.log.Printf("AS%d: folders rewritten with the results of scan #%d (%d alive, %d filtered)", r.ASN, id, len(alive), len(filtered))
	return r, len(alive), len(filtered), nil
}
