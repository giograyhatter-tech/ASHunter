package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/giograyhatter-tech/ASHunter/internal/analyze"
	"github.com/giograyhatter-tech/ASHunter/internal/cidr"
	"github.com/giograyhatter-tech/ASHunter/internal/output"
	"github.com/giograyhatter-tech/ASHunter/internal/probe"
	"github.com/giograyhatter-tech/ASHunter/internal/store"
)

// Params freezes a scan configuration when it is created, so that a resume
// uses exactly the same targets and order.
type Params struct {
	Prefixes []string `json:"prefixes"`
	Seed     int64    `json:"seed"`
	PermA    uint64   `json:"perm_a"`
	PermB    uint64   `json:"perm_b"`
	Ports    []uint16 `json:"ports"`
	AckPort  uint16   `json:"ack_port"`
	Canary   uint16   `json:"canary"`
	ICMP     bool     `json:"icmp"`
	Rate     int      `json:"rate"`
	Wait     string   `json:"wait"`
	Timeout  string   `json:"timeout"`
	Threads  int      `json:"threads"`
	Passes   int      `json:"passes"`
	Egress   string   `json:"egress"`
	FWRatio  float64  `json:"fw_ratio"`
	FWMin    int      `json:"fw_minsample"`

	EgressCheck  string `json:"egress_check"`
	EgressKey    string `json:"egress_key,omitempty"` // locked at first start
	ProxyRate    int    `json:"proxy_rate"`
	ProxyThreads int    `json:"proxy_threads"`
	ProxyTimeout string `json:"proxy_timeout"`
}

type Progress struct {
	RunID    int64   `json:"run_id"`
	ASN      int     `json:"asn"`
	Status   string  `json:"status"`
	Phase    string  `json:"phase"`
	Pass     int     `json:"pass"`
	Passes   int     `json:"passes"`
	Done     uint64  `json:"done"`
	Total    uint64  `json:"total"`
	Alive    int     `json:"alive"`
	Filtered int     `json:"filtered"`
	Rate     float64 `json:"rate"`
	Elapsed  float64 `json:"elapsed"`
	ETA      float64 `json:"eta"`
	Conns    int     `json:"conns,omitempty"` // connections allowed now (adaptive, through Tor or a proxy)
	Egress   string  `json:"egress"`
}

type Stats struct {
	Targets   uint64  `json:"targets"`
	Alive     int     `json:"alive"`
	Filtered  int     `json:"filtered"`
	Added     int     `json:"added"`
	Removed   int     `json:"removed"`
	PrevRun   int64   `json:"prev_run,omitempty"`
	Duration  float64 `json:"duration_s"`
	Rate      float64 `json:"rate"`
	Egress    string  `json:"egress"`
	ExitIP    string  `json:"exit_ip,omitempty"`
	Tor       bool    `json:"tor"`
	Reduced   bool    `json:"reduced_mode"`
	Passes    int     `json:"passes"`
	History   string  `json:"history"`
	Prefixes  int     `json:"prefixes"`
	Rechecked int     `json:"rechecked,omitempty"` // hosts of the previous scan probed again at the end
	Recovered int     `json:"recovered,omitempty"` // of those, the ones that answered (kept)
	FirstScan bool    `json:"first_scan"`
}

type job struct {
	runID   int64
	asn     int
	cancel  context.CancelFunc
	stopped atomic.Bool
	mu      sync.Mutex
	prog    Progress
}

func (j *job) setProg(f func(p *Progress)) {
	j.mu.Lock()
	f(&j.prog)
	j.mu.Unlock()
}

func (j *job) progress() Progress {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.prog
}

type Manager struct {
	st   *store.Store
	w    *output.Writer
	log  *log.Logger
	wake chan struct{}

	mu  sync.Mutex
	cur *job

	egMu  sync.Mutex
	eg    probe.Egress
	egErr error
	egKey string
}

func NewManager(st *store.Store, w *output.Writer, lg *log.Logger) *Manager {
	return &Manager{st: st, w: w, log: lg, wake: make(chan struct{}, 1)}
}

func (m *Manager) Wake() {
	select {
	case m.wake <- struct{}{}:
	default:
	}
}

// Current returns the progress of the active scan, if any.
func (m *Manager) Current() (Progress, bool) {
	m.mu.Lock()
	j := m.cur
	m.mu.Unlock()
	if j == nil {
		return Progress{}, false
	}
	return j.progress(), true
}

// Stop stops the given scan if it is running.
func (m *Manager) Stop(runID int64) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.cur != nil && m.cur.runID == runID {
		m.cur.stopped.Store(true)
		m.cur.cancel()
		return true
	}
	return false
}

// Egress detects (or returns the cached, max 5 min) egress path.
func (m *Manager) Egress(ctx context.Context, setting string, fresh bool) (probe.Egress, error) {
	m.egMu.Lock()
	defer m.egMu.Unlock()
	if !fresh && m.egKey == setting && time.Since(m.eg.At) < 5*time.Minute && m.egErr == nil {
		return m.eg, nil
	}
	eg, err := probe.DetectEgress(ctx, setting)
	if err != nil {
		eg.At = time.Now()
	}
	m.eg, m.egErr, m.egKey = eg, err, setting
	return eg, err
}

// CachedEgress returns the last detection without probing.
func (m *Manager) CachedEgress() (probe.Egress, error, bool) {
	m.egMu.Lock()
	defer m.egMu.Unlock()
	return m.eg, m.egErr, m.egKey != ""
}

// egressVerified records a successful watchdog check, so 'status' shows when
// the egress was last confirmed and not only when it was first detected.
func (m *Manager) egressVerified(eg probe.Egress, at time.Time) {
	m.egMu.Lock()
	defer m.egMu.Unlock()
	if m.egErr == nil && m.eg.Key() == eg.Key() {
		m.eg.At = at
	}
}

// Loop runs queued scans, one at a time.
func (m *Manager) Loop(ctx context.Context) {
	for {
		if ctx.Err() != nil {
			return
		}
		runs, err := m.st.RunsByStatus("queued")
		if err != nil {
			m.log.Printf("queue: %v", err)
		}
		if len(runs) == 0 {
			select {
			case <-ctx.Done():
				return
			case <-m.wake:
			case <-time.After(10 * time.Second):
			}
			continue
		}
		m.execute(ctx, runs[0])
	}
}

func (m *Manager) execute(ctx context.Context, run store.Run) {
	jctx, cancel := context.WithCancel(ctx)
	defer cancel()
	j := &job{runID: run.ID, asn: run.ASN, cancel: cancel}
	j.prog = Progress{RunID: run.ID, ASN: run.ASN, Status: "running", Phase: "preparing"}
	m.mu.Lock()
	m.cur = j
	m.mu.Unlock()
	defer func() {
		m.mu.Lock()
		m.cur = nil
		m.mu.Unlock()
	}()

	m.log.Printf("scan #%d AS%d: start (pass %d, cursor %d)", run.ID, run.ASN, run.Pass, run.Cursor)
	err := m.scan(jctx, j, run)
	switch {
	case err == nil:
		m.st.SetRunStatus(run.ID, "done", "")
		m.log.Printf("scan #%d AS%d: done", run.ID, run.ASN)
	case j.stopped.Load():
		m.st.SetRunStatus(run.ID, "stopped", "stopped by the user")
		m.log.Printf("scan #%d AS%d: stopped", run.ID, run.ASN)
	case ctx.Err() != nil:
		// Service shutdown: it stays "running" and resumes on the next start.
		m.log.Printf("scan #%d AS%d: interrupted by shutdown, will resume", run.ID, run.ASN)
	default:
		m.st.SetRunStatus(run.ID, "failed", err.Error())
		m.log.Printf("scan #%d AS%d: error: %v", run.ID, run.ASN, err)
	}
}

// tracker keeps the "low-water mark": the highest index such that every
// earlier index is settled. That is what gets stored as the resume point.
type tracker struct {
	mu   sync.Mutex
	set  map[uint64]struct{}
	low  uint64
	done uint64
}

func newTracker(start uint64) *tracker { return &tracker{set: map[uint64]struct{}{}, low: start} }

func (t *tracker) mark(i uint64) {
	t.mu.Lock()
	t.done++
	if i == t.low {
		t.low++
		for {
			if _, ok := t.set[t.low]; !ok {
				break
			}
			delete(t.set, t.low)
			t.low++
		}
	} else if i > t.low {
		t.set[i] = struct{}{}
	}
	t.mu.Unlock()
}

func (t *tracker) state() (low, done uint64) {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.low, t.done
}

type dbMsg struct {
	obs  *store.Obs
	pass int
	low  uint64
	ckpt bool
}

func toStore(o probe.Obs) store.Obs {
	s := store.Obs{
		IP: cidr.IPStr(o.IP), Probe: o.Probe, State: o.State, TTL: int(o.TTL), Win: int(o.Win),
		RTTus: o.RTT.Microseconds(), Opts: o.Opts, TS: o.TS.Unix(),
	}
	if o.Src != 0 {
		s.Src = cidr.IPStr(o.Src)
	}
	return s
}

func fromStore(s store.Obs) (probe.Obs, bool) {
	ip, ok := cidr.ParseIP(s.IP)
	if !ok {
		return probe.Obs{}, false
	}
	o := probe.Obs{IP: ip, Probe: s.Probe, State: s.State, TTL: uint8(s.TTL), Win: uint16(s.Win),
		RTT: time.Duration(s.RTTus) * time.Microsecond, Opts: s.Opts, TS: time.Unix(s.TS, 0)}
	if s.Src != "" {
		o.Src, _ = cidr.ParseIP(s.Src)
	}
	return o, true
}

func (m *Manager) scan(ctx context.Context, j *job, run store.Run) error {
	var p Params
	if err := json.Unmarshal([]byte(run.Params), &p); err != nil {
		return fmt.Errorf("parameters: %w", err)
	}
	var prefixes []cidr.Prefix
	for _, s := range p.Prefixes {
		if pp, err := cidr.ParsePrefix(s); err == nil {
			prefixes = append(prefixes, pp)
		}
	}
	if len(prefixes) == 0 {
		return errors.New("the AS has no prefixes")
	}
	tree := cidr.Tree(prefixes)
	space := cidr.NewSpace(prefixes)
	perm := cidr.Perm{N: space.N, A: p.PermA, B: p.PermB}
	wait, _ := time.ParseDuration(p.Wait)
	timeout, _ := time.ParseDuration(p.Timeout)

	j.setProg(func(pr *Progress) { pr.Phase = "detecting egress"; pr.Total = space.N; pr.Passes = p.Passes })
	eg, err := m.Egress(ctx, p.Egress, true)
	if err != nil {
		return err
	}
	// A scan is locked to the egress it started with: never resume a Tor scan
	// on a direct route (or the other way round).
	if p.EgressKey != "" && p.EgressKey != eg.Key() {
		return fmt.Errorf("egress changed since this scan started (was %s, now %s): refusing to continue; restore it, or accept the new one with 'scan resume #%d -f'",
			p.EgressKey, eg.Key(), run.ID)
	}
	if p.EgressKey == "" {
		p.EgressKey = eg.Key()
		if err := m.st.SetRunParams(run.ID, p); err != nil {
			return err
		}
	}
	plan := probe.Plan{Ports: p.Ports, AckPort: p.AckPort, Canary: p.Canary, ICMP: p.ICMP,
		Rate: p.Rate, Wait: wait, Timeout: timeout, Threads: p.Threads}
	if eg.Reduced() {
		plan.ICMP, plan.AckPort = false, 0
	}
	if eg.Mode != probe.ModeDirect {
		// Through Tor (transparent gateway) or a SOCKS5 proxy: respect its
		// limits, fewer connections, slower, longer timeouts.
		plan.Rate, plan.Threads = p.ProxyRate, p.ProxyThreads
		if d, err := time.ParseDuration(p.ProxyTimeout); err == nil {
			plan.Timeout = d
		}
	}
	checkEvery, _ := time.ParseDuration(p.EgressCheck)
	if checkEvery < 2*time.Second {
		checkEvery = 15 * time.Second
	}
	// From here on ctx is also cancelled by the egress watchdog.
	outer := ctx
	ctx, abortScan := context.WithCancel(outer)
	defer abortScan()
	eng, err := probe.New(eg, plan, space)
	if err != nil {
		return err
	}
	engClosed := false
	closeEng := func() {
		if !engClosed {
			engClosed = true
			eng.Close()
		}
	}
	defer closeEng()
	if err := m.st.StartRun(run.ID, eg.String()); err != nil {
		return err
	}
	run, _ = m.st.GetRun(run.ID)
	startedAt := time.Unix(run.Started, 0)
	j.setProg(func(pr *Progress) { pr.Egress = eg.String() })

	// In-memory state (rebuilt from the DB when resuming).
	var mu sync.Mutex
	hosts := map[uint32]*analyze.Host{}
	addObs := func(o probe.Obs) bool {
		h := hosts[o.IP]
		if h == nil {
			h = &analyze.Host{IP: o.IP, Obs: map[string]probe.Obs{}}
			hosts[o.IP] = h
		}
		if _, dup := h.Obs[o.Probe]; dup {
			return false
		}
		h.Obs[o.Probe] = o
		return true
	}
	prev, err := m.st.LoadObs(run.ID)
	if err != nil {
		return err
	}
	for _, s := range prev {
		if o, ok := fromStore(s); ok {
			addObs(o)
		}
	}
	blocks := map[uint32]*analyze.Block{}
	for b, n := range space.Blocks() {
		blocks[b] = &analyze.Block{Total: n}
	}
	pass := run.Pass
	if pass < 1 {
		pass = 1
	}
	start := uint64(run.Cursor)
	if start > space.N {
		start = space.N
	}
	settledUpTo := start
	if pass > 1 {
		settledUpTo = space.N
	}
	for i := uint64(0); i < settledUpTo; i++ {
		blocks[space.At(perm.At(i))>>8].Settled++
	}
	aparams := analyze.Params{Ratio: p.FWRatio, MinSample: p.FWMin}

	// DB writer: batched observations + in-order checkpoints.
	dbCh := make(chan dbMsg, 16384)
	dbDone := make(chan struct{})
	go func() {
		defer close(dbDone)
		var batch []store.Obs
		var ck *dbMsg
		flush := func() {
			if len(batch) == 0 && ck == nil {
				return
			}
			tx, err := m.st.DB.Begin()
			if err != nil {
				m.log.Printf("bd: %v", err)
				return
			}
			if err := m.st.InsertObs(tx, run.ID, batch); err != nil {
				m.log.Printf("bd obs: %v", err)
			}
			if ck != nil {
				m.st.Checkpoint(tx, run.ID, ck.pass, int64(ck.low))
			}
			if err := tx.Commit(); err != nil {
				m.log.Printf("bd commit: %v", err)
				return
			}
			batch, ck = batch[:0], nil
		}
		t := time.NewTicker(500 * time.Millisecond)
		defer t.Stop()
		for {
			select {
			case msg, ok := <-dbCh:
				if !ok {
					flush()
					return
				}
				if msg.ckpt {
					c := msg
					ck = &c
					flush()
				} else {
					batch = append(batch, *msg.obs)
					if len(batch) >= 5000 {
						flush()
					}
				}
			case <-t.C:
				flush()
			}
		}
	}()

	// Engine results consumer.
	var trMu sync.Mutex
	var tr *tracker
	curPass := pass
	quit := make(chan struct{})
	consDone := make(chan struct{})
	go func() {
		defer close(consDone)
		for {
			select {
			case <-quit:
				return
			case o := <-eng.Results():
				if o.Probe == probe.ProbeDone {
					trMu.Lock()
					t, cp := tr, curPass
					trMu.Unlock()
					if cp == 1 {
						mu.Lock()
						if b := blocks[o.IP>>8]; b != nil {
							b.Settled++
						}
						mu.Unlock()
					}
					if t != nil {
						t.mark(o.Idx)
					}
					continue
				}
				mu.Lock()
				fresh := addObs(o)
				mu.Unlock()
				if fresh {
					s := toStore(o)
					dbCh <- dbMsg{obs: &s}
				}
			}
		}
	}()

	// Live (hot) writing of the results tree.
	writeTree := func(final bool) ([]output.HostInfo, []output.HostInfo) {
		mu.Lock()
		verdicts := analyze.Analyze(hosts, blocks, aparams, final)
		var alive, filtered []output.HostInfo
		for ip, v := range verdicts {
			if v.State != analyze.Alive && v.State != analyze.Filtered {
				continue
			}
			cp := &analyze.Host{IP: ip, Obs: make(map[string]probe.Obs, len(hosts[ip].Obs))}
			for k, o := range hosts[ip].Obs {
				cp.Obs[k] = o
			}
			hi := output.HostInfo{IP: ip, V: v, H: cp}
			if v.State == analyze.Alive {
				alive = append(alive, hi)
			} else {
				filtered = append(filtered, hi)
			}
		}
		mu.Unlock()
		sort.Slice(alive, func(a, b int) bool { return alive[a].IP < alive[b].IP })
		sort.Slice(filtered, func(a, b int) bool { return filtered[a].IP < filtered[b].IP })
		j.setProg(func(pr *Progress) { pr.Alive, pr.Filtered = len(alive), len(filtered) })
		return alive, filtered
	}
	scanInfo := func(status string) output.ScanInfo {
		return output.ScanInfo{RunID: run.ID, Status: status, Egress: eg.String(), Reduced: eg.Reduced(),
			Started: startedAt, Updated: time.Now()}
	}
	// Until this scan ends, the files keep what the last complete scan
	// confirmed: a host only leaves alives.txt when a finished scan no longer
	// sees it, so whoever reads them mid-scan never gets a partial list.
	var prevAlive []store.Result
	var prevID int64
	if pr, ok := m.st.LatestDone(run.ASN, run.ID); ok {
		prevAlive, _ = m.st.Results(pr.ID, analyze.Alive)
		prevID = pr.ID
	}
	// Their observations, so their metadata keeps what was measured then.
	prevHosts := map[uint32]*analyze.Host{}
	if len(prevAlive) > 0 {
		want := map[uint32]bool{}
		for _, r := range prevAlive {
			if ip, ok := cidr.ParseIP(r.IP); ok {
				want[ip] = true
			}
		}
		if obs, err := m.st.LoadObs(prevID); err == nil {
			for _, s := range obs {
				o, ok := fromStore(s)
				if !ok || !want[o.IP] {
					continue
				}
				h := prevHosts[o.IP]
				if h == nil {
					h = &analyze.Host{IP: o.IP, Obs: map[string]probe.Obs{}}
					prevHosts[o.IP] = h
				}
				h.Obs[o.Probe] = o
			}
		}
	}
	firstSeen, _ := m.st.FirstSeen(run.ASN)
	live := func(alive, filtered []output.HostInfo) []output.HostInfo {
		have := map[uint32]bool{}
		for _, h := range alive {
			have[h.IP] = true
		}
		for _, h := range filtered {
			have[h.IP] = true
		}
		out := append([]output.HostInfo(nil), alive...)
		for _, r := range prevAlive {
			ip, ok := cidr.ParseIP(r.IP)
			if !ok || have[ip] {
				continue
			}
			out = append(out, output.HostInfo{IP: ip, V: analyze.Verdict{State: analyze.Alive, Conf: "unconfirmed",
				Reason: fmt.Sprintf("%s (scan #%d; not seen again yet by scan #%d)", r.Reason, prevID, run.ID)},
				H: prevHosts[ip]})
		}
		for i := range out {
			if out[i].FirstSeen == 0 {
				out[i].FirstSeen = firstSeen[cidr.IPStr(out[i].IP)]
			}
		}
		sort.Slice(out, func(a, b int) bool { return out[a].IP < out[b].IP })
		return out
	}
	hotStop := make(chan struct{})
	hotDone := make(chan struct{})
	go func() {
		defer close(hotDone)
		t := time.NewTicker(5 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-hotStop:
				return
			case <-t.C:
				alive, filtered := writeTree(false)
				if err := m.w.WriteTree(run.ASN, tree, live(alive, filtered), filtered, scanInfo("running")); err != nil {
					m.log.Printf("live write: %v", err)
				}
			}
		}
	}()

	// Periodic checkpoints.
	ckStop := make(chan struct{})
	ckDone := make(chan struct{})
	go func() {
		defer close(ckDone)
		t := time.NewTicker(2 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-ckStop:
				return
			case <-t.C:
				trMu.Lock()
				tt, cp := tr, curPass
				trMu.Unlock()
				if tt != nil {
					low, _ := tt.state()
					dbCh <- dbMsg{ckpt: true, pass: cp, low: low}
				}
			}
		}
	}()

	// Egress watchdog: if the path changes (e.g. Tor turned on/off) or
	// connectivity drops, abort and roll back to the last verified point.
	var wdMu sync.Mutex
	var egressErr error
	goodAt := time.Now()
	goodPass, goodLow := pass, start
	wdCtx, wdCancel := context.WithCancel(outer)
	wdDone := make(chan struct{})
	go func() {
		defer close(wdDone)
		t := time.NewTicker(checkEvery)
		defer t.Stop()
		for {
			select {
			case <-wdCtx.Done():
				return
			case <-t.C:
			}
			at := time.Now()
			trMu.Lock()
			tt, cp := tr, curPass
			trMu.Unlock()
			var low uint64
			if tt != nil {
				low, _ = tt.state()
			}
			vctx, cancel := context.WithTimeout(wdCtx, 20*time.Second)
			err := probe.Verify(vctx, eg)
			cancel()
			if wdCtx.Err() != nil {
				return // shutting down or stopped: not an egress problem
			}
			wdMu.Lock()
			if err != nil {
				egressErr = err
				wdMu.Unlock()
				m.log.Printf("scan #%d AS%d: %v: aborting", run.ID, run.ASN, err)
				abortScan()
				return
			}
			if tt != nil {
				goodAt, goodPass, goodLow = at, cp, low
			}
			wdMu.Unlock()
			m.egressVerified(eg, at)
		}
	}()

	shutdown := func() {
		wdCancel()
		<-wdDone
		close(ckStop)
		<-ckDone
		close(hotStop)
		<-hotDone
		closeEng()
		close(quit)
		<-consDone
		trMu.Lock()
		tt, cp := tr, curPass
		trMu.Unlock()
		if tt != nil {
			low, _ := tt.state()
			dbCh <- dbMsg{ckpt: true, pass: cp, low: low}
		}
		close(dbCh)
		<-dbDone
	}

	// Sending: one full pass, then passes over silent IPs only.
	hasEvidence := func(ip uint32) bool {
		mu.Lock()
		defer mu.Unlock()
		h := hosts[ip]
		if h == nil {
			return false
		}
		for k := range h.Obs {
			if k != probe.ProbeUnreach {
				return true
			}
		}
		return false
	}
	type sendErrer interface{ SendErr() error }
	sessionStart := time.Now()
	var sentIPs atomic.Uint64
	var progStart uint64   // guarded by trMu
	passAt := sessionStart // guarded by trMu: when the current pass started
	progTotal := space.N   // guarded by trMu: IPs of the current phase
	ppi := float64(plan.PacketsPerIP())
	if eg.Reduced() {
		ppi = float64(len(plan.Ports))
		if plan.Canary != 0 {
			ppi++
		}
	}
	// Progress by time, not by IPs sent: through Tor or on a slow second pass
	// minutes can go by between batches of IPs.
	progStop := make(chan struct{})
	go func() {
		tk := time.NewTicker(time.Second)
		defer tk.Stop()
		for {
			select {
			case <-progStop:
				return
			case <-tk.C:
				trMu.Lock()
				t, st, at, total := tr, progStart, passAt, progTotal
				trMu.Unlock()
				if t != nil {
					m.updateProg(j, t, st, total, sessionStart, at, sentIPs.Load(), ppi, conns(eng))
				}
			}
		}
	}()
	// recheck probes once more the hosts that were alive in the last complete
	// scan and gave no sign in this one, before they are dropped: through Tor
	// an answer can be lost (a slow circuit, a bad exit), and by the end of
	// the scan the gateway is usually on another circuit. Those that answer
	// stay; the rest are really gone.
	var rechecked []uint32
	recheck := func() error {
		if len(prevAlive) == 0 {
			return nil
		}
		mu.Lock()
		verdicts := analyze.Analyze(hosts, blocks, aparams, true)
		var lost []uint32
		for _, r := range prevAlive {
			ip, ok := cidr.ParseIP(r.IP)
			if !ok || !space.Contains(ip) {
				continue
			}
			if v, seen := verdicts[ip]; seen && (v.State == analyze.Alive || v.State == analyze.Filtered) {
				continue
			}
			lost = append(lost, ip)
		}
		mu.Unlock()
		rechecked = lost
		if len(lost) == 0 {
			return nil
		}
		t := newTracker(0)
		trMu.Lock()
		tr, curPass, progStart, passAt, progTotal = t, p.Passes+1, 0, time.Now(), uint64(len(lost))
		at := passAt
		trMu.Unlock()
		phase := fmt.Sprintf("rechecking %d hosts of scan #%d", len(lost), prevID)
		j.setProg(func(pr *Progress) { pr.Phase = phase })
		m.log.Printf("scan #%d AS%d: %s that gave no sign this time", run.ID, run.ASN, phase)
		for i, ip := range lost {
			if err := eng.Probe(ctx, uint64(i), ip); err != nil {
				return err
			}
		}
		for {
			_, done := t.state()
			m.updateProg(j, t, 0, uint64(len(lost)), sessionStart, at, sentIPs.Load(), ppi, conns(eng))
			if done >= uint64(len(lost)) {
				return nil
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(200 * time.Millisecond):
			}
		}
	}
	runErr := func() error {
		for ; pass <= p.Passes; pass++ {
			t := newTracker(start)
			trMu.Lock()
			tr, curPass, progStart, passAt = t, pass, start, time.Now()
			at := passAt
			trMu.Unlock()
			phase := "scanning"
			if p.Passes > 1 {
				phase = fmt.Sprintf("pass %d/%d", pass, p.Passes)
			}
			j.setProg(func(pr *Progress) { pr.Phase, pr.Pass = phase, pass })
			for i := start; i < space.N; i++ {
				ip := space.At(perm.At(i))
				if pass > 1 && hasEvidence(ip) {
					t.mark(i)
					continue
				}
				if err := eng.Probe(ctx, i, ip); err != nil {
					return err
				}
				if n := sentIPs.Add(1); n%256 == 0 {
					if se, ok := eng.(sendErrer); ok {
						if err := se.SendErr(); err != nil {
							return err
						}
					}
				}
			}
			for {
				_, done := t.state()
				m.updateProg(j, t, start, space.N, sessionStart, at, sentIPs.Load(), ppi, conns(eng))
				if done >= space.N-start {
					break
				}
				select {
				case <-ctx.Done():
					return ctx.Err()
				case <-time.After(200 * time.Millisecond):
				}
			}
			start = 0
			if pass < p.Passes {
				trMu.Lock()
				tr = newTracker(0)
				curPass = pass + 1
				progStart = 0
				trMu.Unlock()
			}
		}
		return recheck()
	}()
	close(progStop)
	if runErr == nil {
		trMu.Lock()
		tr, curPass = nil, p.Passes+1
		trMu.Unlock()
		dbCh <- dbMsg{ckpt: true, pass: p.Passes + 1, low: 0}
	}
	shutdown()
	// The scan may have ended *because* the egress died: through a dead proxy
	// every connection fails at once and the last IPs look silent. Check once
	// more before trusting the result.
	if runErr == nil && outer.Err() == nil {
		wdMu.Lock()
		already := egressErr != nil
		wdMu.Unlock()
		if !already {
			vctx, cancel := context.WithTimeout(outer, 20*time.Second)
			err := probe.Verify(vctx, eg)
			cancel()
			if err != nil && outer.Err() == nil {
				wdMu.Lock()
				egressErr = err
				wdMu.Unlock()
				m.log.Printf("scan #%d AS%d: %v at the end of the scan: not trusting its last part", run.ID, run.ASN, err)
			}
		}
	}
	wdMu.Lock()
	eErr, gAt, gPass, gLow := egressErr, goodAt, goodPass, goodLow
	wdMu.Unlock()
	if eErr != nil {
		// Replies received after the last verified point may come from the
		// new path (e.g. a Tor gateway answering for everyone): discard them.
		n, err := m.st.RollbackRun(run.ID, gAt.Unix(), gPass, int64(gLow))
		if err != nil {
			m.log.Printf("scan #%d: rollback: %v", run.ID, err)
		}
		if prev, err := m.st.LoadObs(run.ID); err == nil {
			mu.Lock()
			for k := range hosts {
				delete(hosts, k)
			}
			for _, s := range prev {
				if o, ok := fromStore(s); ok {
					addObs(o)
				}
			}
			mu.Unlock()
		}
		alive, filtered := writeTree(false)
		m.w.WriteTree(run.ASN, tree, live(alive, filtered), filtered, scanInfo("interrupted"))
		return fmt.Errorf("%v; scan aborted, %d observations since %s discarded (scan resume #%d once the egress is back)",
			eErr, n, gAt.Format("15:04:05"), run.ID)
	}
	if runErr != nil {
		alive, filtered := writeTree(false)
		m.w.WriteTree(run.ASN, tree, live(alive, filtered), filtered, scanInfo("interrupted"))
		return runErr
	}

	// ---- wrap-up: final verdicts, diffs, history ----
	j.setProg(func(pr *Progress) { pr.Phase = "analyzing" })
	alive, filtered := writeTree(true)
	var res []store.Result
	for _, h := range alive {
		res = append(res, store.Result{IP: cidr.IPStr(h.IP), Verdict: analyze.Alive, Reason: h.V.Reason})
	}
	for _, h := range filtered {
		res = append(res, store.Result{IP: cidr.IPStr(h.IP), Verdict: analyze.Filtered, Reason: h.V.Reason})
	}
	if err := m.st.SaveResults(run.ID, res); err != nil {
		return err
	}
	first, _ := m.st.FirstSeen(run.ASN)
	for i := range alive {
		alive[i].FirstSeen = first[cidr.IPStr(alive[i].IP)]
	}
	var added, removed []string
	stats := Stats{Targets: space.N, Alive: len(alive), Filtered: len(filtered), Egress: eg.String(), ExitIP: eg.ExitIP, Tor: eg.IsTor,
		Reduced: eg.Reduced(), Passes: p.Passes, Prefixes: len(prefixes)}
	cur := map[string]bool{}
	for _, h := range alive {
		cur[cidr.IPStr(h.IP)] = true
	}
	stats.Rechecked = len(rechecked)
	for _, ip := range rechecked {
		if cur[cidr.IPStr(ip)] {
			stats.Recovered++
		}
	}
	if stats.Rechecked > 0 {
		m.log.Printf("scan #%d AS%d: recheck: %d of %d hosts of the previous scan answered the second time", run.ID, run.ASN, stats.Recovered, stats.Rechecked)
	}
	if prevRun, ok := m.st.LatestDone(run.ASN, run.ID); ok {
		stats.PrevRun = prevRun.ID
		prevRes, _ := m.st.Results(prevRun.ID, analyze.Alive)
		old := map[string]bool{}
		for _, r := range prevRes {
			old[r.IP] = true
			if !cur[r.IP] {
				removed = append(removed, r.IP)
			}
		}
		for ip := range cur {
			if !old[ip] {
				added = append(added, ip)
			}
		}
	} else {
		stats.FirstScan = true
		for ip := range cur {
			added = append(added, ip)
		}
	}
	sortIPs(added)
	sortIPs(removed)
	stats.Added, stats.Removed = len(added), len(removed)
	end := time.Now()
	stats.Duration = end.Sub(startedAt).Seconds()
	if el := time.Since(sessionStart).Seconds(); el > 0 {
		stats.Rate = float64(sentIPs.Load()) * ppi / el
	}
	if err := m.w.WriteTree(run.ASN, tree, alive, filtered, scanInfo("done")); err != nil {
		return err
	}
	hist, err := m.w.Final(run.ASN, run.ID, startedAt, alive, added, removed, stats)
	if err != nil {
		return err
	}
	stats.History = hist
	j.setProg(func(pr *Progress) { pr.Phase = "done"; pr.Done = pr.Total })
	return m.st.SetRunStats(run.ID, stats)
}

// conns is the number of connections the engine allows now (0 when fixed).
func conns(eng probe.Engine) int {
	if c, ok := eng.(interface{ Concurrency() int }); ok {
		return c.Concurrency()
	}
	return 0
}

// updateProg publishes progress. The rate is over the whole session; the ETA
// is for the current pass, from its own start (earlier passes would skew it).
func (m *Manager) updateProg(j *job, t *tracker, start, total uint64, since, passAt time.Time, sent uint64, ppi float64, conns int) {
	_, done := t.state()
	el := time.Since(since).Seconds()
	pel := time.Since(passAt).Seconds()
	rate := 0.0
	if el > 0 {
		rate = float64(sent) * ppi / el
	}
	d := start + done
	eta := 0.0
	if d > start && pel > 0 {
		eta = pel / float64(done) * float64(total-d)
	}
	j.setProg(func(pr *Progress) {
		pr.Done, pr.Total, pr.Rate, pr.Elapsed, pr.ETA, pr.Conns = d, total, rate, el, eta, conns
	})
}

func sortIPs(ips []string) {
	sort.Slice(ips, func(a, b int) bool {
		x, _ := cidr.ParseIP(ips[a])
		y, _ := cidr.ParseIP(ips[b])
		return x < y
	})
}
