package daemon

// nmap runs prepared by ASHunter and executed by the service.
//
// A run lives in <AS or prefix folder>/_nmap/<timestamp>/:
//
//	targets.txt        alive IPs given to nmap
//	partN.{xml,nmap,gnmap}  output of attempt N (nmap -oA partN)
//	pending-N.txt      IPs still to do when attempt N started (N > 1)
//	console.log        what nmap printed, all attempts
//	state.json         status, attempts, hosts done / pending
//	nmap.xml           every finished host of every attempt, one valid file
//	proxychains.conf   only when the egress is a SOCKS5 proxy
//
// nmap does not save what it gathered when it dies (network loss, kill,
// reboot): its XML is left without <runstats>. After every attempt ASHunter
// reads the XML, keeps the <host> blocks nmap did close, works out the IPs
// still pending and rebuilds nmap.xml from all the attempts. 'nmap resume'
// then runs the same command on the pending IPs only.

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/giograyhatter-tech/ASHunter/internal/cidr"
	"github.com/giograyhatter-tech/ASHunter/internal/output"
	"github.com/giograyhatter-tech/ASHunter/internal/probe"
)

// NmapPlan is what the console shows before running nmap: input, output and
// a suggested command the user can edit.
type NmapPlan struct {
	Scope   string `json:"scope"`
	Dir     string `json:"dir"`
	Targets string `json:"targets"` // input file of this attempt
	Count   int    `json:"count"`   // IPs in it
	Part    int    `json:"part"`
	Egress  string `json:"egress"`
	Proxy   string `json:"proxy,omitempty"`
	Note    string `json:"note,omitempty"`
	Command string `json:"command"`
}

// NmapStatus is the state of a run as the console follows it.
type NmapStatus struct {
	Dir     string `json:"dir"`
	Scope   string `json:"scope"`
	Status  string `json:"status"` // prepared | running | done | incomplete
	Targets int    `json:"targets"`
	Done    int    `json:"hosts_done"`
	Pending int    `json:"hosts_pending"`
	Result  string `json:"result,omitempty"` // of the last attempt
	XML     string `json:"xml,omitempty"`
	Log     string `json:"log"`
}

type nmapAttempt struct {
	Part    int    `json:"part"`
	Input   string `json:"input"`  // file in the run folder
	Output  string `json:"output"` // -oA base name in the run folder
	Command string `json:"command,omitempty"`
	Started string `json:"started,omitempty"`
	Ended   string `json:"ended,omitempty"`
	Result  string `json:"result,omitempty"` // complete | nmap error: ... | interrupted ... | egress lost: ...
	Hosts   int    `json:"hosts"`            // finished hosts kept from this attempt
	Cutoff  int64  `json:"cutoff,omitempty"` // hosts finished after this (unix) are discarded
}

type nmapState struct {
	Scope     string        `json:"scope"`
	ASN       int           `json:"asn"`
	Status    string        `json:"status"`
	Targets   int           `json:"targets"`
	Done      int           `json:"hosts_done"`
	Pending   int           `json:"hosts_pending"`
	Egress    string        `json:"egress"`
	EgressKey string        `json:"egress_key,omitempty"`
	Attempts  []nmapAttempt `json:"attempts"`
	Updated   string        `json:"updated"`
}

type nmapJob struct {
	cmd *exec.Cmd
	mu  sync.Mutex
	why string // set when the service stops nmap on purpose
}

type nmapRunner struct {
	mu   sync.Mutex
	jobs map[string]*nmapJob
	wg   sync.WaitGroup
}

// ---------------- console commands ----------------

// cmdNmap serves the console's 'nmap' command (hidden protocol):
//
//	__nmap plan [ASN] [prefix]           prepare a run, suggest a command
//	__nmap plan-resume [ASN|dir] [-f]    prepare the next attempt of a run
//	__nmap run <dir>                     run the edited command (in data)
//	__nmap discard <dir>                 drop a prepared attempt
//	__nmap state [ASN|dir]               NmapStatus as JSON
//	__nmap stop [ASN|dir]                stop a running nmap
//	__nmap list [ASN]                    table of runs
func (s *session) cmdNmap(args []string) {
	if len(args) == 0 {
		s.ef("usage: nmap [ASN] [prefix] | nmap list|resume|stop|watch")
		return
	}
	sub, args := args[0], args[1:]
	switch sub {
	case "plan":
		s.nmapPlan(args)
	case "plan-resume":
		s.nmapPlanResume(args)
	case "run":
		s.nmapRun(args)
	case "discard":
		s.nmapDiscard(args)
	case "state":
		dir, err := s.nmapPick(args, "")
		if err != nil {
			s.ef("%v", err)
			return
		}
		st, err := readNmapState(dir)
		if err != nil {
			s.ef("%v", err)
			return
		}
		js, _ := json.Marshal(nmapStatus(dir, st))
		s.pf("%s", js)
	case "stop":
		dir, err := s.nmapPick(args, "running")
		if err != nil {
			s.ef("%v", err)
			return
		}
		if !s.d.nm.stop(dir, "stopped by the user") {
			s.ef("nmap is not running in %s", dir)
			return
		}
		s.pf("Stopping nmap in %s (what it finished is kept: nmap resume)", dir)
	case "list", "ls":
		s.nmapList(args)
	default:
		s.ef("unknown subcommand %q (nmap [ASN] [prefix] | list | resume | stop | watch)", sub)
	}
}

func (s *session) nmapPlan(args []string) {
	asn, rest, err := s.takeASN(args)
	if err != nil {
		s.ef("%v", err)
		return
	}
	if len(rest) > 1 {
		s.ef("usage: nmap [ASN] [prefix]")
		return
	}
	ps, _ := s.asPrefixes(asn)
	if len(ps) == 0 {
		s.ef("AS%d has no prefixes", asn)
		return
	}
	asDir := s.d.w.ASDir(asn)
	scopeDir, scope := asDir, fmt.Sprintf("AS%d", asn)
	if len(rest) == 1 {
		p, err := cidr.ParsePrefix(rest[0])
		if err != nil {
			s.ef("%v", err)
			return
		}
		found := false
		cidr.Walk(cidr.Tree(ps), func(n *cidr.Node, path []string) {
			if n.P == p {
				scopeDir = filepath.Join(append([]string{asDir}, path...)...)
				found = true
			}
		})
		if !found {
			s.ef("%s is not a prefix of AS%d (see 'prefix list')", p, asn)
			return
		}
		scope += " " + p.String()
	}
	ips, err := aliveUnder(scopeDir)
	if err != nil && !os.IsNotExist(err) {
		s.ef("%v", err)
		return
	}
	if len(ips) == 0 {
		s.ef("no alive IPs in %s yet: run 'scan' first", scope)
		return
	}
	// The egress decides how nmap must leave the machine: checked now.
	eg, err := s.d.mgr.Egress(s.ctx, s.d.opt(asn, "egress"), true)
	if err != nil {
		s.ef("egress: %v (nothing prepared)", err)
		return
	}
	dir := filepath.Join(scopeDir, "_nmap", time.Now().Format("20060102-150405"))
	if err := writeLines(filepath.Join(dir, "targets.txt"), ips); err != nil {
		s.ef("%v", err)
		return
	}
	proxy, err := proxyConf(dir, eg)
	if err != nil {
		s.ef("%v", err)
		return
	}
	at := nmapAttempt{Part: 1, Input: "targets.txt", Output: "part1"}
	st := &nmapState{Scope: scope, ASN: asn, Status: "prepared", Targets: len(ips), Pending: len(ips),
		Egress: eg.String(), EgressKey: eg.Key(), Attempts: []nmapAttempt{at}}
	if err := writeNmapState(dir, st); err != nil {
		s.ef("%v", err)
		return
	}
	s.sendPlan(NmapPlan{Scope: scope, Dir: dir, Targets: filepath.Join(dir, at.Input), Count: len(ips), Part: 1,
		Egress: eg.String(), Proxy: proxy, Note: nmapNote(eg), Command: suggestNmap(dir, proxy, eg, at)})
}

func (s *session) nmapPlanResume(args []string) {
	args, force := has(args, "-f")
	dir, err := s.nmapPick(args, "incomplete")
	if err != nil {
		s.ef("%v", err)
		return
	}
	if s.d.nm.running(dir) {
		s.ef("nmap is still running in %s (nmap stop, or nmap watch)", dir)
		return
	}
	st, err := readNmapState(dir)
	if err != nil {
		s.ef("%v", err)
		return
	}
	done := analyzeNmap(dir, st)
	if st.Pending == 0 && st.Status == "done" {
		writeNmapState(dir, st)
		s.ef("nothing pending: the run in %s is complete", dir)
		return
	}
	eg, err := s.d.mgr.Egress(s.ctx, s.d.opt(st.ASN, "egress"), true)
	if err != nil {
		s.ef("egress: %v (nothing prepared)", err)
		return
	}
	if st.EgressKey != "" && st.EgressKey != eg.Key() && !force {
		s.ef("this run started through %s and the egress is now %s; 'nmap resume -f' to continue through the new one", st.Egress, eg)
		return
	}
	proxy, err := proxyConf(dir, eg)
	if err != nil {
		s.ef("%v", err)
		return
	}
	// The last attempt may be a prepared one that never ran: reuse it.
	last := st.Attempts[len(st.Attempts)-1]
	var prev *nmapAttempt
	if last.Started == "" {
		st.Attempts = st.Attempts[:len(st.Attempts)-1]
	}
	for i := len(st.Attempts) - 1; i >= 0; i-- {
		if st.Attempts[i].Command != "" {
			prev = &st.Attempts[i]
			break
		}
	}
	part := len(st.Attempts) + 1
	at := nmapAttempt{Part: part, Input: fmt.Sprintf("pending-%d.txt", part), Output: fmt.Sprintf("part%d", part)}
	pending := pendingIPs(dir, done)
	if part == 1 {
		at.Input = "targets.txt"
	} else if err := writeLines(filepath.Join(dir, at.Input), pending); err != nil {
		s.ef("%v", err)
		return
	}
	st.Attempts = append(st.Attempts, at)
	st.Egress, st.EgressKey = eg.String(), eg.Key()
	if err := writeNmapState(dir, st); err != nil {
		s.ef("%v", err)
		return
	}
	plan := NmapPlan{Scope: st.Scope, Dir: dir, Targets: filepath.Join(dir, at.Input), Count: len(pending), Part: part,
		Egress: eg.String(), Proxy: proxy, Note: nmapNote(eg), Command: suggestNmap(dir, proxy, eg, at)}
	if prev != nil {
		// Same command as last time, on the pending IPs and into a new part.
		oldIn, oldOut := shq(filepath.Join(dir, prev.Input)), shq(filepath.Join(dir, prev.Output))
		if strings.Contains(prev.Command, oldIn) && strings.Contains(prev.Command, oldOut) {
			c := strings.Replace(prev.Command, oldIn, shq(filepath.Join(dir, at.Input)), 1)
			plan.Command = strings.Replace(c, oldOut, shq(filepath.Join(dir, at.Output)), 1)
		} else {
			plan.Note = "the previous command did not use the prepared -iL/-oA paths: this is the default command"
		}
	}
	s.sendPlan(plan)
}

func (s *session) sendPlan(p NmapPlan) {
	js, _ := json.Marshal(p)
	s.pf("%s", js)
}

func (s *session) nmapRun(args []string) {
	if len(args) != 1 || strings.TrimSpace(s.data) == "" {
		s.ef("usage: __nmap run <dir> (command in data)")
		return
	}
	dir, err := s.nmapDir(args[0])
	if err != nil {
		s.ef("%v", err)
		return
	}
	st, err := readNmapState(dir)
	if err != nil {
		s.ef("%v", err)
		return
	}
	if s.d.nm.running(dir) {
		s.ef("nmap is already running in %s", dir)
		return
	}
	i := len(st.Attempts) - 1
	if i < 0 || st.Attempts[i].Started != "" {
		s.ef("nothing prepared in %s (nmap resume)", dir)
		return
	}
	// Check the egress again right before starting: the run must leave the
	// machine the way it was prepared for.
	eg, err := s.d.mgr.Egress(s.ctx, s.d.opt(st.ASN, "egress"), true)
	if err != nil {
		s.ef("egress: %v (nmap not started)", err)
		return
	}
	if st.EgressKey != "" && st.EgressKey != eg.Key() {
		s.ef("the egress changed since the run was prepared (%s → %s): nmap not started", st.Egress, eg)
		return
	}
	command := strings.TrimSpace(s.data)
	st.Attempts[i].Command = command
	st.Attempts[i].Started = time.Now().UTC().Format(time.RFC3339)
	st.Status = "running"
	if err := writeNmapState(dir, st); err != nil {
		s.ef("%v", err)
		return
	}
	if err := s.d.nm.start(s.d, dir, st, eg, command); err != nil {
		st.Attempts[i].Result = "could not start: " + err.Error()
		st.Attempts[i].Ended = st.Attempts[i].Started
		analyzeNmap(dir, st)
		writeNmapState(dir, st)
		s.ef("%v", err)
		return
	}
	s.pf("started")
}

func (s *session) nmapDiscard(args []string) {
	if len(args) != 1 {
		s.ef("usage: __nmap discard <dir>")
		return
	}
	dir, err := s.nmapDir(args[0])
	if err != nil {
		s.ef("%v", err)
		return
	}
	st, err := readNmapState(dir)
	if err != nil {
		s.ef("%v", err)
		return
	}
	n := len(st.Attempts)
	if n == 0 || st.Attempts[n-1].Started != "" {
		return
	}
	if n == 1 {
		// Nothing ever ran here: remove the whole folder.
		os.RemoveAll(dir)
		os.Remove(filepath.Dir(dir))
		return
	}
	os.Remove(filepath.Join(dir, st.Attempts[n-1].Input))
	st.Attempts = st.Attempts[:n-1]
	analyzeNmap(dir, st)
	writeNmapState(dir, st)
}

func (s *session) nmapList(args []string) {
	asn, _, err := s.takeASN(args)
	if err != nil {
		s.ef("%v", err)
		return
	}
	runs := nmapRuns(s.d.w.ASDir(asn))
	if len(runs) == 0 {
		s.pf("No nmap runs in AS%d (nmap [prefix] to start one)", asn)
		return
	}
	base := s.d.w.ASDir(asn) + string(filepath.Separator)
	var rows [][]string
	for _, dir := range runs {
		st, err := readNmapState(dir)
		if err != nil {
			continue
		}
		status := st.Status
		if s.d.nm.running(dir) {
			status = "running"
		}
		res := ""
		if n := len(st.Attempts); n > 0 {
			res = st.Attempts[n-1].Result
		}
		rows = append(rows, []string{strings.TrimPrefix(dir, base), status,
			fmt.Sprintf("%d/%d", st.Done, st.Targets), strconv.Itoa(len(st.Attempts)), res})
	}
	s.table([]string{"RUN", "STATUS", "HOSTS", "PARTS", "LAST ATTEMPT"}, rows)
}

// nmapPick resolves "[ASN] [dir]": an explicit folder, or the most recent
// run of the AS, preferring one in the wanted status.
func (s *session) nmapPick(args []string, want string) (string, error) {
	for _, a := range args {
		if strings.ContainsRune(a, filepath.Separator) || strings.ContainsRune(a, '/') {
			return s.nmapDir(a)
		}
	}
	asn, _, err := s.takeASN(args)
	if err != nil {
		return "", err
	}
	runs := nmapRuns(s.d.w.ASDir(asn))
	if len(runs) == 0 {
		return "", fmt.Errorf("no nmap runs in AS%d", asn)
	}
	if want != "" {
		for i := len(runs) - 1; i >= 0; i-- {
			st, err := readNmapState(runs[i])
			if err != nil {
				continue
			}
			if want == "running" && s.d.nm.running(runs[i]) || want == "incomplete" && (st.Status == "incomplete" || st.Status == "prepared") {
				return runs[i], nil
			}
		}
		return "", fmt.Errorf("no %s nmap run in AS%d (nmap list)", want, asn)
	}
	return runs[len(runs)-1], nil
}

// nmapDir accepts only a run folder of ASHunter.
func (s *session) nmapDir(dir string) (string, error) {
	dir = filepath.Clean(dir)
	base := filepath.Clean(s.d.w.Base) + string(filepath.Separator)
	if !strings.HasPrefix(dir, base) || filepath.Base(filepath.Dir(dir)) != "_nmap" {
		return "", fmt.Errorf("%s is not an nmap folder of ASHunter", dir)
	}
	if _, err := os.Stat(filepath.Join(dir, "state.json")); err != nil {
		return "", fmt.Errorf("%s: no nmap run there", dir)
	}
	return dir, nil
}

// ---------------- runner ----------------

func (r *nmapRunner) running(dir string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	_, ok := r.jobs[dir]
	return ok
}

func (r *nmapRunner) stop(dir, why string) bool {
	r.mu.Lock()
	j, ok := r.jobs[dir]
	r.mu.Unlock()
	if ok {
		j.interrupt(why)
	}
	return ok
}

// interrupt sends SIGINT to nmap (and proxychains), then SIGKILL if it hangs.
func (j *nmapJob) interrupt(why string) {
	j.mu.Lock()
	if j.why == "" {
		j.why = why
	}
	j.mu.Unlock()
	signalGroup(j.cmd, false)
	time.AfterFunc(10*time.Second, func() { signalGroup(j.cmd, true) })
}

func (r *nmapRunner) start(d *Daemon, dir string, st *nmapState, eg probe.Egress, command string) error {
	part := st.Attempts[len(st.Attempts)-1].Part
	logf, err := os.OpenFile(filepath.Join(dir, "console.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	fmt.Fprintf(logf, "### part %d · %s · %s\n$ %s\n", part, time.Now().Format("2006-01-02 15:04:05"), eg, command)
	cmd := exec.Command("/bin/sh", "-c", command)
	cmd.Dir = dir
	cmd.Stdout, cmd.Stderr = logf, logf
	newGroup(cmd)
	if err := cmd.Start(); err != nil {
		logf.Close()
		return err
	}
	j := &nmapJob{cmd: cmd}
	r.mu.Lock()
	if r.jobs == nil {
		r.jobs = map[string]*nmapJob{}
	}
	r.jobs[dir] = j
	r.mu.Unlock()
	d.log.Printf("nmap %s part %d started: %s", dir, part, command)

	check := 15 * time.Second
	if v, err := time.ParseDuration(d.opt(st.ASN, "egress.check")); err == nil && v >= 2*time.Second {
		check = v
	}
	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		defer logf.Close()
		waited := make(chan error, 1)
		go func() { waited <- cmd.Wait() }()

		// Watchdog: same rule as scans. If the egress changes or vanishes,
		// stop nmap; hosts it closed after the last good check are dropped.
		lastGood := time.Now()
		var cutoff int64
		tick := time.NewTicker(check)
		stopping := d.ctx.Done()
		defer tick.Stop()
	loop:
		for {
			select {
			case <-waited:
				break loop
			case <-stopping:
				stopping = nil
				j.interrupt("interrupted: the service stopped")
			case <-tick.C:
				ctx, cancel := context.WithTimeout(d.ctx, check)
				err := probe.Verify(ctx, eg)
				cancel()
				if err == nil {
					lastGood = time.Now()
					continue
				}
				if d.ctx.Err() != nil {
					continue
				}
				if cutoff == 0 {
					cutoff = lastGood.Unix()
					fmt.Fprintf(logf, "\n### ASHunter: egress lost (%v): nmap stopped; hosts finished after %s are discarded\n",
						err, lastGood.Format("15:04:05"))
					j.interrupt("egress lost: " + err.Error())
				}
			}
		}
		// nmap may have finished *because* the egress died: through a dead proxy
		// proxychains turns every pending connection into "refused", nmap marks
		// the ports closed and exits fast, between two watchdog checks. So the
		// egress is checked once more before trusting anything nmap wrote.
		if cutoff == 0 && d.ctx.Err() == nil {
			ctx, cancel := context.WithTimeout(d.ctx, 30*time.Second)
			err := probe.Verify(ctx, eg)
			cancel()
			if err != nil {
				cutoff = lastGood.Unix()
				j.mu.Lock()
				j.why = "egress lost: " + err.Error()
				j.mu.Unlock()
				fmt.Fprintf(logf, "\n### ASHunter: egress lost when nmap ended (%v); hosts finished after %s are discarded\n",
					err, lastGood.Format("15:04:05"))
			}
		}
		r.mu.Lock()
		delete(r.jobs, dir)
		r.mu.Unlock()

		st, err := readNmapState(dir)
		if err != nil {
			d.log.Printf("nmap %s: %v", dir, err)
			return
		}
		a := &st.Attempts[len(st.Attempts)-1]
		a.Ended = time.Now().UTC().Format(time.RFC3339)
		a.Cutoff = cutoff
		j.mu.Lock()
		a.Result = j.why
		j.mu.Unlock()
		analyzeNmap(dir, st)
		if err := writeNmapState(dir, st); err != nil {
			d.log.Printf("nmap %s: %v", dir, err)
		}
		fmt.Fprintf(logf, "### ASHunter: part %d %s · %d/%d hosts done · %d pending\n", a.Part, a.Result, st.Done, st.Targets, st.Pending)
		d.log.Printf("nmap %s part %d: %s (%d/%d hosts)", dir, a.Part, a.Result, st.Done, st.Targets)
	}()
	return nil
}

// recoverNmap marks runs left 'running' by a crash or reboot as interrupted
// and keeps what nmap had finished.
func (d *Daemon) recoverNmap() {
	filepath.WalkDir(d.w.Base, func(path string, e fs.DirEntry, err error) error {
		if err != nil || e.IsDir() || e.Name() != "state.json" || filepath.Base(filepath.Dir(filepath.Dir(path))) != "_nmap" {
			return nil
		}
		dir := filepath.Dir(path)
		st, err := readNmapState(dir)
		if err != nil || st.Status != "running" {
			return nil
		}
		a := &st.Attempts[len(st.Attempts)-1]
		if a.Result == "" {
			a.Result = "interrupted: the service went down"
		}
		if a.Ended == "" {
			a.Ended = time.Now().UTC().Format(time.RFC3339)
		}
		analyzeNmap(dir, st)
		writeNmapState(dir, st)
		d.log.Printf("nmap %s: left running by the previous service, %d/%d hosts kept (nmap resume)", dir, st.Done, st.Targets)
		return nil
	})
}

// ---------------- reading nmap's output ----------------

var (
	hostRe   = regexp.MustCompile(`(?s)<host\s[^>]*>.*?</host>`)
	endRe    = regexp.MustCompile(`endtime="(\d+)"`)
	addrRe   = regexp.MustCompile(`<address addr="([0-9.]+)" addrtype="ipv4"`)
	finRe    = regexp.MustCompile(`<finished\s[^>]*>`)
	exitRe   = regexp.MustCompile(`exit="(\w+)"`)
	errmsgRe = regexp.MustCompile(`errormsg="([^"]*)"`)
	debugRe  = regexp.MustCompile(`<debugging[^>]*/>`)
	runRe    = regexp.MustCompile(`<nmaprun[^>]*>`)
)

// analyzeNmap reads every attempt's XML, decides how each one ended, counts
// finished hosts, works out the pending IPs and rebuilds nmap.xml.
func analyzeNmap(dir string, st *nmapState) map[string]bool {
	targets, _ := readLines(filepath.Join(dir, "targets.txt"))
	done := map[string]bool{}
	type hostXML struct {
		ip    string
		block []byte
	}
	var hosts []hostXML
	var header []byte
	running := false
	for i := range st.Attempts {
		a := &st.Attempts[i]
		if a.Started == "" {
			continue
		}
		if a.Ended == "" {
			running = true
		}
		x, _ := os.ReadFile(filepath.Join(dir, a.Output+".xml"))
		if header == nil {
			if m := debugRe.FindIndex(x); m != nil {
				header = x[:m[1]]
			} else if m := runRe.FindIndex(x); m != nil {
				header = x[:m[1]]
			}
		}
		a.Hosts = 0
		for _, b := range hostRe.FindAll(x, -1) {
			open := b[:bytes.IndexByte(b, '>')+1]
			if a.Cutoff > 0 {
				if m := endRe.FindSubmatch(open); m != nil {
					if t, _ := strconv.ParseInt(string(m[1]), 10, 64); t > a.Cutoff {
						continue
					}
				}
			}
			m := addrRe.FindSubmatch(b)
			if m == nil {
				continue
			}
			ip := string(m[1])
			hosts = append(hosts, hostXML{ip, b})
			done[ip] = true
			a.Hosts++
		}
		complete := false
		if f := finRe.Find(x); f != nil {
			ex := ""
			if m := exitRe.FindSubmatch(f); m != nil {
				ex = string(m[1])
			}
			if ex == "success" && a.Cutoff == 0 {
				complete = true
			} else if a.Result == "" {
				msg := "unknown error"
				if m := errmsgRe.FindSubmatch(f); m != nil {
					msg = string(m[1])
				}
				a.Result = "nmap error: " + msg
			}
		}
		if complete {
			// Every input IP was handled; down ones have no <host> block.
			in, _ := readLines(filepath.Join(dir, a.Input))
			for _, ip := range in {
				done[ip] = true
			}
			if a.Result == "" {
				a.Result = "complete"
			}
		} else if a.Result == "" && a.Ended != "" {
			if len(x) == 0 {
				a.Result = "interrupted: nmap wrote no XML (were -oA/-oX changed?)"
			} else {
				a.Result = "interrupted: nmap ended without finishing its XML"
			}
		}
	}
	st.Done, st.Pending = 0, 0
	for _, ip := range targets {
		if done[ip] {
			st.Done++
		} else {
			st.Pending++
		}
	}
	st.Targets = len(targets)
	switch {
	case running:
		st.Status = "running"
	case len(st.Attempts) == 1 && st.Attempts[0].Started == "":
		st.Status = "prepared"
	case st.Pending == 0:
		st.Status = "done"
	default:
		st.Status = "incomplete"
	}
	if header == nil || len(hosts) == 0 {
		return done
	}
	// One host block per IP (the latest attempt wins), in IP order.
	byIP := map[string][]byte{}
	for _, h := range hosts {
		byIP[h.ip] = h.block
	}
	ips := make([]string, 0, len(byIP))
	for ip := range byIP {
		ips = append(ips, ip)
	}
	sortIPs(ips)
	var b bytes.Buffer
	b.Write(header)
	b.WriteByte('\n')
	for _, ip := range ips {
		b.Write(byIP[ip])
		b.WriteByte('\n')
	}
	now := time.Now()
	exit := "success"
	if st.Status != "done" {
		exit = "error"
	}
	fmt.Fprintf(&b, "<runstats><finished time=\"%d\" timestr=\"%s\" summary=\"%d of %d hosts finished in %d nmap attempts (merged by ASHunter)\" exit=\"%s\"/><hosts up=\"%d\" down=\"0\" total=\"%d\"/></runstats>\n</nmaprun>\n",
		now.Unix(), now.Format(time.ANSIC), st.Done, st.Targets, len(st.Attempts), exit, len(ips), len(ips))
	output.WriteFile(filepath.Join(dir, "nmap.xml"), b.Bytes())
	link := filepath.Join(filepath.Dir(dir), "latest")
	if cur, err := os.Readlink(link); err != nil || cur != filepath.Base(dir) {
		os.Remove(link)
		os.Symlink(filepath.Base(dir), link)
	}
	return done
}

// pendingIPs returns targets.txt minus the hosts already done.
func pendingIPs(dir string, done map[string]bool) []string {
	targets, _ := readLines(filepath.Join(dir, "targets.txt"))
	var out []string
	for _, ip := range targets {
		if !done[ip] {
			out = append(out, ip)
		}
	}
	return out
}

func nmapStatus(dir string, st *nmapState) NmapStatus {
	ns := NmapStatus{Dir: dir, Scope: st.Scope, Status: st.Status, Targets: st.Targets, Done: st.Done,
		Pending: st.Pending, Log: filepath.Join(dir, "console.log")}
	if n := len(st.Attempts); n > 0 {
		ns.Result = st.Attempts[n-1].Result
	}
	if _, err := os.Stat(filepath.Join(dir, "nmap.xml")); err == nil {
		ns.XML = filepath.Join(dir, "nmap.xml")
	}
	return ns
}

// ---------------- helpers ----------------

// suggestNmap is the default command of an attempt. nmap goes out the same
// way the probe does: plain on a direct route, plain with a connect scan
// through a transparent gateway (the gateway does the routing, nothing to
// configure), and through proxychains only for an explicit SOCKS5 proxy.
func suggestNmap(dir, proxy string, eg probe.Egress, a nmapAttempt) string {
	var cmd []string
	switch {
	case eg.Mode == probe.ModeTorTransparent:
		// Connect scan only (no ICMP/UDP/raw through the gateway); few ports
		// and one host per group for the same reasons as through a proxy.
		cmd = []string{"nmap", "-sT", "-sV", "-Pn", "-n", "--top-ports", "100", "--max-hostgroup", "1"}
	case proxy != "":
		// proxychains makes nmap connect one port at a time: one host per
		// group costs no speed and gets every host saved as soon as it is
		// done; the 1000 default ports would take days through Tor.
		cmd = []string{"proxychains4", "-q", "-f", shq(proxy), "nmap", "-sT", "-sV", "-Pn", "-n", "--top-ports", "100", "--max-hostgroup", "1"}
	default:
		cmd = []string{"nmap", "-sV", "-Pn", "-n"}
	}
	cmd = append(cmd, "-iL", shq(filepath.Join(dir, a.Input)), "-oA", shq(filepath.Join(dir, a.Output)))
	return strings.Join(cmd, " ")
}

// nmapNote warns about what nmap can and cannot see through the egress.
func nmapNote(eg probe.Egress) string {
	if eg.Mode == probe.ModeTorTransparent {
		return "through the transparent gateway every TCP connect succeeds, so nmap lists ports as open that are not: trust only the services -sV identifies; ICMP and UDP do not leave in this mode"
	}
	return ""
}

// proxyConf writes a private proxychains config for an explicit SOCKS5 proxy
// (the system one is never touched). Empty in every other mode.
func proxyConf(dir string, eg probe.Egress) (string, error) {
	if eg.Mode != probe.ModeSocks || eg.Socks == nil {
		return "", nil
	}
	host, port, err := net.SplitHostPort(eg.Socks.Addr)
	if err != nil {
		return "", err
	}
	line := fmt.Sprintf("socks5 %s %s", host, port)
	if eg.Socks.User != "" {
		line += " " + eg.Socks.User + " " + eg.Socks.Pass
	}
	conf := "# written by ASHunter for this nmap run\nstrict_chain\nquiet_mode\ntcp_read_time_out 15000\ntcp_connect_time_out 8000\n\n[ProxyList]\n" + line + "\n"
	path := filepath.Join(dir, "proxychains.conf")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	return path, os.WriteFile(path, []byte(conf), 0o600)
}

// nmapRuns lists the run folders under an AS, oldest first.
func nmapRuns(asDir string) []string {
	var runs []string
	filepath.WalkDir(asDir, func(path string, e fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if e.IsDir() && e.Name() == "_history" {
			return filepath.SkipDir
		}
		if !e.IsDir() && e.Name() == "state.json" && filepath.Base(filepath.Dir(filepath.Dir(path))) == "_nmap" {
			runs = append(runs, filepath.Dir(path))
		}
		return nil
	})
	sort.Slice(runs, func(a, b int) bool { return filepath.Base(runs[a]) < filepath.Base(runs[b]) })
	return runs
}

func readNmapState(dir string) (*nmapState, error) {
	b, err := os.ReadFile(filepath.Join(dir, "state.json"))
	if err != nil {
		return nil, err
	}
	var st nmapState
	if err := json.Unmarshal(b, &st); err != nil {
		return nil, fmt.Errorf("%s/state.json: %w", dir, err)
	}
	return &st, nil
}

func writeNmapState(dir string, st *nmapState) error {
	st.Updated = time.Now().UTC().Format(time.RFC3339)
	b, _ := json.MarshalIndent(st, "", "  ")
	return output.WriteFile(filepath.Join(dir, "state.json"), append(b, '\n'))
}

// aliveUnder reads every alives.txt below dir (the folder of an AS or of a
// prefix and all its sub-prefixes), sorted by IP.
func aliveUnder(dir string) ([]string, error) {
	var nums []uint32
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if path != dir && strings.HasPrefix(d.Name(), "_") {
				return filepath.SkipDir
			}
			return nil
		}
		if d.Name() != "alives.txt" {
			return nil
		}
		lines, err := readLines(path)
		for _, l := range lines {
			if ip, ok := cidr.ParseIP(l); ok {
				nums = append(nums, ip)
			}
		}
		return err
	})
	sort.Slice(nums, func(a, b int) bool { return nums[a] < nums[b] })
	ips := make([]string, 0, len(nums))
	for i, n := range nums {
		if i > 0 && n == nums[i-1] {
			continue
		}
		ips = append(ips, cidr.IPStr(n))
	}
	return ips, err
}

func readLines(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if l := strings.TrimSpace(sc.Text()); l != "" {
			out = append(out, l)
		}
	}
	return out, sc.Err()
}

func writeLines(path string, lines []string) error {
	return output.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"))
}

// shq quotes a path for sh only when it needs it.
func shq(s string) string {
	if s != "" && !strings.ContainsAny(s, " \t\n'\"\\$`!*?[]{}()<>|&;#~") {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
