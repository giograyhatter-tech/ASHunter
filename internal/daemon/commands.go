package daemon

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"text/tabwriter"
	"time"

	"github.com/giograyhatter-tech/ASHunter/internal/analyze"
	"github.com/giograyhatter-tech/ASHunter/internal/cidr"
	"github.com/giograyhatter-tech/ASHunter/internal/cli"
	"github.com/giograyhatter-tech/ASHunter/internal/config"
	"github.com/giograyhatter-tech/ASHunter/internal/output"
	"github.com/giograyhatter-tech/ASHunter/internal/probe"
	"github.com/giograyhatter-tech/ASHunter/internal/sched"
	"github.com/giograyhatter-tech/ASHunter/internal/sources"
	"github.com/giograyhatter-tech/ASHunter/internal/store"
)

type session struct {
	d    *Daemon
	ctx  context.Context
	enc  *json.Encoder
	mu   sync.Mutex
	asn  int
	data string
}

func (s *session) send(m Msg) {
	s.mu.Lock()
	s.enc.Encode(m)
	s.mu.Unlock()
}

func (s *session) pf(format string, a ...any) {
	s.send(Msg{T: "out", S: strings.TrimRight(fmt.Sprintf(format, a...), "\n")})
}

func (s *session) ef(format string, a ...any) {
	s.send(Msg{T: "err", S: strings.TrimRight(fmt.Sprintf(format, a...), "\n")})
}

func (s *session) setCtx(asn int) {
	s.asn = asn
	s.send(Msg{T: "ctx", ASN: asn})
}

func (s *session) table(header []string, rows [][]string) {
	var b strings.Builder
	tw := tabwriter.NewWriter(&b, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, strings.Join(header, "\t"))
	seps := make([]string, len(header))
	for i, h := range header {
		seps[i] = strings.Repeat("-", len([]rune(h)))
	}
	fmt.Fprintln(tw, strings.Join(seps, "\t"))
	for _, r := range rows {
		fmt.Fprintln(tw, strings.Join(r, "\t"))
	}
	tw.Flush()
	s.pf("%s", b.String())
}

var asRe = regexp.MustCompile(`(?i)^as(\d+)$`)
var idRe = regexp.MustCompile(`^#(\d+)$`)

// takeASN extracts an "AS123" token from args; falls back to the session context.
func (s *session) takeASN(args []string) (int, []string, error) {
	var rest []string
	asn := 0
	for _, a := range args {
		if m := asRe.FindStringSubmatch(a); m != nil && asn == 0 {
			asn, _ = strconv.Atoi(m[1])
			continue
		}
		rest = append(rest, a)
	}
	if asn == 0 {
		asn = s.asn
	}
	if asn == 0 {
		return 0, rest, fmt.Errorf("no AS selected: pass ASxxxx or run 'use ASxxxx'")
	}
	if !s.d.st.HasAS(asn) {
		return 0, rest, fmt.Errorf("AS%d does not exist (as add AS%d)", asn, asn)
	}
	return asn, rest, nil
}

func takeID(args []string) (int64, []string) {
	var rest []string
	var id int64
	for _, a := range args {
		if m := idRe.FindStringSubmatch(a); m != nil && id == 0 {
			id, _ = strconv.ParseInt(m[1], 10, 64)
			continue
		}
		rest = append(rest, a)
	}
	return id, rest
}

func has(args []string, flag string) ([]string, bool) {
	var rest []string
	found := false
	for _, a := range args {
		if a == flag {
			found = true
			continue
		}
		rest = append(rest, a)
	}
	return rest, found
}

func ago(t time.Time) string { return human(time.Since(t)) + " ago" }

func human(d time.Duration) string {
	if d < 0 {
		d = -d
	}
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%ds", int(d.Seconds()))
	case d < time.Hour:
		return fmt.Sprintf("%dm%02ds", int(d.Minutes()), int(d.Seconds())%60)
	case d < 48*time.Hour:
		return fmt.Sprintf("%dh%02dm", int(d.Hours()), int(d.Minutes())%60)
	}
	return fmt.Sprintf("%dd%02dh", int(d.Hours())/24, int(d.Hours())%24)
}

func fmtTime(unix int64) string {
	if unix == 0 {
		return "-"
	}
	return time.Unix(unix, 0).Format("2006-01-02 15:04")
}

func runStats(r store.Run) Stats {
	var st Stats
	json.Unmarshal([]byte(r.Stats), &st)
	return st
}

func (s *session) exec(line string) {
	args := cli.Split(line)
	if len(args) == 0 {
		return
	}
	cmd, args := strings.ToLower(args[0]), args[1:]
	switch cmd {
	case "help", "?":
		s.cmdHelp(args)
	case "version":
		s.pf("ASHunter %s", config.Version)
	case "status":
		s.cmdStatus()
	case "use":
		s.cmdUse(args)
	case "back":
		s.setCtx(0)
	case "egress":
		s.cmdEgress()
	case "as":
		s.cmdAS(args)
	case "prefix", "prefixes":
		s.cmdPrefix(args)
	case "targets":
		s.cmdTargets(args)
	case "scan", "run":
		s.cmdScan(args)
	case "jobs":
		s.cmdJobs(args)
	case "watch":
		s.cmdWatch()
	case "stats":
		s.cmdStats(args)
	case "results", "hosts":
		s.cmdResults(args)
	case "alives":
		s.cmdAlives(args)
	case "diff":
		s.cmdDiff(args)
	case "schedule", "sched":
		s.cmdSchedule(args)
	case "auto":
		s.cmdAuto(args)
	case "show":
		s.cmdShow(args)
	case "set":
		s.cmdSet(args, false)
	case "setg":
		s.cmdSet(args, true)
	case "unset":
		s.cmdUnset(args, false)
	case "unsetg":
		s.cmdUnset(args, true)
	case "__aslist":
		as, _ := s.d.st.ListAS()
		for _, a := range as {
			s.pf("AS%d", a.ASN)
		}
	case "__crontab":
		s.cmdCrontab(args)
	case "__nmap":
		s.cmdNmap(args)
	default:
		s.ef("unknown command %q (type 'help')", cmd)
	}
}

// ---------------- core ----------------

func (s *session) cmdHelp(args []string) {
	if len(args) > 0 {
		c, ok := cli.Find(strings.ToLower(args[0]))
		if !ok {
			s.ef("unknown command %q", args[0])
			return
		}
		s.pf("%s\n  %s", c.Usage, c.Help)
		if c.Name == "set" || c.Name == "show" {
			s.pf("\nOptions:")
			for _, o := range config.Options {
				s.pf("  %-13s %s (default: %s)", o.Key, o.Desc, o.Default)
			}
		}
		if c.Name == "schedule" {
			s.pf(`
Crontab format:  min hour day-of-month month day-of-week   (e.g. 30 2 * * 1-5)
Shortcuts:       @hourly @daily @weekly @monthly @yearly @every 6h`)
		}
		return
	}
	group := ""
	for _, c := range cli.Commands {
		if c.Group != group {
			group = c.Group
			s.pf("\n%s\n%s", group, strings.Repeat("=", len(group)))
		}
		s.pf("  %-10s %s", c.Name, c.Help)
	}
	s.pf("\nhelp <command> shows usage. Every command also works from bash: ashunter <command>")
}

func (s *session) cmdUse(args []string) {
	if len(args) != 1 {
		s.ef("usage: use <ASN>")
		return
	}
	asn, err := cidr.ParseASN(args[0])
	if err != nil {
		s.ef("%v", err)
		return
	}
	if !s.d.st.HasAS(asn) {
		s.ef("AS%d does not exist (as add AS%d)", asn, asn)
		return
	}
	s.setCtx(asn)
}

func (s *session) cmdStatus() {
	d := s.d
	s.pf("Service     up since %s (%s) · v%s · pid %d", d.started.Format("2006-01-02 15:04"), ago(d.started), config.Version, os.Getpid())
	eg, err, ok := d.mgr.CachedEgress()
	switch {
	case !ok:
		s.pf("Egress      not checked yet (run 'egress')")
	case err != nil:
		s.pf("Egress      ✗ %v", err)
	default:
		mode := "full mode"
		if eg.Reduced() {
			mode = "REDUCED mode"
		}
		s.pf("Egress      %s · %s · %s (checked %s)", eg, mode, eg.Detail, ago(eg.At))
	}
	auto := d.st.KV("auto", "on")
	next := ""
	if scs, _ := d.st.Schedules(0); len(scs) > 0 {
		var best store.Schedule
		for _, sc := range scs {
			if sc.Enabled && sc.Next > 0 && (best.Next == 0 || sc.Next < best.Next) {
				best = sc
			}
		}
		if best.Next > 0 {
			next = fmt.Sprintf(" · next: AS%d at %s", best.ASN, fmtTime(best.Next))
		}
	}
	s.pf("Automatic   %s%s", auto, next)
	if p, ok := d.mgr.Current(); ok {
		s.pf("Scan        #%d AS%d · %s · %s", p.RunID, p.ASN, p.Phase, progLine(p))
	} else {
		s.pf("Scan        none running")
	}
	if q, _ := d.st.RunsByStatus("queued"); len(q) > 0 {
		s.pf("Queue       %d waiting", len(q))
	}
	if runs, _ := d.st.Runs(0, 30); len(runs) > 0 {
		for _, r := range runs {
			if r.Status == "queued" || r.Status == "running" {
				continue
			}
			s.pf("Last        %s", summary(r))
			break
		}
	}
	s.pf("Data        %s · DB %s", d.paths.Data, d.paths.DB)
}

func progLine(p Progress) string {
	pct := 0.0
	if p.Total > 0 {
		pct = float64(p.Done) * 100 / float64(p.Total)
	}
	s := fmt.Sprintf("%.0f%% (%d/%d) · %.0f pps · alive %d · fw %d", pct, p.Done, p.Total, p.Rate, p.Alive, p.Filtered)
	if p.Conns > 0 {
		s += fmt.Sprintf(" · %d conns", p.Conns)
	}
	return s
}

func summary(r store.Run) string {
	st := runStats(r)
	switch r.Status {
	case "done":
		return fmt.Sprintf("✔ #%d AS%d done %s · %d IPs · %d alive (+%d -%d) · %d filtered as firewall · %s · %s",
			r.ID, r.ASN, fmtTime(r.Finished), st.Targets, st.Alive, st.Added, st.Removed, st.Filtered,
			human(time.Duration(st.Duration*float64(time.Second))), st.Egress)
	case "failed":
		return fmt.Sprintf("✗ #%d AS%d failed %s: %s (scan resume #%d)", r.ID, r.ASN, fmtTime(r.Finished), r.Error, r.ID)
	case "stopped":
		return fmt.Sprintf("■ #%d AS%d stopped %s (scan resume #%d)", r.ID, r.ASN, fmtTime(r.Finished), r.ID)
	}
	return fmt.Sprintf("#%d AS%d %s", r.ID, r.ASN, r.Status)
}

func (s *session) cmdEgress() {
	s.pf("Detecting egress...")
	eg, err := s.d.mgr.Egress(s.ctx, s.d.opt(s.asn, "egress"), true)
	if err != nil {
		if eg.Mode != "" {
			s.pf("Mode     %s", eg.Mode)
		}
		s.ef("%v", err)
		return
	}
	// Detection already went through the very path scans will use, so what
	// is printed here is what the next scan gets.
	var engine string
	switch eg.Engine {
	case "raw":
		engine = "raw (full mode: ICMP + SYN + ACK + canary)"
	case "transparent":
		engine = "transparent (TCP only, through the gateway: a port counts when the far end sends data; no ICMP, UDP or raw packets)"
	default:
		engine = "connect (reduced mode: TCP connect to the ports, canary when one answers; no ICMP/ACK)"
	}
	s.pf("Mode     %s", eg.Mode)
	s.pf("Egress   %s", eg)
	if eg.Detail != "" {
		s.pf("         %s", eg.Detail)
	}
	s.pf("Engine   %s", engine)
	tor := "no"
	if eg.IsTor {
		tor = "yes"
	}
	s.pf("Tor      %s", tor)
	if eg.ExitIP == "" {
		s.pf("Exit IP  unknown (check.torproject.org not reachable)")
	}
}

// ---------------- AS cases ----------------

func (s *session) cmdAS(args []string) {
	if len(args) == 0 {
		args = []string{"list"}
	}
	sub, args := strings.ToLower(args[0]), args[1:]
	switch sub {
	case "list", "ls":
		list, err := s.d.st.ListAS()
		if err != nil {
			s.ef("%v", err)
			return
		}
		if len(list) == 0 {
			s.pf("No AS cases yet. Create one: as add AS64500 [name]")
			return
		}
		scs, _ := s.d.st.Schedules(0)
		var rows [][]string
		for _, a := range list {
			ips := s.asIPs(a.ASN)
			last, alive := "-", "-"
			if r, ok := s.d.st.LastDone(a.ASN, 0); ok {
				st := runStats(r)
				last = fmtTime(r.Finished)
				alive = fmt.Sprintf("%d (+%d -%d)", st.Alive, st.Added, st.Removed)
			}
			if r, ok := s.d.st.ActiveRun(a.ASN); ok {
				last = fmt.Sprintf("#%d %s", r.ID, r.Status)
			}
			var specs []string
			for _, sc := range scs {
				if sc.ASN == a.ASN && sc.Enabled {
					specs = append(specs, sc.Spec)
				}
			}
			sch := "-"
			if len(specs) > 0 {
				sch = strings.Join(specs, " | ")
			}
			rows = append(rows, []string{fmt.Sprintf("AS%d", a.ASN), a.Name, strconv.Itoa(a.Prefixes), strconv.FormatUint(ips, 10), last, alive, sch})
		}
		s.table([]string{"AS", "NAME", "PREFIXES", "IPs", "LAST SCAN", "ALIVE", "SCHEDULE"}, rows)
	case "add", "create", "new":
		if len(args) < 1 {
			s.ef("usage: as add <ASN> [name]")
			return
		}
		asn, err := cidr.ParseASN(args[0])
		if err != nil {
			s.ef("%v", err)
			return
		}
		if err := s.d.st.AddAS(asn, strings.Join(args[1:], " ")); err != nil {
			s.ef("%v", err)
			return
		}
		os.MkdirAll(s.d.w.ASDir(asn), 0o755)
		s.setCtx(asn)
		s.pf("AS%d created. Querying prefix sources...", asn)
		s.syncPrefixes(asn)
		s.pf("No scan has been started. When ready: scan")
	case "del", "rm", "delete":
		args, yes := has(args, "-y")
		if len(args) != 1 {
			s.ef("usage: as del <ASN> [-y]")
			return
		}
		asn, err := cidr.ParseASN(args[0])
		if err != nil {
			s.ef("%v", err)
			return
		}
		if !s.d.st.HasAS(asn) {
			s.ef("AS%d does not exist", asn)
			return
		}
		if !yes {
			s.ef("this deletes AS%d and ALL its data; confirm with: as del AS%d -y", asn, asn)
			return
		}
		s.purgeAS(asn)
	case "info":
		asn, _, err := s.takeASN(args)
		if err != nil {
			s.ef("%v", err)
			return
		}
		var a store.AS
		list, _ := s.d.st.ListAS()
		for _, x := range list {
			if x.ASN == asn {
				a = x
			}
		}
		s.pf("AS%d  %s", asn, a.Name)
		s.pf("Created     %s", fmtTime(a.Created))
		s.pf("Prefixes    %d (%d IPs to probe, each once)", a.Prefixes, s.asIPs(asn))
		s.pf("Folder      %s", s.d.w.ASDir(asn))
		if r, ok := s.d.st.LastDone(asn, 0); ok {
			s.pf("Last scan   %s", summary(r))
		}
		if r, ok := s.d.st.ActiveRun(asn); ok {
			s.pf("Active      #%d %s", r.ID, r.Status)
		}
		scs, _ := s.d.st.Schedules(asn)
		for _, sc := range scs {
			state := "on"
			if !sc.Enabled {
				state = "off"
			}
			s.pf("Schedule    #%d %s (%s) next %s", sc.ID, sc.Spec, state, fmtTime(sc.Next))
		}
		var own []string
		for _, o := range config.Options {
			if v, ok := s.d.st.Setting(fmt.Sprintf("AS%d", asn), o.Key); ok {
				own = append(own, o.Key+"="+v)
			}
		}
		if len(own) > 0 {
			s.pf("Options     %s", strings.Join(own, " "))
		}
	default:
		s.ef("usage: %s", mustUsage("as"))
	}
}

// purgeAS removes a case completely: stops its scans, deletes every database
// row (runs, observations, results, prefixes, schedules, options), removes
// its folder tree and compacts the database.
func (s *session) purgeAS(asn int) {
	if r, ok := s.d.st.ActiveRun(asn); ok {
		if r.Status == "running" {
			s.d.mgr.Stop(r.ID)
			s.pf("Stopping scan #%d...", r.ID)
			for i := 0; i < 100; i++ {
				if cur, ok := s.d.mgr.Current(); !ok || cur.RunID != r.ID {
					break
				}
				time.Sleep(200 * time.Millisecond)
			}
		}
		s.d.st.SetRunStatus(r.ID, "stopped", "case deleted")
	}
	if err := s.d.st.DelAS(asn); err != nil {
		s.ef("database: %v", err)
		return
	}
	dir := s.d.w.ASDir(asn)
	if err := os.RemoveAll(dir); err != nil {
		s.ef("files: %v", err)
	}
	s.d.st.Compact()
	s.pf("AS%d deleted: database rows, schedules, options and %s", asn, dir)
	if s.asn == asn {
		s.setCtx(0)
	}
}

func mustUsage(name string) string {
	c, _ := cli.Find(name)
	return c.Usage
}

func (s *session) asPrefixes(asn int) ([]cidr.Prefix, map[string]string) {
	ps, _ := s.d.st.Prefixes(asn)
	var out []cidr.Prefix
	src := map[string]string{}
	for _, p := range ps {
		if pp, err := cidr.ParsePrefix(p.CIDR); err == nil {
			out = append(out, pp)
			src[pp.String()] = p.Source
		}
	}
	return out, src
}

func (s *session) asIPs(asn int) uint64 {
	ps, _ := s.asPrefixes(asn)
	if len(ps) == 0 {
		return 0
	}
	return cidr.NewSpace(ps).N
}

// ---------------- prefixes ----------------

func isAuto(source string) bool {
	return source != "manual" && source != "file" && (strings.Contains(source, "ripe") || strings.Contains(source, "radb"))
}

// syncPrefixes queries the configured sources and adjusts the AS prefixes:
// adds new ones, retires auto-imported ones that disappeared (only if every
// source answered) and never touches manual/file prefixes.
func (s *session) syncPrefixes(asn int) {
	eg, err := s.d.mgr.Egress(s.ctx, s.d.opt(asn, "egress"), false)
	if err != nil {
		s.ef("no egress to query sources: %v", err)
		s.pf("Load ranges manually: prefix add <cidr> | prefix import <file>")
		return
	}
	fetched := map[string][]string{}
	okAll, okAny := true, false
	for _, src := range strings.Split(s.d.opt(asn, "sources"), ",") {
		src = strings.TrimSpace(src)
		var ps []cidr.Prefix
		var err error
		switch src {
		case "ripe":
			ps, err = sources.RIPE(s.ctx, probe.HTTPClient(eg, 45*time.Second), asn)
		case "radb":
			ps, err = sources.RADB(s.ctx, probe.Dialer(eg), asn)
		default:
			continue
		}
		if err != nil {
			s.ef("  %-5s %v", src, err)
			okAll = false
			continue
		}
		okAny = true
		s.pf("  %-5s %d prefixes", src, len(ps))
		for _, p := range ps {
			fetched[p.String()] = append(fetched[p.String()], src)
		}
	}
	if !okAny {
		s.ef("no source answered. Load ranges manually: prefix add <cidr> | prefix import <file>")
		return
	}
	cur, _ := s.d.st.Prefixes(asn)
	curMap := map[string]store.Prefix{}
	for _, p := range cur {
		curMap[p.CIDR] = p
	}
	var added, removed []string
	keys := make([]string, 0, len(fetched))
	for k := range fetched {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, c := range keys {
		src := strings.Join(fetched[c], "+")
		if p, ok := curMap[c]; !ok {
			if ok, _ := s.d.st.AddPrefix(asn, c, src); ok {
				added = append(added, c)
			}
		} else if isAuto(p.Source) && p.Source != src {
			s.d.st.SetPrefixSource(asn, c, src)
		}
	}
	kept := 0
	for _, p := range cur {
		if isAuto(p.Source) && fetched[p.CIDR] == nil {
			if okAll {
				s.d.st.DelPrefix(asn, p.CIDR)
				removed = append(removed, p.CIDR)
			} else {
				kept++
			}
		}
	}
	for i, c := range added {
		if i == 20 {
			s.pf("  ... and %d more", len(added)-20)
			break
		}
		s.pf("  + %s", c)
	}
	for _, c := range removed {
		s.pf("  - %s", c)
	}
	if kept > 0 {
		s.pf("  (%d prefixes no longer reported were kept because a source failed)", kept)
	}
	ps, _ := s.asPrefixes(asn)
	s.pf("Prefixes: +%d -%d · total %d · %d IPs", len(added), len(removed), len(ps), s.asIPs(asn))
}

func (s *session) cmdPrefix(args []string) {
	if len(args) == 0 {
		args = []string{"list"}
	}
	sub, args := strings.ToLower(args[0]), args[1:]
	asn, args, err := s.takeASN(args)
	if err != nil {
		s.ef("%v", err)
		return
	}
	switch sub {
	case "list", "ls", "tree":
		ps, src := s.asPrefixes(asn)
		if len(ps) == 0 {
			s.pf("AS%d has no prefixes: prefix sync | prefix add <cidr> | prefix import <file>", asn)
			return
		}
		tree := cidr.Tree(ps)
		s.pf("%s", output.PrefixTree(tree, func(p cidr.Prefix) string {
			return fmt.Sprintf("[%s] %d IPs", src[p.String()], p.Size())
		}))
		s.pf("%d prefixes · %d unique IPs", len(ps), s.asIPs(asn))
	case "add":
		ps, bad := cidr.Extract(strings.Join(args, " "))
		if len(ps) == 0 {
			s.ef("usage: prefix add <cidr|ip|a.b.c.d-e.f.g.h> ...")
			return
		}
		n := 0
		for _, p := range cidr.Dedup(ps) {
			if ok, _ := s.d.st.AddPrefix(asn, p.String(), "manual"); ok {
				n++
				s.pf("  + %s", p)
			} else {
				s.pf("  = %s (already present)", p)
			}
		}
		for _, b := range bad {
			s.ef("  invalid: %s", b)
		}
		s.pf("%d prefixes added to AS%d", n, asn)
	case "del", "rm":
		ps, _ := cidr.Extract(strings.Join(args, " "))
		for _, p := range ps {
			if ok, _ := s.d.st.DelPrefix(asn, p.String()); ok {
				s.pf("  - %s", p)
			} else {
				s.ef("  %s is not in AS%d", p, asn)
			}
		}
	case "import", "load":
		var ps []cidr.Prefix
		var bad []string
		if s.data != "" {
			ps, bad = cidr.Extract(stripComments(s.data))
		} else if len(args) == 1 {
			var err error
			ps, bad, err = sources.File(args[0])
			if err != nil {
				s.ef("%v", err)
				return
			}
		} else {
			s.ef("usage: prefix import <file>")
			return
		}
		n := 0
		for _, p := range cidr.Dedup(ps) {
			if ok, _ := s.d.st.AddPrefix(asn, p.String(), "file"); ok {
				n++
			}
		}
		s.pf("%d prefixes read, %d new in AS%d", len(cidr.Dedup(ps)), n, asn)
		if len(bad) > 0 {
			s.ef("%d invalid entries ignored (e.g. %s)", len(bad), bad[0])
		}
	case "sync":
		s.syncPrefixes(asn)
	default:
		s.ef("usage: %s", mustUsage("prefix"))
	}
}

func stripComments(text string) string {
	var lines []string
	for _, l := range strings.Split(text, "\n") {
		if i := strings.Index(l, "#"); i >= 0 {
			l = l[:i]
		}
		lines = append(lines, l)
	}
	return strings.Join(lines, "\n")
}

func (s *session) cmdTargets(args []string) {
	asn, args, err := s.takeASN(args)
	if err != nil {
		s.ef("%v", err)
		return
	}
	out := ""
	var rest []string
	for i := 0; i < len(args); i++ {
		if args[i] == "-o" && i+1 < len(args) {
			out = args[i+1]
			i++
			continue
		}
		rest = append(rest, args[i])
	}
	var ps []cidr.Prefix
	if len(rest) > 0 {
		ps, _ = cidr.Extract(strings.Join(rest, " "))
	} else {
		ps, _ = s.asPrefixes(asn)
	}
	if len(ps) == 0 {
		s.ef("no ranges to generate")
		return
	}
	if out == "" {
		out = filepath.Join(s.d.w.ASDir(asn), "targets.txt")
	}
	n, err := output.WriteTargets(out, cidr.NewSpace(ps))
	if err != nil {
		s.ef("%v", err)
		return
	}
	s.pf("%d IPs written to %s", n, out)
}

// ---------------- scans ----------------

func (s *session) cmdScan(args []string) {
	args, bg := has(args, "-b")
	sub := ""
	if len(args) > 0 {
		switch strings.ToLower(args[0]) {
		case "stop", "resume", "start":
			sub, args = strings.ToLower(args[0]), args[1:]
		}
	}
	switch sub {
	case "", "start":
		var asn int
		var id int64
		if from, _ := takeID(args); from != 0 {
			// Again, with the options of an earlier scan.
			nid, p, err := s.d.Rescan(from, "manual")
			if err != nil {
				s.ef("%v", err)
				return
			}
			r, _ := s.d.st.GetRun(nid)
			id, asn = nid, r.ASN
			s.pf("Options of scan #%d: ports %s · egress %s · retries %d · proxy %d conns, %d/s, %s · direct %d threads, %d/s, %s",
				from, portList(p.Ports), p.Egress, p.Passes, p.ProxyThreads, p.ProxyRate, p.ProxyTimeout, p.Threads, p.Rate, p.Timeout)
		} else {
			a, _, err := s.takeASN(args)
			if err != nil {
				s.ef("%v", err)
				return
			}
			asn = a
			if id, err = s.d.Enqueue(asn, "manual"); err != nil {
				s.ef("%v", err)
				return
			}
		}
		if bg {
			s.pf("Scan #%d for AS%d queued (watch to follow it)", id, asn)
			return
		}
		s.pf("Scan #%d for AS%d started · Ctrl+C sends it to the background", id, asn)
		s.attach(id)
	case "stop":
		id, rest := takeID(args)
		if id == 0 {
			asn, _, err := s.takeASN(rest)
			if err != nil {
				s.ef("%v", err)
				return
			}
			r, ok := s.d.st.ActiveRun(asn)
			if !ok {
				s.ef("AS%d has no scan running", asn)
				return
			}
			id = r.ID
		}
		r, err := s.d.st.GetRun(id)
		if err != nil {
			s.ef("%v", err)
			return
		}
		switch r.Status {
		case "running":
			s.d.mgr.Stop(id)
			s.pf("Stopping scan #%d (progress is saved: scan resume #%d)", id, id)
		case "queued":
			s.d.st.SetRunStatus(id, "stopped", "stopped before start")
			s.pf("Scan #%d removed from the queue", id)
		default:
			s.ef("scan #%d is not active (%s)", id, r.Status)
		}
	case "resume":
		args, force := has(args, "-f")
		id, _ := takeID(args)
		if id == 0 {
			s.ef("usage: scan resume #<id> [-f]")
			return
		}
		r, err := s.d.st.GetRun(id)
		if err != nil {
			s.ef("%v", err)
			return
		}
		if r.Status != "stopped" && r.Status != "failed" {
			s.ef("scan #%d is %s; only stopped or failed scans can be resumed", id, r.Status)
			return
		}
		if a, ok := s.d.st.ActiveRun(r.ASN); ok {
			s.ef("AS%d already has scan #%d %s", r.ASN, a.ID, a.Status)
			return
		}
		if force {
			// Continue with the egress, passes and speed configured now. What
			// is probed (prefixes, ports, canary, order) stays as it started,
			// so the results already taken remain valid. With fewer passes
			// than the one the scan is in, it ends with what it has.
			var p Params
			if json.Unmarshal([]byte(r.Params), &p) == nil {
				atoi := func(k string) int { n, _ := strconv.Atoi(s.d.opt(r.ASN, k)); return n }
				p.EgressKey, p.Egress = "", s.d.opt(r.ASN, "egress")
				p.Passes = max(1, atoi("retries"))
				p.Rate, p.Wait, p.Timeout, p.Threads = atoi("rate"), s.d.opt(r.ASN, "wait"), s.d.opt(r.ASN, "timeout"), atoi("threads")
				p.EgressCheck = s.d.opt(r.ASN, "egress.check")
				p.ProxyRate, p.ProxyThreads, p.ProxyTimeout = atoi("proxy.rate"), atoi("proxy.threads"), s.d.opt(r.ASN, "proxy.timeout")
				if err := s.d.st.SetRunParams(id, p); err != nil {
					s.ef("%v", err)
					return
				}
				s.pf("Scan #%d will continue with the options configured now: egress %s · retries %d · proxy %d conns, %d/s, %s",
					id, p.Egress, p.Passes, p.ProxyThreads, p.ProxyRate, p.ProxyTimeout)
				if r.Pass > p.Passes {
					s.pf("It was in pass %d and retries is %d now: it finishes with the results it has", r.Pass, p.Passes)
				}
			}
		}
		s.d.st.SetRunStatus(id, "queued", "")
		s.d.mgr.Wake()
		if bg {
			s.pf("Scan #%d queued to resume", id)
			return
		}
		s.pf("Resuming scan #%d · Ctrl+C sends it to the background", id)
		s.attach(id)
	}
}

// attach streams progress until the scan ends or the console detaches.
func (s *session) attach(id int64) {
	t := time.NewTicker(400 * time.Millisecond)
	defer t.Stop()
	for {
		r, err := s.d.st.GetRun(id)
		if err != nil {
			s.ef("%v", err)
			return
		}
		switch r.Status {
		case "queued":
			p := Progress{RunID: id, ASN: r.ASN, Status: "queued", Phase: "queued", Total: uint64(r.Total)}
			if cur, ok := s.d.mgr.Current(); ok {
				p.Phase = fmt.Sprintf("queued behind #%d", cur.RunID)
			}
			s.send(Msg{T: "prog", P: &p})
		case "running":
			if p, ok := s.d.mgr.Current(); ok && p.RunID == id {
				s.send(Msg{T: "prog", P: &p})
			}
		default:
			s.send(Msg{T: "prog"}) // clears the progress line
			s.pf("%s", summary(r))
			if r.Status == "done" {
				s.pf("  %s", s.d.w.ASDir(r.ASN))
			}
			return
		}
		select {
		case <-s.ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (s *session) cmdWatch() {
	p, ok := s.d.mgr.Current()
	if !ok {
		if q, _ := s.d.st.RunsByStatus("queued"); len(q) > 0 {
			s.attach(q[0].ID)
			return
		}
		s.pf("No scan running")
		return
	}
	s.attach(p.RunID)
}

func (s *session) cmdJobs(args []string) {
	asn := 0
	if len(args) > 0 {
		a, _, err := s.takeASN(args)
		if err != nil {
			s.ef("%v", err)
			return
		}
		asn = a
	} else {
		asn = s.asn
	}
	runs, err := s.d.st.Runs(asn, 15)
	if err != nil {
		s.ef("%v", err)
		return
	}
	if len(runs) == 0 {
		s.pf("No scans yet")
		return
	}
	cur, _ := s.d.mgr.Current()
	var rows [][]string
	for _, r := range runs {
		st := runStats(r)
		dur, alive, chg := "-", "-", "-"
		switch r.Status {
		case "done":
			dur = human(time.Duration(st.Duration * float64(time.Second)))
			alive = strconv.Itoa(st.Alive)
			chg = fmt.Sprintf("+%d -%d", st.Added, st.Removed)
		case "running":
			if cur.RunID == r.ID {
				dur = progLine(cur)
			}
		case "failed":
			dur = r.Error
		}
		rows = append(rows, []string{fmt.Sprintf("#%d", r.ID), fmt.Sprintf("AS%d", r.ASN), r.Status, r.Trigger,
			r.Egress, fmtTime(r.Started), strconv.FormatInt(r.Total, 10), alive, chg, dur})
	}
	s.table([]string{"ID", "AS", "STATUS", "TRIGGER", "EGRESS", "STARTED", "IPs", "ALIVE", "CHANGES", "DURATION/INFO"}, rows)
}

func (s *session) pickRun(args []string) (store.Run, bool) {
	id, rest := takeID(args)
	if id > 0 {
		r, err := s.d.st.GetRun(id)
		if err != nil {
			s.ef("%v", err)
			return r, false
		}
		return r, true
	}
	asn, _, err := s.takeASN(rest)
	if err != nil {
		s.ef("%v", err)
		return store.Run{}, false
	}
	r, ok := s.d.st.LastDone(asn, 0)
	if !ok {
		s.ef("AS%d has no finished scans yet", asn)
	}
	return r, ok
}

func (s *session) cmdStats(args []string) {
	r, ok := s.pickRun(args)
	if !ok {
		return
	}
	st := runStats(r)
	s.pf("Scan #%d · AS%d · %s · %s", r.ID, r.ASN, r.Status, r.Trigger)
	s.pf("Started     %s · duration %s", fmtTime(r.Started), human(time.Duration(st.Duration*float64(time.Second))))
	mode := "full mode"
	if st.Reduced {
		mode = "REDUCED mode (TCP connect)"
	}
	s.pf("Egress      %s · %s", st.Egress, mode)
	s.pf("Targets     %d IPs in %d prefixes · %d passes · %.0f pps", st.Targets, st.Prefixes, st.Passes, st.Rate)
	if st.FirstScan {
		s.pf("Alive       %d (first scan of this AS)", st.Alive)
	} else {
		s.pf("Alive       %d (+%d new, -%d gone vs #%d)", st.Alive, st.Added, st.Removed, st.PrevRun)
		if st.Rechecked > 0 {
			s.pf("Recheck     %d of the %d hosts of #%d that gave no sign answered the second time (kept)", st.Recovered, st.Rechecked, st.PrevRun)
		}
	}
	s.pf("Filtered    %d discarded by the firewall heuristics", st.Filtered)
	// Alive hosts per most-specific prefix.
	ps, _ := s.asPrefixes(r.ASN)
	tree := cidr.Tree(ps)
	res, _ := s.d.st.Results(r.ID, analyze.Alive)
	count := map[string]int{}
	for _, x := range res {
		ip, ok := cidr.ParseIP(x.IP)
		if !ok {
			continue
		}
		if n := deepest(tree, ip); n != nil {
			count[n.P.String()]++
		}
	}
	type kv struct {
		k string
		v int
	}
	var top []kv
	for k, v := range count {
		top = append(top, kv{k, v})
	}
	sort.Slice(top, func(a, b int) bool { return top[a].v > top[b].v || (top[a].v == top[b].v && top[a].k < top[b].k) })
	if len(top) > 0 {
		s.pf("Top prefixes by alive hosts:")
		for i, t := range top {
			if i == 10 {
				break
			}
			s.pf("  %-20s %d", t.k, t.v)
		}
	}
	if st.History != "" {
		s.pf("History     %s", st.History)
	}
}

func deepest(nodes []*cidr.Node, ip uint32) *cidr.Node {
	for _, n := range nodes {
		if n.P.Contains(ip) {
			if c := deepest(n.Children, ip); c != nil {
				return c
			}
			return n
		}
	}
	return nil
}

func (s *session) cmdResults(args []string) {
	id, rest := takeID(args)
	var filter []cidr.Prefix
	var keep []string
	for _, a := range rest {
		if strings.Contains(a, ".") {
			if p, err := cidr.ParsePrefix(a); err == nil {
				filter = append(filter, p)
				continue
			}
		}
		keep = append(keep, a)
	}
	if id > 0 {
		keep = append(keep, fmt.Sprintf("#%d", id))
	}
	r, ok := s.pickRun(keep)
	if !ok {
		return
	}
	res, _ := s.d.st.Results(r.ID, analyze.Alive)
	sort.Slice(res, func(a, b int) bool {
		x, _ := cidr.ParseIP(res[a].IP)
		y, _ := cidr.ParseIP(res[b].IP)
		return x < y
	})
	var rows [][]string
	shown, total := 0, 0
	for _, x := range res {
		ip, _ := cidr.ParseIP(x.IP)
		if len(filter) > 0 {
			in := false
			for _, f := range filter {
				if f.Contains(ip) {
					in = true
				}
			}
			if !in {
				continue
			}
		}
		total++
		if shown >= 200 {
			continue
		}
		shown++
		rows = append(rows, []string{x.IP, x.Reason})
	}
	if total == 0 {
		s.pf("No alive hosts in scan #%d", r.ID)
		return
	}
	s.table([]string{"IP", "REASON"}, rows)
	if total > shown {
		s.pf("... %d more. Full lists: the alives.txt files under %s", total-shown, s.d.w.ASDir(r.ASN))
	}
	s.pf("%d alive · scan #%d (%s)", total, r.ID, fmtTime(r.Finished))
}

func (s *session) cmdDiff(args []string) {
	var ids []int64
	var rest []string
	for _, a := range args {
		if m := idRe.FindStringSubmatch(a); m != nil {
			n, _ := strconv.ParseInt(m[1], 10, 64)
			ids = append(ids, n)
			continue
		}
		rest = append(rest, a)
	}
	var a, b store.Run
	switch len(ids) {
	case 2:
		var err error
		if a, err = s.d.st.GetRun(ids[0]); err != nil {
			s.ef("%v", err)
			return
		}
		if b, err = s.d.st.GetRun(ids[1]); err != nil {
			s.ef("%v", err)
			return
		}
	case 0:
		asn, _, err := s.takeASN(rest)
		if err != nil {
			s.ef("%v", err)
			return
		}
		var ok bool
		if b, ok = s.d.st.LastDone(asn, 0); !ok {
			s.ef("AS%d has no finished scans", asn)
			return
		}
		if a, ok = s.d.st.LastDone(asn, b.ID); !ok {
			s.pf("Only one finished scan (#%d): nothing to compare", b.ID)
			return
		}
	default:
		s.ef("usage: diff [ASN] [#idA #idB]")
		return
	}
	set := func(id int64) map[string]bool {
		res, _ := s.d.st.Results(id, analyze.Alive)
		m := map[string]bool{}
		for _, r := range res {
			m[r.IP] = true
		}
		return m
	}
	sa, sb := set(a.ID), set(b.ID)
	var plus, minus []string
	for ip := range sb {
		if !sa[ip] {
			plus = append(plus, ip)
		}
	}
	for ip := range sa {
		if !sb[ip] {
			minus = append(minus, ip)
		}
	}
	sortIPs(plus)
	sortIPs(minus)
	s.pf("#%d (%s) -> #%d (%s)", a.ID, fmtTime(a.Started), b.ID, fmtTime(b.Started))
	for i, ip := range plus {
		if i == 200 {
			s.pf("  ... and %d more", len(plus)-200)
			break
		}
		s.pf("  + %s", ip)
	}
	for i, ip := range minus {
		if i == 200 {
			s.pf("  ... and %d more", len(minus)-200)
			break
		}
		s.pf("  - %s", ip)
	}
	s.pf("+%d new · -%d gone · %d unchanged", len(plus), len(minus), len(sb)-len(plus))
}

// ---------------- automation ----------------

func (s *session) cmdSchedule(args []string) {
	if len(args) == 0 {
		args = []string{"list"}
	}
	sub, args := strings.ToLower(args[0]), args[1:]
	switch sub {
	case "list", "ls":
		scs, err := s.d.st.Schedules(0)
		if err != nil {
			s.ef("%v", err)
			return
		}
		s.pf("Automatic scanning: %s", s.d.st.KV("auto", "on"))
		if len(scs) == 0 {
			s.pf("No schedules. Example: schedule add 30 2 * * 1-5 AS64500   |   schedule edit")
			return
		}
		var rows [][]string
		for _, sc := range scs {
			state := "on"
			if !sc.Enabled {
				state = "off"
			}
			rows = append(rows, []string{fmt.Sprintf("#%d", sc.ID), fmt.Sprintf("AS%d", sc.ASN), sc.Spec, state, fmtTime(sc.Next), fmtTime(sc.Last)})
		}
		s.table([]string{"ID", "AS", "SCHEDULE", "STATE", "NEXT", "LAST"}, rows)
	case "add":
		asn, rest, err := s.takeASN(args)
		if err != nil {
			s.ef("%v", err)
			return
		}
		spec, err := sched.Parse(rest)
		if err != nil {
			s.ef("%v", err)
			return
		}
		next := spec.Next(time.Now())
		if next.IsZero() {
			s.ef("that schedule never fires")
			return
		}
		id, err := s.d.st.AddSchedule(asn, spec.Raw, next.Unix())
		if err != nil {
			s.ef("%v", err)
			return
		}
		s.pf("Schedule #%d: AS%d '%s' · next run %s", id, asn, spec.Raw, fmtTime(next.Unix()))
		if s.d.st.KV("auto", "on") != "on" {
			s.pf("Note: automatic scanning is OFF (auto on)")
		}
	case "del", "rm":
		id, _ := takeIDLoose(args)
		if ok, _ := s.d.st.DelSchedule(id); !ok {
			s.ef("schedule #%d does not exist", id)
			return
		}
		s.pf("Schedule #%d deleted", id)
	case "on", "off", "enable", "disable":
		id, _ := takeIDLoose(args)
		scs, _ := s.d.st.Schedules(0)
		for _, sc := range scs {
			if sc.ID != id {
				continue
			}
			on := sub == "on" || sub == "enable"
			next := int64(0)
			if on {
				spec, err := sched.Parse(strings.Fields(sc.Spec))
				if err != nil {
					s.ef("%v", err)
					return
				}
				if n := spec.Next(time.Now()); !n.IsZero() {
					next = n.Unix()
				}
			}
			s.d.st.UpdateSchedule(id, on, sc.Last, next)
			s.pf("Schedule #%d %s", id, map[bool]string{true: "enabled · next " + fmtTime(next), false: "disabled"}[on])
			return
		}
		s.ef("schedule #%d does not exist", id)
	case "edit":
		s.ef("'schedule edit' opens your editor: run it from the console or from bash (ashunter schedule edit)")
	default:
		s.ef("usage: %s", mustUsage("schedule"))
	}
}

func takeIDLoose(args []string) (int64, bool) {
	if len(args) == 0 {
		return 0, false
	}
	n, err := strconv.ParseInt(strings.TrimPrefix(args[0], "#"), 10, 64)
	return n, err == nil
}

const crontabHeader = `# ASHunter schedules (crontab format). Save and exit to apply.
#
# min  hour  day-of-month  month  day-of-week   AS
# 30   2     *             *      1-5           AS64500
#
# Shortcuts: @hourly @daily @weekly @monthly @yearly @every 6h
# Lines starting with '#!' are disabled schedules. Other '#' lines are comments.
`

// cmdCrontab backs 'schedule edit': get returns the text, set (with Data) replaces it.
func (s *session) cmdCrontab(args []string) {
	if len(args) == 0 {
		return
	}
	switch args[0] {
	case "get":
		scs, _ := s.d.st.Schedules(0)
		var b strings.Builder
		b.WriteString(crontabHeader)
		for _, sc := range scs {
			if !sc.Enabled {
				b.WriteString("#! ")
			}
			fmt.Fprintf(&b, "%-24s AS%d\n", sc.Spec, sc.ASN)
		}
		s.send(Msg{T: "out", S: b.String()})
	case "set":
		type entry struct {
			spec    sched.Spec
			asn     int
			enabled bool
		}
		var entries []entry
		var errs []string
		for i, line := range strings.Split(s.data, "\n") {
			l := strings.TrimSpace(line)
			enabled := true
			if strings.HasPrefix(l, "#!") {
				enabled = false
				l = strings.TrimSpace(strings.TrimPrefix(l, "#!"))
			} else if l == "" || strings.HasPrefix(l, "#") {
				continue
			}
			if l == "" {
				continue
			}
			spec, asTok, err := sched.SplitLine(l)
			if err != nil {
				errs = append(errs, fmt.Sprintf("line %d: %v", i+1, err))
				continue
			}
			asn, err := cidr.ParseASN(asTok)
			if err != nil || !s.d.st.HasAS(asn) {
				errs = append(errs, fmt.Sprintf("line %d: unknown AS %q", i+1, asTok))
				continue
			}
			entries = append(entries, entry{spec, asn, enabled})
		}
		if len(errs) > 0 {
			s.ef("%s", strings.Join(errs, "\n"))
			s.ef("nothing changed")
			return
		}
		old, _ := s.d.st.Schedules(0)
		for _, sc := range old {
			s.d.st.DelSchedule(sc.ID)
		}
		now := time.Now()
		for _, e := range entries {
			next := e.spec.Next(now)
			id, err := s.d.st.AddSchedule(e.asn, e.spec.Raw, next.Unix())
			if err == nil && (!e.enabled || next.IsZero()) {
				s.d.st.UpdateSchedule(id, false, 0, 0)
			}
		}
		s.pf("%d schedules installed", len(entries))
	}
}

func (s *session) cmdAuto(args []string) {
	if len(args) == 1 && (args[0] == "on" || args[0] == "off") {
		s.d.st.SetKV("auto", args[0])
	}
	state := s.d.st.KV("auto", "on")
	if state == "on" {
		s.pf("Automatic scanning: ON (schedules fire normally)")
	} else {
		s.pf("Automatic scanning: OFF (schedules are paused; manual scans still work)")
	}
}

// ---------------- options ----------------

func (s *session) cmdShow(args []string) {
	if len(args) > 0 && strings.ToLower(args[0]) == "options" {
		args = args[1:]
	}
	asn := s.asn
	if len(args) > 0 {
		m := asRe.FindStringSubmatch(args[0])
		if m == nil || len(args) > 1 {
			s.ef("usage: show options [ASN]")
			return
		}
		asn, _ = strconv.Atoi(m[1])
	}
	var rows [][]string
	for _, o := range config.Options {
		rows = append(rows, []string{o.Key, s.d.opt(asn, o.Key), s.d.optScope(asn, o.Key), o.Desc})
	}
	scope := "global"
	if asn > 0 {
		scope = fmt.Sprintf("AS%d", asn)
	}
	s.pf("Effective options (%s):", scope)
	s.table([]string{"OPTION", "VALUE", "FROM", "DESCRIPTION"}, rows)
}

func (s *session) cmdSet(args []string, global bool) {
	if len(args) < 2 {
		s.ef("usage: set <option> <value>   (show options lists them)")
		return
	}
	key, val := strings.ToLower(args[0]), strings.Join(args[1:], " ")
	o, ok := config.Lookup(key)
	if !ok {
		s.ef("unknown option %q (show options)", key)
		return
	}
	if o.Check != nil {
		if err := o.Check(val); err != nil {
			s.ef("%s: %v", key, err)
			return
		}
	}
	scope := "global"
	if !global && s.asn > 0 {
		scope = fmt.Sprintf("AS%d", s.asn)
	}
	if err := s.d.st.SetSetting(scope, key, val); err != nil {
		s.ef("%v", err)
		return
	}
	s.pf("%s => %s (%s)", key, val, scope)
}

func (s *session) cmdUnset(args []string, global bool) {
	if len(args) != 1 {
		s.ef("usage: unset <option>")
		return
	}
	scope := "global"
	if !global && s.asn > 0 {
		scope = fmt.Sprintf("AS%d", s.asn)
	}
	s.d.st.UnsetSetting(scope, strings.ToLower(args[0]))
	s.pf("%s unset in %s (now %s)", args[0], scope, s.d.opt(s.asn, strings.ToLower(args[0])))
}

// cmdAlives rewrites the AS folders with the results of a finished scan.
func (s *session) cmdAlives(args []string) {
	id, _ := takeID(args)
	if id == 0 {
		s.ef("usage: alives #<id>   (jobs lists the scans)")
		return
	}
	r, alive, filtered, err := s.d.Restore(id)
	if err != nil {
		s.ef("%v", err)
		return
	}
	s.pf("AS%d folders now hold the results of scan #%d: %d alive, %d filtered as firewall (%s)",
		r.ASN, id, alive, filtered, s.d.w.ASDir(r.ASN))
	s.pf("The next scan writes them again")
}

func portList(ps []uint16) string {
	if len(ps) == 0 {
		return "-"
	}
	out := make([]string, len(ps))
	for i, p := range ps {
		out[i] = strconv.Itoa(int(p))
	}
	return strings.Join(out, ",")
}
