// Package daemon is the resident service: it runs scans, applies the
// schedules and serves the console over a unix socket.
package daemon

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math/rand"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/giograyhatter-tech/ASHunter/internal/cidr"
	"github.com/giograyhatter-tech/ASHunter/internal/config"
	"github.com/giograyhatter-tech/ASHunter/internal/output"
	"github.com/giograyhatter-tech/ASHunter/internal/sched"
	"github.com/giograyhatter-tech/ASHunter/internal/store"
)

// Req is a console request: one command line.
type Req struct {
	Line string `json:"line"`
	ASN  int    `json:"asn"`
	Data string `json:"data,omitempty"` // attached content (files, crontab)
}

// Msg is a streamed response message.
//
//	out: text · err: error · ctx: AS context change · prog: progress · end: done
type Msg struct {
	T   string    `json:"t"`
	S   string    `json:"s,omitempty"`
	ASN int       `json:"asn,omitempty"`
	P   *Progress `json:"p,omitempty"`
}

type Daemon struct {
	paths   config.Paths
	st      *store.Store
	w       *output.Writer
	mgr     *Manager
	log     *log.Logger
	started time.Time
	ctx     context.Context // lives as long as the service
	nm      nmapRunner
}

// Run starts the service and blocks until SIGINT/SIGTERM.
func Run(paths config.Paths, lg *log.Logger) error {
	if c, err := net.DialTimeout("unix", paths.Sock, time.Second); err == nil {
		c.Close()
		return fmt.Errorf("a service is already listening on %s", paths.Sock)
	}
	st, err := store.Open(paths.DB)
	if err != nil {
		return fmt.Errorf("database %s: %w", paths.DB, err)
	}
	defer st.Close()
	if err := os.MkdirAll(paths.Data, 0o755); err != nil {
		return err
	}
	w := &output.Writer{Base: paths.Data}
	d := &Daemon{paths: paths, st: st, w: w, mgr: NewManager(st, w, lg), log: lg, started: time.Now()}

	// Resilience: whatever was running when we went down is queued again and
	// resumes from its last checkpoint.
	if runs, err := st.RunsByStatus("running"); err == nil {
		for _, r := range runs {
			st.SetRunStatus(r.ID, "queued", "")
			lg.Printf("scan #%d AS%d: will resume (pass %d, cursor %d)", r.ID, r.ASN, r.Pass, r.Cursor)
		}
	}

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	d.ctx = ctx
	d.recoverNmap()

	if err := os.MkdirAll(filepath.Dir(paths.Sock), 0o755); err != nil {
		return err
	}
	os.Remove(paths.Sock)
	ln, err := net.Listen("unix", paths.Sock)
	if err != nil {
		return fmt.Errorf("socket %s: %w", paths.Sock, err)
	}
	os.Chmod(paths.Sock, 0o660)
	defer os.Remove(paths.Sock)

	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); d.mgr.Loop(ctx) }()
	go func() { defer wg.Done(); d.schedLoop(ctx) }()
	go func() { <-ctx.Done(); ln.Close() }()

	lg.Printf("ASHunter %s listening on %s (data in %s)", config.Version, paths.Sock, paths.Data)
	for {
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				break
			}
			if errors.Is(err, net.ErrClosed) {
				break
			}
			continue
		}
		go d.handle(ctx, c)
	}
	lg.Printf("shutting down: saving the state of the running scan...")
	done := make(chan struct{})
	go func() { wg.Wait(); d.nm.wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(20 * time.Second):
		lg.Printf("forced shutdown")
	}
	return nil
}

func (d *Daemon) handle(parent context.Context, c net.Conn) {
	defer c.Close()
	br := bufio.NewReader(c)
	var req Req
	line, err := br.ReadBytes('\n')
	if err != nil {
		return
	}
	if err := json.Unmarshal(line, &req); err != nil {
		return
	}
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	// If the client closes the connection (Ctrl+C), whatever is waiting is cancelled.
	go func() {
		io.Copy(io.Discard, br)
		cancel()
	}()
	s := &session{d: d, ctx: ctx, enc: json.NewEncoder(c), asn: req.ASN, data: req.Data}
	defer func() {
		if r := recover(); r != nil {
			d.log.Printf("panic in command %q: %v", req.Line, r)
			s.ef("internal error: %v", r)
		}
		s.send(Msg{T: "end"})
	}()
	s.exec(req.Line)
}

// opt resolves an option: AS > global > default.
func (d *Daemon) opt(asn int, key string) string {
	if asn > 0 {
		if v, ok := d.st.Setting(fmt.Sprintf("AS%d", asn), key); ok {
			return v
		}
	}
	if v, ok := d.st.Setting("global", key); ok {
		return v
	}
	o, _ := config.Lookup(key)
	return o.Default
}

func (d *Daemon) optScope(asn int, key string) string {
	if asn > 0 {
		if _, ok := d.st.Setting(fmt.Sprintf("AS%d", asn), key); ok {
			return fmt.Sprintf("AS%d", asn)
		}
	}
	if _, ok := d.st.Setting("global", key); ok {
		return "global"
	}
	return "default"
}

// Enqueue creates a queued scan with the current AS configuration.
func (d *Daemon) Enqueue(asn int, trigger string) (int64, error) {
	return d.enqueue(asn, trigger, nil)
}

// enqueue creates a queued scan of the AS prefixes of now. With base, its
// options are those of base (see Rescan); otherwise those configured now.
func (d *Daemon) enqueue(asn int, trigger string, base *Params) (int64, error) {
	if !d.st.HasAS(asn) {
		return 0, fmt.Errorf("AS%d does not exist (as add AS%d)", asn, asn)
	}
	if r, ok := d.st.ActiveRun(asn); ok {
		return 0, fmt.Errorf("AS%d already has scan #%d (%s)", asn, r.ID, r.Status)
	}
	ps, err := d.st.Prefixes(asn)
	if err != nil {
		return 0, err
	}
	var parsed []cidr.Prefix
	var strs []string
	for _, p := range ps {
		if pp, err := cidr.ParsePrefix(p.CIDR); err == nil {
			parsed = append(parsed, pp)
			strs = append(strs, pp.String())
		}
	}
	if len(parsed) == 0 {
		return 0, fmt.Errorf("AS%d has no prefixes: prefix sync | prefix add <cidr> | prefix import <file>", asn)
	}
	space := cidr.NewSpace(parsed)
	ports, _ := config.ParsePorts(d.opt(asn, "ports"))
	var ack uint16
	if v := d.opt(asn, "ackport"); v != "" {
		if a, _ := config.ParsePorts(v); len(a) > 0 {
			ack = a[0]
		}
	}
	var canary uint16
	switch v := d.opt(asn, "canary"); v {
	case "off":
	case "auto":
		used := map[uint16]bool{ack: true}
		for _, p := range ports {
			used[p] = true
		}
		for {
			c := uint16(30000 + rand.Intn(35000))
			if !used[c] {
				canary = c
				break
			}
		}
	default:
		n, _ := strconv.Atoi(v)
		canary = uint16(n)
	}
	atoi := func(k string) int { n, _ := strconv.Atoi(d.opt(asn, k)); return n }
	ratio, _ := strconv.ParseFloat(d.opt(asn, "fw.ratio"), 64)
	seed := time.Now().UnixNano()
	perm := cidr.NewPerm(space.N, seed)
	p := Params{
		Prefixes: strs, Seed: seed, PermA: perm.A, PermB: perm.B,
		Ports: ports, AckPort: ack, Canary: canary, ICMP: d.opt(asn, "icmp") == "on",
		Rate: atoi("rate"), Wait: d.opt(asn, "wait"), Timeout: d.opt(asn, "timeout"),
		Threads: atoi("threads"), Passes: atoi("retries"), Egress: d.opt(asn, "egress"),
		FWRatio: ratio, FWMin: atoi("fw.minsample"),
		EgressCheck: d.opt(asn, "egress.check"), ProxyRate: atoi("proxy.rate"),
		ProxyThreads: atoi("proxy.threads"), ProxyTimeout: d.opt(asn, "proxy.timeout"),
	}
	if base != nil {
		p = withOptions(p, *base)
	}
	if p.Passes < 1 {
		p.Passes = 1
	}
	id, err := d.st.CreateRun(asn, trigger, p, int64(space.N))
	if err != nil {
		return 0, err
	}
	d.mgr.Wake()
	return id, nil
}

// schedLoop launches scheduled scans when they are due.
func (d *Daemon) schedLoop(ctx context.Context) {
	t := time.NewTicker(15 * time.Second)
	defer t.Stop()
	for {
		d.schedTick()
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (d *Daemon) schedTick() {
	if d.st.KV("auto", "on") != "on" {
		return
	}
	scs, err := d.st.Schedules(0)
	if err != nil {
		return
	}
	now := time.Now()
	for _, sc := range scs {
		if !sc.Enabled || sc.Next == 0 || sc.Next > now.Unix() {
			continue
		}
		spec, err := sched.Parse(strings.Fields(sc.Spec))
		if err != nil {
			d.st.UpdateSchedule(sc.ID, false, sc.Last, 0)
			continue
		}
		if id, err := d.Enqueue(sc.ASN, "schedule"); err != nil {
			d.log.Printf("schedule #%d AS%d: %v", sc.ID, sc.ASN, err)
		} else {
			d.log.Printf("schedule #%d AS%d: scan #%d queued", sc.ID, sc.ASN, id)
		}
		next := spec.Next(now)
		enabled := !next.IsZero()
		var nx int64
		if enabled {
			nx = next.Unix()
		}
		d.st.UpdateSchedule(sc.ID, enabled, now.Unix(), nx)
	}
}
