// Package shell is the msfconsole-style front end. Running `ashunter` drops
// you into the console; `ashunter <command>` runs a single command. Commands
// execute inside the service; the console only edits lines and renders output.
package shell

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/term"

	"github.com/giograyhatter-tech/ASHunter/internal/cli"
	"github.com/giograyhatter-tech/ASHunter/internal/config"
	"github.com/giograyhatter-tech/ASHunter/internal/daemon"
)

const (
	cReset  = "\x1b[0m"
	cRed    = "\x1b[31m"
	cGreen  = "\x1b[32m"
	cYellow = "\x1b[33m"
	cBlue   = "\x1b[34m"
	cCyan   = "\x1b[36m"
	cBold   = "\x1b[1m"
	cUnder  = "\x1b[4m"
	clearLn = "\r\x1b[2K"
)

type Client struct {
	paths    config.Paths
	asn      int
	tty      bool
	color    bool
	progOn   bool
	lastProg time.Time
	asList   []string
}

func newClient(paths config.Paths) *Client {
	tty := term.IsTerminal(int(os.Stdout.Fd()))
	return &Client{paths: paths, tty: tty, color: tty && os.Getenv("NO_COLOR") == ""}
}

func (c *Client) col(code, s string) string {
	if !c.color {
		return s
	}
	return code + s + cReset
}

// ensureDaemon connects to the service, starting it if needed.
func (c *Client) ensureDaemon() error {
	if conn, err := net.DialTimeout("unix", c.paths.Sock, time.Second); err == nil {
		conn.Close()
		return nil
	}
	if os.Geteuid() != 0 {
		return fmt.Errorf("the ASHunter service is not running and starting it needs root: sudo systemctl start ashunter")
	}
	if _, err := os.Stat("/etc/systemd/system/ashunter.service"); err == nil {
		exec.Command("systemctl", "start", "ashunter").Run()
	} else {
		exe, err := os.Executable()
		if err != nil {
			return err
		}
		os.MkdirAll(filepath.Dir(c.paths.Log), 0o755)
		lf, err := os.OpenFile(c.paths.Log, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
		if err != nil {
			return err
		}
		cmd := exec.Command(exe, "daemon")
		cmd.Stdout, cmd.Stderr = lf, lf
		cmd.SysProcAttr = detachAttr()
		if err := cmd.Start(); err != nil {
			return err
		}
		cmd.Process.Release()
		lf.Close()
	}
	for i := 0; i < 40; i++ {
		if conn, err := net.DialTimeout("unix", c.paths.Sock, 250*time.Millisecond); err == nil {
			conn.Close()
			return nil
		}
		time.Sleep(150 * time.Millisecond)
	}
	return fmt.Errorf("could not start the service (see journalctl -u ashunter or %s)", c.paths.Log)
}

// request sends one command and hands every message to fn. Ctrl+C detaches.
func (c *Client) request(line, data string, fn func(daemon.Msg)) error {
	conn, err := net.Dial("unix", c.paths.Sock)
	if err != nil {
		return fmt.Errorf("service unreachable at %s: %w", c.paths.Sock, err)
	}
	defer conn.Close()
	b, _ := json.Marshal(daemon.Req{Line: line, ASN: c.asn, Data: data})
	if _, err := conn.Write(append(b, '\n')); err != nil {
		return err
	}
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt)
	defer signal.Stop(sig)
	detached := make(chan struct{})
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		select {
		case <-sig:
			close(detached)
			conn.Close()
		case <-stop:
		}
	}()
	dec := json.NewDecoder(bufio.NewReader(conn))
	for {
		var m daemon.Msg
		if err := dec.Decode(&m); err != nil {
			select {
			case <-detached:
				c.clearProg()
				fmt.Println(c.col(cYellow, "[*]") + " Detached. Anything running keeps going in the background ('watch' to follow it).")
				return nil
			default:
			}
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
		if m.T == "end" {
			return nil
		}
		fn(m)
	}
}

func (c *Client) clearProg() {
	if c.progOn {
		fmt.Print(clearLn)
		c.progOn = false
	}
}

// print renders a message. It returns true when the message was an error.
func (c *Client) print(m daemon.Msg) bool {
	switch m.T {
	case "out":
		c.clearProg()
		fmt.Println(m.S)
	case "err":
		c.clearProg()
		for _, l := range strings.Split(m.S, "\n") {
			fmt.Fprintln(os.Stderr, c.col(cRed, "[-]")+" "+l)
		}
		return true
	case "ctx":
		c.asn = m.ASN
	case "prog":
		if m.P == nil {
			c.clearProg()
			return false
		}
		c.drawProg(m.P)
	}
	return false
}

func fmtETA(sec float64) string {
	if sec <= 0 {
		return "--:--"
	}
	d := time.Duration(sec) * time.Second
	if d >= time.Hour {
		return fmt.Sprintf("%d:%02d:%02d", int(d.Hours()), int(d.Minutes())%60, int(d.Seconds())%60)
	}
	return fmt.Sprintf("%02d:%02d", int(d.Minutes()), int(d.Seconds())%60)
}

func (c *Client) drawProg(p *daemon.Progress) {
	pct := 0.0
	if p.Total > 0 {
		pct = float64(p.Done) / float64(p.Total)
	}
	if !c.tty {
		if time.Since(c.lastProg) < 5*time.Second {
			return
		}
		c.lastProg = time.Now()
		fmt.Printf("[AS%d #%d] %s %.0f%% %d/%d alive %d fw %d\n", p.ASN, p.RunID, p.Phase, pct*100, p.Done, p.Total, p.Alive, p.Filtered)
		return
	}
	const width = 24
	fill := int(pct * width)
	if fill > width {
		fill = width
	}
	bar := strings.Repeat("█", fill) + strings.Repeat("░", width-fill)
	line := fmt.Sprintf("%s %s %s %3.0f%% %d/%d · %.0f pps · %s %d · %s %d · ETA %s",
		c.col(cCyan, fmt.Sprintf("[AS%d #%d]", p.ASN, p.RunID)), p.Phase, c.col(cGreen, bar), pct*100,
		p.Done, p.Total, p.Rate, c.col(cGreen, "alive"), p.Alive, c.col(cYellow, "fw"), p.Filtered, fmtETA(p.ETA))
	if p.Conns > 0 {
		line += fmt.Sprintf(" · %d conns", p.Conns)
	}
	if w, _, err := term.GetSize(int(os.Stdout.Fd())); err == nil && w > 20 && visibleLen(line) > w-1 {
		line = fmt.Sprintf("[AS%d #%d] %3.0f%% %d/%d alive %d", p.ASN, p.RunID, pct*100, p.Done, p.Total, p.Alive)
	}
	fmt.Print(clearLn + line)
	c.progOn = true
}

func visibleLen(s string) int {
	n, esc := 0, false
	for _, r := range s {
		switch {
		case r == '\x1b':
			esc = true
		case esc:
			if r == 'm' {
				esc = false
			}
		default:
			n++
		}
	}
	return n
}

// run executes one console line. Returns false if any error was printed.
func (c *Client) run(line string) bool {
	args := cli.Split(line)
	if len(args) == 0 {
		return true
	}
	data := ""
	switch strings.ToLower(args[0]) {
	case "clear", "cls":
		fmt.Print("\x1b[H\x1b[2J")
		return true
	case "as":
		if c.tty && len(args) == 3 && (args[1] == "del" || args[1] == "rm" || args[1] == "delete") {
			fmt.Printf("%s Delete %s and ALL its data (scans, results, schedules, options and its folder)? Type the AS to confirm: ",
				c.col(cYellow, "[!]"), strings.ToUpper(args[2]))
			ans, _ := bufio.NewReader(os.Stdin).ReadString('\n')
			if !strings.EqualFold(strings.TrimSpace(ans), args[2]) && !strings.EqualFold(strings.TrimSpace(ans), "AS"+strings.TrimPrefix(strings.ToUpper(args[2]), "AS")) {
				fmt.Println("Aborted.")
				return true
			}
			line += " -y"
		}
	case "nmap":
		return c.nmapCmd(args[1:])
	case "schedule", "sched":
		if len(args) > 1 && strings.ToLower(args[1]) == "edit" {
			return c.editCrontab()
		}
	case "prefix", "prefixes":
		if len(args) > 2 && (args[1] == "import" || args[1] == "load") {
			b, err := os.ReadFile(args[len(args)-1])
			if err != nil {
				fmt.Fprintln(os.Stderr, c.col(cRed, "[-]")+" "+err.Error())
				return false
			}
			data = string(b)
			line = strings.Join(quoteAll(args[:len(args)-1]), " ")
		}
	case "targets":
		for i := 0; i+1 < len(args); i++ {
			if args[i] == "-o" {
				if abs, err := filepath.Abs(args[i+1]); err == nil {
					args[i+1] = abs
				}
			}
		}
		line = strings.Join(quoteAll(args), " ")
	}
	ok := true
	err := c.request(line, data, func(m daemon.Msg) {
		if c.print(m) {
			ok = false
		}
	})
	c.clearProg()
	if err != nil {
		fmt.Fprintln(os.Stderr, c.col(cRed, "[-]")+" "+err.Error())
		return false
	}
	return ok
}

func quoteAll(args []string) []string {
	out := make([]string, len(args))
	for i, a := range args {
		if strings.ContainsAny(a, " \t'\"") || a == "" {
			out[i] = `"` + strings.ReplaceAll(a, `"`, "'") + `"`
		} else {
			out[i] = a
		}
	}
	return out
}

func (c *Client) capture(line string) (string, []string) {
	var out bytes.Buffer
	var errs []string
	c.request(line, "", func(m daemon.Msg) {
		switch m.T {
		case "out":
			out.WriteString(m.S)
			out.WriteByte('\n')
		case "err":
			errs = append(errs, m.S)
		}
	})
	return out.String(), errs
}

// editCrontab implements 'schedule edit' like 'crontab -e'.
func (c *Client) editCrontab() bool {
	text, errs := c.capture("__crontab get")
	if len(errs) > 0 {
		fmt.Fprintln(os.Stderr, c.col(cRed, "[-]")+" "+strings.Join(errs, "; "))
		return false
	}
	f, err := os.CreateTemp("", "ashunter-crontab-*.txt")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return false
	}
	path := f.Name()
	defer os.Remove(path)
	f.WriteString(text)
	f.Close()
	editor := os.Getenv("VISUAL")
	if editor == "" {
		editor = os.Getenv("EDITOR")
	}
	if editor == "" {
		editor = "nano"
		if _, err := exec.LookPath("nano"); err != nil {
			editor = "vi"
		}
	}
	in := bufio.NewReader(os.Stdin)
	for {
		parts := strings.Fields(editor)
		cmd := exec.Command(parts[0], append(parts[1:], path)...)
		cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
		if err := cmd.Run(); err != nil {
			fmt.Fprintln(os.Stderr, c.col(cRed, "[-]")+" editor: "+err.Error())
			return false
		}
		b, _ := os.ReadFile(path)
		if string(b) == text {
			fmt.Println("No changes.")
			return true
		}
		ok := true
		c.request("__crontab set", string(b), func(m daemon.Msg) {
			if c.print(m) {
				ok = false
			}
		})
		if ok {
			return true
		}
		fmt.Print("Edit again? [Y/n] ")
		ans, _ := in.ReadString('\n')
		if a := strings.ToLower(strings.TrimSpace(ans)); a == "n" || a == "no" {
			return false
		}
	}
}

func (c *Client) refreshAS() {
	out, _ := c.capture("__aslist")
	c.asList = strings.Fields(out)
}

func (c *Client) prompt() string {
	p := c.col(cUnder, "ashunter")
	if c.asn > 0 {
		p += "(" + c.col(cRed+cBold, fmt.Sprintf("AS%d", c.asn)) + ")"
	}
	return p + " > "
}

// complete is the Tab handler for the line editor.
func (c *Client) complete(line string, pos int, key rune) (string, int, bool) {
	if key != '\t' {
		return "", 0, false
	}
	head := line[:pos]
	fields := strings.Fields(head)
	trailing := strings.HasSuffix(head, " ")
	cur := ""
	if len(fields) > 0 && !trailing {
		cur = fields[len(fields)-1]
	}
	argIdx := len(fields)
	if !trailing && argIdx > 0 {
		argIdx--
	}
	var cands []string
	if argIdx == 0 {
		for _, cmd := range cli.Commands {
			cands = append(cands, cmd.Name)
		}
		cands = append(cands, "clear", "quit")
	} else {
		cmdName := strings.ToLower(fields[0])
		cmd, _ := cli.Find(cmdName)
		if argIdx == 1 {
			cands = append(cands, cmd.Subs...)
		}
		switch cmdName {
		case "set", "setg", "unset", "unsetg":
			if argIdx == 1 {
				for _, o := range config.Options {
					cands = append(cands, o.Key)
				}
			}
		default:
			cands = append(cands, c.asList...)
		}
	}
	var match []string
	for _, x := range cands {
		if strings.HasPrefix(strings.ToLower(x), strings.ToLower(cur)) {
			match = append(match, x)
		}
	}
	if len(match) == 0 {
		return "", 0, false
	}
	comp := match[0]
	if len(match) > 1 {
		comp = lcp(match)
		if len(comp) <= len(cur) {
			return "", 0, false
		}
	} else {
		comp += " "
	}
	newHead := head[:len(head)-len(cur)] + comp
	return newHead + line[pos:], len(newHead), true
}

func lcp(xs []string) string {
	p := xs[0]
	for _, x := range xs[1:] {
		for !strings.HasPrefix(strings.ToLower(x), strings.ToLower(p)) {
			p = p[:len(p)-1]
		}
	}
	return p
}

const banner = `
     _    ____  _   _             _
    / \  / ___|| | | |_   _ _ __ | |_ ___ _ __
   / _ \ \___ \| |_| | | | | '_ \| __/ _ \ '__|
  / ___ \ ___) |  _  | |_| | | | | ||  __/ |
 /_/   \_\____/|_| |_|\__,_|_| |_|\__\___|_|
`

// Console runs the interactive msfconsole-style shell.
func Console(paths config.Paths) int {
	c := newClient(paths)
	if err := c.ensureDaemon(); err != nil {
		fmt.Fprintln(os.Stderr, c.col(cRed, "[-]")+" "+err.Error())
		return 1
	}
	c.refreshAS()
	fmt.Print(c.col(cGreen, banner))
	fmt.Printf("       =[ %s ]\n", c.col(cBold, "ASHunter v"+config.Version+" · AS infrastructure hunter"))
	fmt.Printf("+ -- --=[ %d AS cases · type 'help' · Tab completes · Ctrl+D exits ]\n\n", len(c.asList))

	fd := int(os.Stdin.Fd())
	if !term.IsTerminal(fd) {
		// Piped input: one command per line.
		sc := bufio.NewScanner(os.Stdin)
		rc := 0
		for sc.Scan() {
			l := strings.TrimSpace(sc.Text())
			if l == "" || strings.HasPrefix(l, "#") {
				continue
			}
			if l == "exit" || l == "quit" {
				break
			}
			if !c.run(l) {
				rc = 1
			}
		}
		return rc
	}

	t := term.NewTerminal(struct {
		io.Reader
		io.Writer
	}{os.Stdin, os.Stdout}, c.prompt())
	t.AutoCompleteCallback = c.complete
	for {
		t.SetPrompt(c.prompt())
		st, err := term.MakeRaw(fd)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		line, err := t.ReadLine()
		term.Restore(fd, st)
		if err != nil {
			fmt.Println()
			return 0
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if line == "exit" || line == "quit" {
			return 0
		}
		c.run(line)
		if f := strings.Fields(line); len(f) > 0 && (f[0] == "as" || f[0] == "use") {
			c.refreshAS()
		}
	}
}

// Once runs a single command from the command line (ashunter status, ...).
func Once(paths config.Paths, args []string) int {
	c := newClient(paths)
	if err := c.ensureDaemon(); err != nil {
		fmt.Fprintln(os.Stderr, c.col(cRed, "[-]")+" "+err.Error())
		return 1
	}
	if c.run(strings.Join(quoteAll(args), " ")) {
		return 0
	}
	return 1
}
