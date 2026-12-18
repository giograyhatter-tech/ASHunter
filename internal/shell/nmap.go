package shell

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/term"

	"github.com/giograyhatter-tech/ASHunter/internal/daemon"
)

// nmapCmd implements the console's 'nmap' command. The service prepares the
// input list and output folder and runs nmap; the console shows the
// suggested command already typed in, so it can be edited, and follows the
// output. Ctrl+C only detaches: nmap keeps running in the service.
//
//	nmap [ASN] [prefix]        prepare, edit, run
//	nmap resume [ASN|dir] [-f] run the same command on what is still pending
//	nmap list [ASN]            runs and their state
//	nmap watch [ASN|dir]       follow a running nmap
//	nmap stop [ASN|dir]        stop it (what it finished is kept)
func (c *Client) nmapCmd(args []string) bool {
	sub := ""
	if len(args) > 0 {
		switch strings.ToLower(args[0]) {
		case "resume", "list", "ls", "watch", "stop":
			sub, args = strings.ToLower(args[0]), args[1:]
		}
	}
	switch sub {
	case "list", "ls", "stop":
		return c.run(strings.Join(append([]string{"__nmap", sub}, quoteAll(args)...), " "))
	case "watch":
		st, ok := c.nmapState(args)
		if !ok {
			return false
		}
		if st.Status != "running" {
			c.nmapSummary(st)
			return true
		}
		return c.nmapFollow(st.Dir, tailStart(st.Log, 4096))
	case "resume":
		return c.nmapPrepared(append([]string{"__nmap", "plan-resume"}, quoteAll(args)...))
	}
	return c.nmapPrepared(append([]string{"__nmap", "plan"}, quoteAll(args)...))
}

// nmapPrepared asks the service for a plan, lets the user edit the command
// and starts it.
func (c *Client) nmapPrepared(req []string) bool {
	text, errs := c.capture(strings.Join(req, " "))
	if c.printErrs(errs) {
		return false
	}
	var p daemon.NmapPlan
	if err := json.Unmarshal([]byte(strings.TrimSpace(text)), &p); err != nil {
		c.errorf("unexpected answer from the service: %v", err)
		return false
	}
	discard := func() { c.capture("__nmap discard " + quoteAll([]string{p.Dir})[0]) }

	c.infof("Input   %d IPs of %s → %s", p.Count, p.Scope, p.Targets)
	c.infof("Output  %s (part %d)", p.Dir, p.Part)
	c.infof("Egress  %s", p.Egress)
	if p.Proxy != "" {
		c.infof("nmap goes through the proxy with proxychains4 and its own config: %s", p.Proxy)
	}
	if p.Note != "" {
		c.warnf("%s", p.Note)
	}
	if _, err := exec.LookPath("nmap"); err != nil {
		c.warnf("nmap is not installed (apt install nmap)")
	}
	if p.Proxy != "" {
		if _, err := exec.LookPath("proxychains4"); err != nil {
			c.warnf("proxychains4 is not installed (apt install proxychains4)")
		}
	}

	fd := int(os.Stdin.Fd())
	if !term.IsTerminal(fd) {
		discard()
		fmt.Println(p.Command)
		c.infof("Not a terminal: nothing was run. Use the console to edit and run it.")
		return true
	}
	c.infof("Suggested command below: change or add flags and press Enter to run it. An empty line cancels.")
	cmdline, ok := editLine(fd, "nmap> ", p.Command)
	cmdline = strings.TrimSpace(cmdline)
	if !ok || cmdline == "" {
		discard()
		fmt.Println("Cancelled, nothing was run.")
		return true
	}
	if p.Proxy != "" && !strings.Contains(cmdline, "proxychains") {
		c.warnf("This command does not go through the proxy (%s): nmap would leave the machine without it.", p.Egress)
		fmt.Print("Run it anyway? [y/N] ")
		ans, _ := bufio.NewReader(os.Stdin).ReadString('\n')
		if a := strings.ToLower(strings.TrimSpace(ans)); a != "y" && a != "yes" {
			discard()
			fmt.Println("Cancelled, nothing was run.")
			return true
		}
	}
	from := fileSize(filepath.Join(p.Dir, "console.log"))
	var errs2 []string
	c.request("__nmap run "+quoteAll([]string{p.Dir})[0], cmdline, func(m daemon.Msg) {
		if m.T == "err" {
			errs2 = append(errs2, m.S)
		}
	})
	if c.printErrs(errs2) {
		return false
	}
	c.infof("nmap is running in the service · Ctrl+C detaches (nmap watch / nmap stop)")
	return c.nmapFollow(p.Dir, from)
}

// nmapFollow prints console.log from offset until nmap ends or Ctrl+C.
func (c *Client) nmapFollow(dir string, from int64) bool {
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt)
	defer signal.Stop(sig)
	logPath := filepath.Join(dir, "console.log")
	tick := time.NewTicker(500 * time.Millisecond)
	defer tick.Stop()
	polls := 0
	for {
		from = printFrom(logPath, from)
		select {
		case <-sig:
			fmt.Println()
			c.infof("Detached. nmap keeps running ('nmap watch' to follow it, 'nmap stop' to stop it).")
			return true
		case <-tick.C:
		}
		if polls++; polls%2 != 0 {
			continue
		}
		st, ok := c.nmapState([]string{dir})
		if !ok {
			return false
		}
		if st.Status != "running" {
			printFrom(logPath, from)
			c.nmapSummary(st)
			return st.Status == "done"
		}
	}
}

func (c *Client) nmapSummary(st daemon.NmapStatus) {
	switch st.Status {
	case "done":
		c.infof("nmap complete: %d/%d hosts · %s", st.Done, st.Targets, st.Result)
	default:
		c.warnf("nmap %s: %d/%d hosts done, %d pending · %s", st.Status, st.Done, st.Targets, st.Pending, st.Result)
		c.warnf("What nmap finished is kept. 'nmap resume' runs the same command on the %d pending IPs.", st.Pending)
	}
	if st.XML != "" {
		c.infof("Metasploit: db_import %s", st.XML)
	}
}

func (c *Client) nmapState(args []string) (daemon.NmapStatus, bool) {
	var st daemon.NmapStatus
	text, errs := c.capture(strings.Join(append([]string{"__nmap", "state"}, quoteAll(args)...), " "))
	if c.printErrs(errs) {
		return st, false
	}
	if err := json.Unmarshal([]byte(strings.TrimSpace(text)), &st); err != nil {
		c.errorf("unexpected answer from the service: %v", err)
		return st, false
	}
	return st, true
}

func (c *Client) printErrs(errs []string) bool {
	for _, e := range errs {
		c.errorf("%s", e)
	}
	return len(errs) > 0
}

func (c *Client) infof(f string, a ...any) {
	fmt.Println(c.col(cBlue, "[*]") + " " + fmt.Sprintf(f, a...))
}

func (c *Client) warnf(f string, a ...any) {
	fmt.Println(c.col(cYellow, "[!]") + " " + fmt.Sprintf(f, a...))
}

func (c *Client) errorf(f string, a ...any) {
	fmt.Fprintln(os.Stderr, c.col(cRed, "[-]")+" "+fmt.Sprintf(f, a...))
}

func fileSize(path string) int64 {
	if fi, err := os.Stat(path); err == nil {
		return fi.Size()
	}
	return 0
}

// tailStart returns an offset that shows about the last n bytes of a file.
func tailStart(path string, n int64) int64 {
	if s := fileSize(path); s > n {
		return s - n
	}
	return 0
}

// printFrom prints a file from offset and returns the new offset.
func printFrom(path string, off int64) int64 {
	f, err := os.Open(path)
	if err != nil {
		return off
	}
	defer f.Close()
	if _, err := f.Seek(off, io.SeekStart); err != nil {
		return off
	}
	n, _ := io.Copy(os.Stdout, f)
	return off + n
}

// editLine reads one line with initial already typed in, so it can be edited.
func editLine(fd int, prompt, initial string) (string, bool) {
	st, err := term.MakeRaw(fd)
	if err != nil {
		return "", false
	}
	defer term.Restore(fd, st)
	t := term.NewTerminal(struct {
		io.Reader
		io.Writer
	}{&prefill{pre: []byte(initial), r: os.Stdin}, os.Stdout}, prompt)
	line, err := t.ReadLine()
	if err != nil {
		return "", false
	}
	return line, true
}

// prefill feeds some bytes as if they had been typed, then the real input.
type prefill struct {
	pre []byte
	r   io.Reader
}

func (p *prefill) Read(b []byte) (int, error) {
	if len(p.pre) > 0 {
		n := copy(b, p.pre)
		p.pre = p.pre[n:]
		return n, nil
	}
	return p.r.Read(b)
}
