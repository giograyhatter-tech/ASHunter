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

	"golang.org/x/term"

	"github.com/giograyhatter-tech/ASHunter/internal/daemon"
)

// nmapCmd implements 'nmap [ASN] [prefix]': the service writes the list of
// alive IPs and an output folder, the console shows the suggested command
// already typed so it can be edited, and runs it here, in the user's
// terminal, when Enter is pressed.
func (c *Client) nmapCmd(args []string) bool {
	line := strings.Join(append([]string{"__nmap", "plan"}, quoteAll(args)...), " ")
	if uid := os.Getuid(); uid >= 0 {
		line += fmt.Sprintf(" --uid %d --gid %d", uid, os.Getgid())
	}
	text, errs := c.capture(line)
	if len(errs) > 0 {
		for _, e := range errs {
			fmt.Fprintln(os.Stderr, c.col(cRed, "[-]")+" "+e)
		}
		return false
	}
	var p daemon.NmapPlan
	if err := json.Unmarshal([]byte(strings.TrimSpace(text)), &p); err != nil {
		fmt.Fprintln(os.Stderr, c.col(cRed, "[-]")+" unexpected answer from the service: "+err.Error())
		return false
	}
	info := func(f string, a ...any) { fmt.Println(c.col(cBlue, "[*]") + " " + fmt.Sprintf(f, a...)) }
	warn := func(f string, a ...any) { fmt.Println(c.col(cYellow, "[!]") + " " + fmt.Sprintf(f, a...)) }
	discard := func() { c.request("__nmap discard "+quoteAll([]string{p.Dir})[0], "", func(daemon.Msg) {}) }

	info("Input   %d alive IPs of %s → %s", p.Count, p.Scope, p.Targets)
	info("Output  %s", p.Dir)
	info("Egress  %s", p.Egress)
	if p.Proxy != "" {
		info("nmap goes through the proxy with proxychains4 and its own config: %s", p.Proxy)
	}
	if _, err := exec.LookPath("nmap"); err != nil {
		warn("nmap is not installed (apt install nmap)")
	}
	if p.Proxy != "" {
		if _, err := exec.LookPath("proxychains4"); err != nil {
			warn("proxychains4 is not installed (apt install proxychains4)")
		}
	}

	fd := int(os.Stdin.Fd())
	if !term.IsTerminal(fd) {
		fmt.Println(p.Command)
		info("Not a terminal: run the command yourself. Metasploit: db_import %s", filepath.Join(p.Dir, "nmap.xml"))
		return true
	}
	info("Suggested command below: change or add flags and press Enter to run it. An empty line cancels.")
	cmdline, ok := editLine(fd, "nmap> ", p.Command)
	cmdline = strings.TrimSpace(cmdline)
	if !ok || cmdline == "" {
		discard()
		fmt.Println("Cancelled, nothing was run.")
		return true
	}
	if p.Proxy != "" && !strings.Contains(cmdline, "proxychains") {
		warn("This command does not go through the proxy (%s): nmap would leave the machine without it.", p.Egress)
		fmt.Print("Run it anyway? [y/N] ")
		ans, _ := bufio.NewReader(os.Stdin).ReadString('\n')
		if a := strings.ToLower(strings.TrimSpace(ans)); a != "y" && a != "yes" {
			discard()
			fmt.Println("Cancelled, nothing was run.")
			return true
		}
	}

	// Ctrl+C belongs to nmap now (it stops cleanly and keeps partial output).
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt)
	defer signal.Stop(sig)
	cmd := exec.Command("/bin/sh", "-c", cmdline)
	cmd.Dir = p.Dir
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	err := cmd.Run()

	xmls, _ := filepath.Glob(filepath.Join(p.Dir, "*.xml"))
	if len(xmls) == 0 {
		if err != nil {
			fmt.Fprintln(os.Stderr, c.col(cRed, "[-]")+" "+err.Error())
		}
		warn("No XML in %s (was -oA/-oX changed?). The target list stays there.", p.Dir)
		return err == nil
	}
	c.request("__nmap done "+quoteAll([]string{p.Dir})[0], "", func(daemon.Msg) {})
	if err != nil {
		warn("nmap ended with %v; partial results kept", err)
	}
	info("Results in %s", p.Dir)
	info("Metasploit: db_import %s", xmls[0])
	info("Last run of %s is always at %s", p.Scope, filepath.Join(filepath.Dir(p.Dir), "latest"))
	return err == nil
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
