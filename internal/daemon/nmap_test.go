package daemon

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const xmlHead = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE nmaprun>
<nmaprun scanner="nmap" args="nmap -sV -Pn -n" start="1000" version="7.95" xmloutputversion="1.05">
<scaninfo type="syn" protocol="tcp" numservices="1000" services="1-1000"/>
<verbose level="0"/>
<debugging level="0"/>
`

func host(ip string, end int) string {
	return `<host starttime="1000" endtime="` + itoa(end) + `"><status state="up" reason="user-set"/>
<address addr="` + ip + `" addrtype="ipv4"/><hostnames></hostnames>
<ports><port protocol="tcp" portid="22"><state state="open"/><service name="ssh"/></port></ports>
</host>
`
}

func itoa(n int) string {
	s := ""
	for {
		s = string(rune('0'+n%10)) + s
		n /= 10
		if n == 0 {
			return s
		}
	}
}

func setup(t *testing.T, targets ...string) string {
	dir := filepath.Join(t.TempDir(), "_nmap", "20261218-100000")
	if err := writeLines(filepath.Join(dir, "targets.txt"), targets); err != nil {
		t.Fatal(err)
	}
	return dir
}

func write(t *testing.T, path, s string) {
	if err := os.WriteFile(path, []byte(s), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestNmapComplete(t *testing.T) {
	dir := setup(t, "192.0.2.1", "192.0.2.2", "192.0.2.3")
	// 192.0.2.3 was down: no <host> block, but the run finished.
	write(t, filepath.Join(dir, "part1.xml"), xmlHead+host("192.0.2.1", 1100)+host("192.0.2.2", 1200)+
		`<runstats><finished time="1300" exit="success"/><hosts up="2" down="1" total="3"/></runstats></nmaprun>`)
	st := &nmapState{Attempts: []nmapAttempt{{Part: 1, Input: "targets.txt", Output: "part1", Started: "x", Ended: "y"}}}
	done := analyzeNmap(dir, st)
	if st.Status != "done" || st.Pending != 0 || len(done) != 3 || st.Attempts[0].Result != "complete" {
		t.Fatalf("got %+v", st)
	}
}

func TestNmapInterruptedThenResumed(t *testing.T) {
	dir := setup(t, "192.0.2.1", "192.0.2.2", "192.0.2.3")
	// nmap died: XML cut in the middle of the second host, no runstats.
	cut := xmlHead + host("192.0.2.1", 1100) + `<host starttime="1000"><status state="up"/><address addr="192.0.2.2" addrtype="ipv4"/>`
	write(t, filepath.Join(dir, "part1.xml"), cut)
	st := &nmapState{Attempts: []nmapAttempt{{Part: 1, Input: "targets.txt", Output: "part1", Started: "x", Ended: "y"}}}
	done := analyzeNmap(dir, st)
	if st.Status != "incomplete" || st.Done != 1 || st.Pending != 2 {
		t.Fatalf("got %+v", st)
	}
	if !strings.HasPrefix(st.Attempts[0].Result, "interrupted") {
		t.Fatalf("result %q", st.Attempts[0].Result)
	}
	pend := pendingIPs(dir, done)
	if strings.Join(pend, ",") != "192.0.2.2,192.0.2.3" {
		t.Fatalf("pending %v", pend)
	}
	// The kept host is already in a valid merged nmap.xml.
	m, err := os.ReadFile(filepath.Join(dir, "nmap.xml"))
	if err != nil || !strings.Contains(string(m), `addr="192.0.2.1"`) || !strings.HasSuffix(string(m), "</nmaprun>\n") {
		t.Fatalf("merged xml: %v\n%s", err, m)
	}

	// Second attempt on the pending IPs finishes.
	writeLines(filepath.Join(dir, "pending-2.txt"), pend)
	write(t, filepath.Join(dir, "part2.xml"), xmlHead+host("192.0.2.2", 2100)+
		`<runstats><finished time="2300" exit="success"/></runstats></nmaprun>`)
	st.Attempts = append(st.Attempts, nmapAttempt{Part: 2, Input: "pending-2.txt", Output: "part2", Started: "x", Ended: "y"})
	analyzeNmap(dir, st)
	if st.Status != "done" || st.Done != 3 {
		t.Fatalf("got %+v", st)
	}
	m, _ = os.ReadFile(filepath.Join(dir, "nmap.xml"))
	if strings.Count(string(m), "<host ") != 2 || !strings.Contains(string(m), `exit="success"`) {
		t.Fatalf("merged xml:\n%s", m)
	}
	if l, err := os.Readlink(filepath.Join(filepath.Dir(dir), "latest")); err == nil && l != filepath.Base(dir) {
		t.Fatalf("latest -> %s", l)
	}
}

func TestNmapEgressCutoff(t *testing.T) {
	dir := setup(t, "192.0.2.1", "192.0.2.2")
	// The egress was lost at 1150: the host closed at 1200 is not trusted.
	write(t, filepath.Join(dir, "part1.xml"), xmlHead+host("192.0.2.1", 1100)+host("192.0.2.2", 1200))
	st := &nmapState{Attempts: []nmapAttempt{{Part: 1, Input: "targets.txt", Output: "part1", Started: "x", Ended: "y",
		Cutoff: 1150, Result: "egress lost: test"}}}
	done := analyzeNmap(dir, st)
	if st.Done != 1 || !done["192.0.2.1"] || done["192.0.2.2"] || st.Status != "incomplete" {
		t.Fatalf("got %+v done=%v", st, done)
	}
}
