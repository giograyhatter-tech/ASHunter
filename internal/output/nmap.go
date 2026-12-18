package output

import (
	"bytes"
	"fmt"
	"strings"
	"time"

	"github.com/giograyhatter-tech/ASHunter/internal/cidr"
	"github.com/giograyhatter-tech/ASHunter/internal/probe"
)

var services = map[int]string{
	21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "domain", 80: "http", 110: "pop3",
	111: "rpcbind", 135: "msrpc", 139: "netbios-ssn", 143: "imap", 443: "https", 445: "microsoft-ds",
	465: "smtps", 587: "submission", 993: "imaps", 995: "pop3s", 1433: "ms-sql-s", 1521: "oracle",
	3306: "mysql", 3389: "ms-wbt-server", 5432: "postgresql", 5900: "vnc", 6379: "redis",
	8080: "http-proxy", 8443: "https-alt", 9200: "wap-wsp",
}

// NmapXML produces nmap-format XML (importable with `db_import` in
// Metasploit and readable by any tool that understands nmap -oX).
func NmapXML(asn int, runID int64, alive []HostInfo, ports []uint16, start, end time.Time, reduced bool) []byte {
	var b bytes.Buffer
	scanType := "syn"
	if reduced {
		scanType = "connect"
	}
	ps := make([]string, len(ports))
	for i, p := range ports {
		ps[i] = fmt.Sprint(p)
	}
	args := fmt.Sprintf("ashunter scan AS%d (run %d)", asn, runID)
	b.WriteString("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE nmaprun>\n")
	fmt.Fprintf(&b, "<nmaprun scanner=\"ashunter\" args=\"%s\" start=\"%d\" startstr=\"%s\" version=\"7.95\" xmloutputversion=\"1.05\">\n",
		args, start.Unix(), start.Format(time.ANSIC))
	fmt.Fprintf(&b, "<scaninfo type=\"%s\" protocol=\"tcp\" numservices=\"%d\" services=\"%s\"/>\n", scanType, len(ports), strings.Join(ps, ","))
	b.WriteString("<verbose level=\"0\"/>\n<debugging level=\"0\"/>\n")
	for _, h := range alive {
		reason, rttl := "syn-ack", 0
		if h.H != nil {
			if e, ok := h.H.Obs[probe.ProbeICMP]; ok {
				reason, rttl = "echo-reply", int(e.TTL)
			} else if len(h.V.Open) == 0 {
				reason = "reset"
			}
		}
		fmt.Fprintf(&b, "<host starttime=\"%d\" endtime=\"%d\"><status state=\"up\" reason=\"%s\" reason_ttl=\"%d\"/>\n",
			start.Unix(), end.Unix(), reason, rttl)
		fmt.Fprintf(&b, "<address addr=\"%s\" addrtype=\"ipv4\"/>\n<hostnames>\n</hostnames>\n<ports>", cidr.IPStr(h.IP))
		portXML := func(port int, state, why string) {
			ttl := 0
			if h.H != nil {
				ttl = int(h.H.Obs[probe.TCPProbe(uint16(port))].TTL)
			}
			name := services[port]
			if name == "" {
				name = "unknown"
			}
			fmt.Fprintf(&b, "<port protocol=\"tcp\" portid=\"%d\"><state state=\"%s\" reason=\"%s\" reason_ttl=\"%d\"/><service name=\"%s\" method=\"table\" conf=\"3\"/></port>",
				port, state, why, ttl, name)
		}
		for _, p := range h.V.Open {
			portXML(p, "open", "syn-ack")
		}
		for _, p := range h.V.Closed {
			portXML(p, "closed", "reset")
		}
		b.WriteString("</ports>\n")
		rtt := HostMeta(h).RTTms
		if rtt > 0 {
			us := int(rtt * 1000)
			fmt.Fprintf(&b, "<times srtt=\"%d\" rttvar=\"%d\" to=\"%d\"/>\n", us, us/2, us*4+100000)
		}
		b.WriteString("</host>\n")
	}
	fmt.Fprintf(&b, "<runstats><finished time=\"%d\" timestr=\"%s\" elapsed=\"%.2f\" exit=\"success\"/><hosts up=\"%d\" down=\"0\" total=\"%d\"/></runstats>\n",
		end.Unix(), end.Format(time.ANSIC), end.Sub(start).Seconds(), len(alive), len(alive))
	b.WriteString("</nmaprun>\n")
	return b.Bytes()
}
