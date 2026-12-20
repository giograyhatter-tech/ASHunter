package probe

import (
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	"github.com/giograyhatter-tech/ASHunter/internal/cidr"
)

// Through a transparent gateway the TCP handshake proves nothing (the gateway
// completes it), so a port only counts when the far end answers. Services
// answer their own protocol, not HTTP: each port gets the first message its
// usual service expects, so that the server replies with data ("open")
// instead of staying silent or hanging up.
//
// Every probe is the opening message of a normal client: a greeting or a
// read-only request (no login, no write, nothing printed).

// appProbe is what is sent to one port.
type appProbe struct {
	Name string
	// Banner: the service speaks first (SSH, FTP, SMTP...). Nothing is sent
	// for bannerWait; if no banner comes, the generic HTTP probe follows.
	Banner bool
	// Payload builds the first message; nil means the generic HTTP probe.
	Payload func(ip uint32, port uint16) []byte
	// NoFallback: never send the generic probe (printers would print it).
	NoFallback bool
}

// bannerWait is how long a speak-first service gets before the generic probe
// is sent. A late banner still counts: it is read until the timeout.
const bannerWait = 3 * time.Second

var (
	banner  = appProbe{Name: "banner", Banner: true}
	httpReq = appProbe{Name: "http", Payload: func(uint32, uint16) []byte { return []byte("HEAD / HTTP/1.0\r\n\r\n") }}
	tlsReq  = appProbe{Name: "tls", Payload: func(uint32, uint16) []byte { return tlsHello() }}
	pjlReq  = appProbe{Name: "pjl", NoFallback: true, Payload: fixed("\x1b%-12345X@PJL INFO ID\r\n\x1b%-12345X\r\n")}
	rtspReq = appProbe{Name: "rtsp", Payload: func(ip uint32, port uint16) []byte {
		return []byte(fmt.Sprintf("OPTIONS rtsp://%s:%d/ RTSP/1.0\r\nCSeq: 1\r\nUser-Agent: ASHunter\r\n\r\n", cidr.IPStr(ip), port))
	}}
)

// portProbes maps a port to its probe; any other port gets the HTTP one.
var portProbes = map[uint16]appProbe{
	// Services that speak first.
	21: banner, 22: banner, 23: banner, 25: banner, 110: banner, 143: banner,
	587: banner, 2121: banner, 2222: banner, 2323: banner, 3306: banner,
	5900: banner, 5901: banner, 5902: banner, 5903: banner,

	// TLS (HTTPS, mail, LDAP, SIP, WinRM, Kubernetes... over TLS).
	443: tlsReq, 465: tlsReq, 563: tlsReq, 636: tlsReq, 853: tlsReq, 990: tlsReq,
	992: tlsReq, 993: tlsReq, 994: tlsReq, 995: tlsReq, 2083: tlsReq, 2087: tlsReq,
	3269: tlsReq, 4433: tlsReq, 4443: tlsReq, 5061: tlsReq, 5443: tlsReq, 5986: tlsReq,
	6443: tlsReq, 7443: tlsReq, 8006: tlsReq, 8443: tlsReq, 8843: tlsReq, 9443: tlsReq,
	10000: tlsReq, 10443: tlsReq,

	// Protocol greetings.
	53:    {Name: "dns", Payload: fixed(dnsQuery())},
	139:   {Name: "netbios", Payload: fixed(netbiosSession())},
	389:   {Name: "ldap", Payload: fixed(ldapRootDSE())},
	445:   {Name: "smb", Payload: fixed(smbNegotiate())},
	554:   rtspReq,
	1433:  {Name: "mssql", Payload: fixed(mssqlPrelogin())},
	1723:  {Name: "pptp", Payload: fixed(pptpStart())},
	1883:  {Name: "mqtt", Payload: fixed(mqttConnect())},
	3389:  {Name: "rdp", Payload: fixed(rdpRequest())},
	5060:  {Name: "sip", Payload: sipOptions},
	5432:  {Name: "postgres", Payload: fixed("\x00\x00\x00\x08\x04\xd2\x16\x2f")},
	6379:  {Name: "redis", Payload: fixed("PING\r\n")},
	8554:  rtspReq,
	9100:  pjlReq,
	9101:  pjlReq,
	9102:  pjlReq,
	9103:  pjlReq,
	10554: rtspReq,
	11211: {Name: "memcached", Payload: fixed("version\r\n")},
}

// probeFor returns the probe of a port.
func probeFor(port uint16) appProbe {
	if p, ok := portProbes[port]; ok {
		return p
	}
	return httpReq
}

func fixed(s string) func(uint32, uint16) []byte {
	b := []byte(s)
	return func(uint32, uint16) []byte { return b }
}

// tlsHello is a TLS ClientHello, captured once from crypto/tls.
var tlsHello = sync.OnceValue(func() []byte {
	var cc captureConn
	tls.Client(&cc, &tls.Config{InsecureSkipVerify: true, ServerName: "localhost"}).Handshake()
	return cc.buf.Bytes()
})

// captureConn records what is written to it and reads nothing.
type captureConn struct{ buf bytes.Buffer }

func (c *captureConn) Read([]byte) (int, error)         { return 0, io.EOF }
func (c *captureConn) Write(p []byte) (int, error)      { return c.buf.Write(p) }
func (c *captureConn) Close() error                     { return nil }
func (c *captureConn) LocalAddr() net.Addr              { return &net.TCPAddr{} }
func (c *captureConn) RemoteAddr() net.Addr             { return &net.TCPAddr{} }
func (c *captureConn) SetDeadline(time.Time) error      { return nil }
func (c *captureConn) SetReadDeadline(time.Time) error  { return nil }
func (c *captureConn) SetWriteDeadline(time.Time) error { return nil }

// rdpRequest: TPKT + X.224 Connection Request + RDP Negotiation Request
// (TLS and CredSSP). Any RDP server answers with a Connection Confirm, NLA
// or not.
func rdpRequest() string {
	return "\x03\x00\x00\x13" + // TPKT v3, 19 bytes
		"\x0e\xe0\x00\x00\x00\x00\x00" + // X.224 CR
		"\x01\x00\x08\x00\x03\x00\x00\x00" // RDP_NEG_REQ: PROTOCOL_SSL | PROTOCOL_HYBRID
}

// smbNegotiate: SMB1 Negotiate offering NT LM 0.12 and SMB 2.x. Servers with
// SMB1 disabled answer it with an SMB2 Negotiate Response.
func smbNegotiate() string {
	var dialects bytes.Buffer
	for _, d := range []string{"NT LM 0.12", "SMB 2.002", "SMB 2.???"} {
		dialects.WriteByte(0x02)
		dialects.WriteString(d)
		dialects.WriteByte(0)
	}
	var smb bytes.Buffer
	smb.WriteString("\xffSMB\x72")              // protocol, command Negotiate
	smb.Write(make([]byte, 4))                  // status
	smb.WriteByte(0x18)                         // flags
	smb.WriteString("\x53\xc8")                 // flags2 (unicode, NT status, extended security, long names)
	smb.Write(make([]byte, 2+8+2+2))            // PID high, signature, reserved, TID
	smb.WriteString("\xff\xfe\x00\x00\x00\x00") // PID, UID, MID
	smb.WriteByte(0)                            // word count
	binary.Write(&smb, binary.LittleEndian, uint16(dialects.Len()))
	smb.Write(dialects.Bytes())
	n := smb.Len()
	return string([]byte{0, byte(n >> 16), byte(n >> 8), byte(n)}) + smb.String()
}

// netbiosSession: NetBIOS Session Request to *SMBSERVER (port 139). The
// server answers positive (0x82) or negative (0x83): either is an answer.
func netbiosSession() string {
	called := netbiosName("*SMBSERVER", 0x20)
	calling := netbiosName("ASHUNTER", 0x00)
	n := len(called) + len(calling)
	return string([]byte{0x81, 0, byte(n >> 8), byte(n)}) + called + calling
}

// netbiosName is the first-level encoding of a NetBIOS name.
func netbiosName(name string, suffix byte) string {
	raw := []byte(fmt.Sprintf("%-15s", name))
	raw = append(raw[:15], suffix)
	out := []byte{0x20}
	for _, c := range raw {
		out = append(out, 'A'+c>>4, 'A'+c&0x0f)
	}
	return string(append(out, 0))
}

// dnsQuery: DNS over TCP, NS of the root zone.
func dnsQuery() string {
	q := "\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00" + // header: 1 question, RD
		"\x00\x00\x02\x00\x01" // root, NS, IN
	return string([]byte{0, byte(len(q))}) + q
}

// ldapRootDSE: anonymous LDAP search of the root DSE (objectClass=*).
func ldapRootDSE() string {
	req := "\x04\x00" + // baseObject ""
		"\x0a\x01\x00\x0a\x01\x00" + // scope base, never deref aliases
		"\x02\x01\x00\x02\x01\x00" + // no size or time limit
		"\x01\x01\x00" + // typesOnly false
		"\x87\x0bobjectClass" + // present filter
		"\x30\x00" // all attributes
	op := "\x63" + string(byte(len(req))) + req
	msg := "\x02\x01\x01" + op // messageID 1
	return "\x30" + string(byte(len(msg))) + msg
}

// mssqlPrelogin: TDS PRELOGIN with VERSION and ENCRYPTION.
func mssqlPrelogin() string {
	opts := "\x00\x00\x0b\x00\x06" + // VERSION at 11, 6 bytes
		"\x01\x00\x11\x00\x01" + // ENCRYPTION at 17, 1 byte
		"\xff" + // end of options
		"\x09\x00\x00\x00\x00\x00" + // version
		"\x02" // encryption not supported
	n := 8 + len(opts)
	return string([]byte{0x12, 0x01, byte(n >> 8), byte(n), 0, 0, 0, 0}) + opts
}

// pptpStart: PPTP Start-Control-Connection-Request (156 bytes).
func pptpStart() string {
	var b bytes.Buffer
	for _, v := range []any{
		uint16(156), uint16(1), uint32(0x1a2b3c4d), uint16(1), uint16(0), // length, control message, magic, SCCRQ
		uint16(0x0100), uint16(0), uint32(1), uint32(1), uint16(0), uint16(0), // version 1.0, framing, bearer, channels, firmware
	} {
		binary.Write(&b, binary.BigEndian, v)
	}
	b.Write(make([]byte, 64+64)) // host name, vendor
	return b.String()
}

// mqttConnect: MQTT 3.1.1 CONNECT, clean session, client id "ah". The
// broker answers with CONNACK (accepted or not).
func mqttConnect() string {
	return "\x10\x0e\x00\x04MQTT\x04\x02\x00\x3c\x00\x02ah"
}

func sipOptions(ip uint32, port uint16) []byte {
	host := cidr.IPStr(ip)
	return []byte("OPTIONS sip:" + host + " SIP/2.0\r\n" +
		"Via: SIP/2.0/TCP ashunter.invalid;branch=z9hG4bK-ashunter\r\n" +
		"Max-Forwards: 70\r\n" +
		"From: <sip:probe@ashunter.invalid>;tag=ashunter\r\n" +
		"To: <sip:" + host + ">\r\n" +
		"Call-ID: ashunter-probe\r\n" +
		"CSeq: 1 OPTIONS\r\n" +
		"Content-Length: 0\r\n\r\n")
}

// What kind of service answered a port, kept in Obs.Opts of an open port by
// the transparent engine: the HTTP list and the TLS list of an IP come from it.
const (
	KindHTTP = "http" // answered "HTTP/..."
	KindTLS  = "tls"  // answered a TLS handshake or alert
)

// kindOf classifies the first bytes of an answer.
func kindOf(b []byte) string {
	switch {
	case bytes.HasPrefix(b, []byte("HTTP/")):
		return KindHTTP
	case len(b) >= 2 && (b[0] == 0x16 || b[0] == 0x15) && b[1] == 0x03:
		return KindTLS
	}
	return ""
}

// couldBeKind is true while b is too short to tell but may still become an
// HTTP or TLS answer.
func couldBeKind(b []byte) bool {
	return bytes.HasPrefix([]byte("HTTP/"), b) || (len(b) == 1 && (b[0] == 0x16 || b[0] == 0x15))
}
