package probe

import (
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/giograyhatter-tech/ASHunter/internal/cidr"
)

func TestProbePayloads(t *testing.T) {
	ip, _ := cidr.ParseIP("203.0.113.7")
	get := func(port uint16) []byte { return probeFor(port).Payload(ip, port) }

	if rdp := get(3389); len(rdp) != 19 || rdp[0] != 3 || binary.BigEndian.Uint16(rdp[2:]) != 19 || rdp[5] != 0xe0 {
		t.Fatalf("rdp % x", rdp)
	}
	smb := get(445)
	if n := int(smb[1])<<16 | int(smb[2])<<8 | int(smb[3]); n != len(smb)-4 || !bytes.Equal(smb[4:9], []byte("\xffSMB\x72")) ||
		!bytes.Contains(smb, []byte("\x02SMB 2.002\x00")) {
		t.Fatalf("smb % x", smb)
	}
	nb := get(139)
	if nb[0] != 0x81 || int(nb[2])<<8|int(nb[3]) != len(nb)-4 || len(nb) != 72 {
		t.Fatalf("netbios % x", nb)
	}
	if dns := get(53); int(dns[0])<<8|int(dns[1]) != len(dns)-2 || len(dns) != 19 {
		t.Fatalf("dns % x", dns)
	}
	if ldap := get(389); ldap[0] != 0x30 || int(ldap[1]) != len(ldap)-2 || ldap[5] != 0x63 || int(ldap[6]) != len(ldap)-7 {
		t.Fatalf("ldap % x", ldap)
	}
	if ms := get(1433); ms[0] != 0x12 || int(binary.BigEndian.Uint16(ms[2:])) != len(ms) {
		t.Fatalf("mssql % x", ms)
	}
	if pp := get(1723); len(pp) != 156 || binary.BigEndian.Uint16(pp) != 156 || binary.BigEndian.Uint32(pp[4:]) != 0x1a2b3c4d {
		t.Fatalf("pptp % x", pp)
	}
	if mq := get(1883); mq[0] != 0x10 || int(mq[1]) != len(mq)-2 {
		t.Fatalf("mqtt % x", mq)
	}
	if pg := get(5432); len(pg) != 8 || binary.BigEndian.Uint32(pg) != 8 {
		t.Fatalf("postgres % x", pg)
	}
	if r := string(get(554)); !strings.HasPrefix(r, "OPTIONS rtsp://203.0.113.7:554/ RTSP/1.0\r\n") || !strings.HasSuffix(r, "\r\n\r\n") {
		t.Fatalf("rtsp %q", r)
	}
	if s := string(get(5060)); !strings.HasPrefix(s, "OPTIONS sip:203.0.113.7 SIP/2.0\r\n") || !strings.HasSuffix(s, "\r\n\r\n") {
		t.Fatalf("sip %q", s)
	}
	for _, p := range []uint16{443, 4433, 8006, 10000} {
		if h := get(p); len(h) < 50 || h[0] != 0x16 {
			t.Fatalf("port %d: tls % x", p, h[:8])
		}
	}
	if h := get(443); len(h) < 50 || h[0] != 0x16 {
		t.Fatalf("tls % x", h[:8])
	}
	for _, p := range []uint16{80, 8000, 8080, 7547} {
		if string(get(p)) != "HEAD / HTTP/1.0\r\n\r\n" {
			t.Fatalf("port %d: not the HTTP probe", p)
		}
	}
	for _, p := range []uint16{21, 22, 23, 25, 3306, 5900} {
		if !probeFor(p).Banner {
			t.Fatalf("port %d should wait for a banner", p)
		}
	}
	if pj := probeFor(9100); !pj.NoFallback || strings.Contains(string(pj.Payload(ip, 9100)), "HTTP") {
		t.Fatal("printer ports must never get HTTP (it would be printed)")
	}
}

// fakeServer listens on loopback and handles every connection with h.
func fakeServer(t *testing.T, h func(c net.Conn)) string {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); h(c) }()
		}
	}()
	return ln.Addr().String()
}

// transparentTo returns a transparent engine whose connections all go to addr
// (as the gateway would take them to the target).
func transparentTo(addr string, timeout time.Duration) *connectEngine {
	return &connectEngine{plan: Plan{Timeout: timeout}, transparent: true,
		addr: func(uint32, uint16) string { return addr }}
}

func TestTransparentProtocolProbes(t *testing.T) {
	ip, _ := cidr.ParseIP("203.0.113.7")
	ctx := context.Background()

	// An RDP server answers only to an RDP request; HTTP gets nothing.
	rdp := fakeServer(t, func(c net.Conn) {
		b := make([]byte, 19)
		c.SetReadDeadline(time.Now().Add(3 * time.Second))
		if n, _ := c.Read(b); n >= 4 && b[0] == 3 && b[1] == 0 {
			c.Write([]byte("\x03\x00\x00\x13\x0e\xd0\x00\x00\x12\x34\x00\x02\x00\x08\x00\x01\x00\x00\x00"))
		}
		time.Sleep(4 * time.Second)
	})
	if st, _, _ := transparentTo(rdp, 2*time.Second).tryTransparent(ctx, ip, 3389); st != "open" {
		t.Fatalf("RDP server with its own probe: %q, want open", st)
	}
	if st, _, _ := transparentTo(rdp, 2*time.Second).tryTransparent(ctx, ip, 8080); st != "" {
		t.Fatalf("RDP server sent HTTP: %q, want no answer", st)
	}

	// A speak-first service.
	ssh := fakeServer(t, func(c net.Conn) { c.Write([]byte("SSH-2.0-OpenSSH_9.6\r\n")); time.Sleep(time.Second) })
	if st, rtt, kind := transparentTo(ssh, 5*time.Second).tryTransparent(ctx, ip, 22); st != "open" || rtt > time.Second || kind != "" {
		t.Fatalf("banner: %q in %v (%q)", st, rtt, kind)
	}

	// A banner port running something else: HTTP after bannerWait.
	web := fakeServer(t, func(c net.Conn) {
		b := make([]byte, 64)
		if n, _ := c.Read(b); n > 0 && bytes.HasPrefix(b, []byte("HEAD ")) {
			c.Write([]byte("HTTP/1.0 400 Bad Request\r\n\r\n"))
		}
	})
	if st, rtt, kind := transparentTo(web, 6*time.Second).tryTransparent(ctx, ip, 21); st != "open" || rtt < bannerWait || kind != KindHTTP {
		t.Fatalf("fallback: %q in %v (%q)", st, rtt, kind)
	}

	// HTTP that comes byte by byte, and a TLS server (an alert, as old
	// servers send to a hello they do not like).
	slow := fakeServer(t, func(c net.Conn) {
		c.Read(make([]byte, 64))
		for _, ch := range "HTTP/1.1 200 OK\r\n\r\n" {
			c.Write([]byte{byte(ch)})
			time.Sleep(20 * time.Millisecond)
		}
	})
	if st, _, kind := transparentTo(slow, 3*time.Second).tryTransparent(ctx, ip, 5001); st != "open" || kind != KindHTTP {
		t.Fatalf("slow HTTP: %q (%q)", st, kind)
	}
	tlsSrv := fakeServer(t, func(c net.Conn) {
		c.Read(make([]byte, 512))
		c.Write([]byte{0x15, 0x03, 0x01, 0x00, 0x02, 0x02, 0x28})
		time.Sleep(time.Second)
	})
	if st, _, kind := transparentTo(tlsSrv, 3*time.Second).tryTransparent(ctx, ip, 8443); st != "open" || kind != KindTLS {
		t.Fatalf("TLS: %q (%q)", st, kind)
	}

	// Refused (the far end hangs up at once) and silent.
	closer := fakeServer(t, func(c net.Conn) {})
	if st, _, _ := transparentTo(closer, 2*time.Second).tryTransparent(ctx, ip, 80); st != "closed" {
		t.Fatalf("hang-up: %q, want closed", st)
	}
	silent := fakeServer(t, func(c net.Conn) { time.Sleep(3 * time.Second) })
	if st, _, _ := transparentTo(silent, time.Second).tryTransparent(ctx, ip, 80); st != "" {
		t.Fatalf("silent: %q, want no evidence", st)
	}

	// A printer gets PJL only, never HTTP, even when it stays silent.
	var mu sync.Mutex
	var got []byte
	printer := fakeServer(t, func(c net.Conn) {
		b := make([]byte, 256)
		c.SetReadDeadline(time.Now().Add(5 * time.Second))
		for {
			n, err := c.Read(b)
			mu.Lock()
			got = append(got, b[:n]...)
			mu.Unlock()
			if err != nil {
				return
			}
		}
	})
	transparentTo(printer, 4*time.Second).tryTransparent(ctx, ip, 9100)
	time.Sleep(100 * time.Millisecond)
	mu.Lock()
	defer mu.Unlock()
	if !bytes.Contains(got, []byte("@PJL INFO ID")) || bytes.Contains(got, []byte("HTTP")) {
		t.Fatalf("printer received %q", got)
	}
}

func TestKindOf(t *testing.T) {
	for in, want := range map[string]string{
		"HTTP/1.1 200 OK":       KindHTTP,
		"HTTP/1.0 400":          KindHTTP,
		"\x16\x03\x03\x00\x5a":  KindTLS,
		"\x15\x03\x01\x00\x02":  KindTLS,
		"RTSP/1.0 200 OK":       "",
		"SSH-2.0-OpenSSH":       "",
		"\x03\x00\x00\x13\x0e":  "",
		"220 FTP server ready.": "",
	} {
		if got := kindOf([]byte(in)); got != want {
			t.Errorf("kindOf(%q) = %q, want %q", in, got, want)
		}
	}
	for in, want := range map[string]bool{"H": true, "HTT": true, "\x16": true, "HX": false, "S": false, "\x03": false} {
		if got := couldBeKind([]byte(in)); got != want {
			t.Errorf("couldBeKind(%q) = %v, want %v", in, got, want)
		}
	}
}
