// Package netx: an in-house SOCKS5 client (exposes the proxy reply code,
// which is needed to tell "refused" from "unreachable").
package netx

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"strconv"
	"time"
)

// SOCKS5 reply codes (RFC 1928).
const (
	RepOK          = 0x00
	RepFailure     = 0x01
	RepNotAllowed  = 0x02
	RepNetUnreach  = 0x03
	RepHostUnreach = 0x04
	RepRefused     = 0x05
	RepTTLExpired  = 0x06
)

type Socks struct {
	Addr       string // proxy host:port
	User, Pass string
	Timeout    time.Duration
}

func ParseSocks(raw string) (*Socks, error) {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "socks5" && u.Scheme != "socks5h") || u.Host == "" {
		return nil, fmt.Errorf("invalid proxy %q (format socks5://host:port)", raw)
	}
	s := &Socks{Addr: u.Host, Timeout: 10 * time.Second}
	if u.User != nil {
		s.User = u.User.Username()
		s.Pass, _ = u.User.Password()
	}
	if _, _, err := net.SplitHostPort(s.Addr); err != nil {
		s.Addr = net.JoinHostPort(s.Addr, "1080")
	}
	return s, nil
}

func (s *Socks) String() string { return "socks5://" + s.Addr }

// Connect opens a TCP connection to host:port through the proxy. It returns
// the reply code; the connection is only valid when rep == RepOK.
func (s *Socks) Connect(ctx context.Context, host string, port uint16) (net.Conn, byte, error) {
	d := net.Dialer{Timeout: s.Timeout}
	c, err := d.DialContext(ctx, "tcp", s.Addr)
	if err != nil {
		return nil, 0xff, fmt.Errorf("proxy %s unavailable: %w", s.Addr, err)
	}
	dl := time.Now().Add(s.Timeout)
	if t, ok := ctx.Deadline(); ok && t.Before(dl) {
		dl = t
	}
	c.SetDeadline(dl)
	rep, err := s.handshake(c, host, port)
	if err != nil || rep != RepOK {
		c.Close()
		return nil, rep, err
	}
	c.SetDeadline(time.Time{})
	return c, rep, nil
}

func (s *Socks) handshake(c net.Conn, host string, port uint16) (byte, error) {
	methods := []byte{0x05, 0x01, 0x00}
	if s.User != "" {
		methods = []byte{0x05, 0x02, 0x00, 0x02}
	}
	if _, err := c.Write(methods); err != nil {
		return 0xff, err
	}
	var hdr [2]byte
	if _, err := io.ReadFull(c, hdr[:]); err != nil {
		return 0xff, err
	}
	if hdr[0] != 0x05 {
		return 0xff, errors.New("invalid SOCKS reply")
	}
	switch hdr[1] {
	case 0x00:
	case 0x02:
		if len(s.User) > 255 || len(s.Pass) > 255 {
			return 0xff, errors.New("SOCKS user/password too long")
		}
		b := []byte{0x01, byte(len(s.User))}
		b = append(b, s.User...)
		b = append(b, byte(len(s.Pass)))
		b = append(b, s.Pass...)
		if _, err := c.Write(b); err != nil {
			return 0xff, err
		}
		if _, err := io.ReadFull(c, hdr[:]); err != nil {
			return 0xff, err
		}
		if hdr[1] != 0x00 {
			return 0xff, errors.New("SOCKS authentication rejected")
		}
	default:
		return 0xff, errors.New("the SOCKS proxy accepts none of the offered auth methods")
	}

	req := []byte{0x05, 0x01, 0x00}
	if ip := net.ParseIP(host); ip != nil && ip.To4() != nil {
		req = append(req, 0x01)
		req = append(req, ip.To4()...)
	} else {
		if len(host) > 255 {
			return 0xff, errors.New("host name too long")
		}
		req = append(req, 0x03, byte(len(host)))
		req = append(req, host...)
	}
	req = append(req, byte(port>>8), byte(port))
	if _, err := c.Write(req); err != nil {
		return 0xff, err
	}
	var rh [4]byte
	if _, err := io.ReadFull(c, rh[:]); err != nil {
		return 0xff, err
	}
	rep := rh[1]
	var skip int
	switch rh[3] {
	case 0x01:
		skip = 4
	case 0x04:
		skip = 16
	case 0x03:
		var l [1]byte
		if _, err := io.ReadFull(c, l[:]); err != nil {
			return rep, nil
		}
		skip = int(l[0])
	}
	if rep == RepOK {
		if _, err := io.ReadFull(c, make([]byte, skip+2)); err != nil {
			return 0xff, err
		}
	}
	return rep, nil
}

// DialContext is compatible with http.Transport and friends.
func (s *Socks) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	host, ps, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	p, err := strconv.Atoi(ps)
	if err != nil {
		return nil, err
	}
	c, rep, err := s.Connect(ctx, host, uint16(p))
	if err != nil {
		return nil, err
	}
	if rep != RepOK {
		return nil, fmt.Errorf("proxy: connection to %s refused (code %d)", addr, rep)
	}
	return c, nil
}

// Greet checks that the proxy answers a SOCKS5 method negotiation, without
// opening any stream. Used by the egress watchdog.
func (s *Socks) Greet(ctx context.Context) error {
	d := net.Dialer{Timeout: 5 * time.Second}
	c, err := d.DialContext(ctx, "tcp", s.Addr)
	if err != nil {
		return err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	methods := []byte{0x05, 0x01, 0x00}
	if s.User != "" {
		methods = []byte{0x05, 0x02, 0x00, 0x02}
	}
	if _, err := c.Write(methods); err != nil {
		return err
	}
	var hdr [2]byte
	if _, err := io.ReadFull(c, hdr[:]); err != nil {
		return err
	}
	if hdr[0] != 0x05 || hdr[1] == 0xff {
		return errors.New("not a usable SOCKS5 proxy")
	}
	return nil
}
