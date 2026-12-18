// Package netx: cliente SOCKS5 propio (expone el código de respuesta del
// proxy, que necesitamos para distinguir "rechazado" de "inalcanzable").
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

// Códigos de respuesta SOCKS5 (RFC 1928).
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
	Addr       string // host:puerto del proxy
	User, Pass string
	Timeout    time.Duration
}

func ParseSocks(raw string) (*Socks, error) {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "socks5" && u.Scheme != "socks5h") || u.Host == "" {
		return nil, fmt.Errorf("proxy no válido %q (formato socks5://host:puerto)", raw)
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

// Connect abre una conexión TCP a host:port a través del proxy. Devuelve el
// código de respuesta; la conexión solo es válida si rep == RepOK.
func (s *Socks) Connect(ctx context.Context, host string, port uint16) (net.Conn, byte, error) {
	d := net.Dialer{Timeout: s.Timeout}
	c, err := d.DialContext(ctx, "tcp", s.Addr)
	if err != nil {
		return nil, 0xff, fmt.Errorf("proxy %s no disponible: %w", s.Addr, err)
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
		return 0xff, errors.New("respuesta SOCKS no válida")
	}
	switch hdr[1] {
	case 0x00:
	case 0x02:
		if len(s.User) > 255 || len(s.Pass) > 255 {
			return 0xff, errors.New("usuario/contraseña SOCKS demasiado largos")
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
			return 0xff, errors.New("autenticación SOCKS rechazada")
		}
	default:
		return 0xff, errors.New("el proxy SOCKS no acepta ningún método de autenticación ofrecido")
	}

	req := []byte{0x05, 0x01, 0x00}
	if ip := net.ParseIP(host); ip != nil && ip.To4() != nil {
		req = append(req, 0x01)
		req = append(req, ip.To4()...)
	} else {
		if len(host) > 255 {
			return 0xff, errors.New("nombre de host demasiado largo")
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

// DialContext es compatible con http.Transport y similares.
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
		return nil, fmt.Errorf("proxy: conexión a %s rechazada (código %d)", addr, rep)
	}
	return c, nil
}
