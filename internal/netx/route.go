package netx

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"time"
)

// DefaultGateway returns the IPv4 default gateway from /proc/net/route
// (Linux). It only reads kernel state; nothing is sent.
func DefaultGateway() (string, bool) {
	b, err := os.ReadFile("/proc/net/route")
	if err != nil {
		return "", false
	}
	lines := strings.Split(string(b), "\n")
	for _, line := range lines[1:] {
		f := strings.Fields(line)
		if len(f) < 3 || f[1] != "00000000" {
			continue
		}
		v, err := strconv.ParseUint(f[2], 16, 32)
		if err != nil || v == 0 {
			continue
		}
		// /proc/net/route stores addresses in little-endian hex.
		return fmt.Sprintf("%d.%d.%d.%d", byte(v), byte(v>>8), byte(v>>16), byte(v>>24)), true
	}
	return "", false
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
