// Package sources fetches the IPv4 prefixes of an AS from public sources.
package sources

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/giograyhatter-tech/ASHunter/internal/cidr"
)

type DialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// RIPE queries the prefixes announced in BGP (RIPEstat, no API key).
func RIPE(ctx context.Context, c *http.Client, asn int) ([]cidr.Prefix, error) {
	url := fmt.Sprintf("https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS%d&sourceapp=ashunter", asn)
	req, _ := http.NewRequestWithContext(ctx, "GET", url, nil)
	req.Header.Set("User-Agent", "ashunter")
	resp, err := c.Do(req)
	if err != nil {
		return nil, fmt.Errorf("ripe: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("ripe: HTTP %d", resp.StatusCode)
	}
	var v struct {
		Data struct {
			Prefixes []struct {
				Prefix string `json:"prefix"`
			} `json:"prefixes"`
		} `json:"data"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 32<<20)).Decode(&v); err != nil {
		return nil, fmt.Errorf("ripe: invalid response: %w", err)
	}
	var out []cidr.Prefix
	for _, p := range v.Data.Prefixes {
		if strings.Contains(p.Prefix, ":") {
			continue // IPv6 is out of scope
		}
		if pp, err := cidr.ParsePrefix(p.Prefix); err == nil {
			out = append(out, pp)
		}
	}
	return cidr.Dedup(out), nil
}

// RADB queries route: objects registered with origin ASxxxx (whois TCP 43).
func RADB(ctx context.Context, dial DialFunc, asn int) ([]cidr.Prefix, error) {
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	c, err := dial(ctx, "tcp", "whois.radb.net:43")
	if err != nil {
		return nil, fmt.Errorf("radb: %w", err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(60 * time.Second))
	if _, err := fmt.Fprintf(c, "-i origin AS%d\r\n", asn); err != nil {
		return nil, fmt.Errorf("radb: %w", err)
	}
	var out []cidr.Prefix
	sc := bufio.NewScanner(io.LimitReader(c, 64<<20))
	sc.Buffer(make([]byte, 64*1024), 1<<20)
	for sc.Scan() {
		line := sc.Text()
		if !strings.HasPrefix(line, "route:") {
			continue // route6: out of scope
		}
		if pp, err := cidr.ParsePrefix(strings.TrimSpace(strings.TrimPrefix(line, "route:"))); err == nil {
			out = append(out, pp)
		}
	}
	if err := sc.Err(); err != nil && len(out) == 0 {
		return nil, fmt.Errorf("radb: %w", err)
	}
	return cidr.Dedup(out), nil
}

// File reads ranges from a free-text file: CIDRs, single IPs or a-b ranges.
func File(path string) ([]cidr.Prefix, []string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, err
	}
	var lines []string
	for _, l := range strings.Split(string(b), "\n") {
		if i := strings.Index(l, "#"); i >= 0 {
			l = l[:i]
		}
		lines = append(lines, l)
	}
	ps, bad := cidr.Extract(strings.Join(lines, "\n"))
	return cidr.Dedup(ps), bad, nil
}
