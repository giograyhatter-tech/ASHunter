// Package config holds system paths and the tunable options.
package config

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

// Version is overridden at build time with -ldflags "-X .../config.Version=...".
var Version = "dev"

type Paths struct {
	Data string // results tree
	DB   string // SQLite database
	Sock string // service unix socket
	Log  string // log file when the service is started without systemd
}

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func DefaultPaths() Paths {
	return Paths{
		Data: env("ASHUNTER_DATA", "/usr/share/ASHunter"),
		DB:   env("ASHUNTER_DB", "/var/lib/ashunter/ashunter.db"),
		Sock: env("ASHUNTER_SOCK", "/run/ashunter/ashunter.sock"),
		Log:  env("ASHUNTER_LOG", "/var/log/ashunter.log"),
	}
}

// Option is a setting adjustable with `set`.
type Option struct {
	Key, Default, Desc string
	Check              func(string) error
}

func isInt(min, max int) func(string) error {
	return func(v string) error {
		n, err := strconv.Atoi(v)
		if err != nil || n < min || n > max {
			return fmt.Errorf("must be an integer between %d and %d", min, max)
		}
		return nil
	}
}

func isDur(v string) error {
	if _, err := time.ParseDuration(v); err != nil {
		return fmt.Errorf("invalid duration (e.g. 2s, 500ms)")
	}
	return nil
}

func isOnOff(v string) error {
	if v != "on" && v != "off" {
		return fmt.Errorf("values: on | off")
	}
	return nil
}

func isPorts(v string) error {
	if v == "" {
		return nil
	}
	_, err := ParsePorts(v)
	return err
}

var Options = []Option{
	{"rate", "2000", "packets/s (raw) or connections/s (connect)", isInt(1, 1000000)},
	{"ports", "80,443,22", "TCP ports probed", isPorts},
	{"ackport", "80", "port for the ACK probe (empty = no ACK probe)", isPorts},
	{"icmp", "on", "ICMP echo ping (on|off)", isOnOff},
	{"canary", "auto", "anti-firewall canary port: auto | <port> | off", func(v string) error {
		if v == "auto" || v == "off" {
			return nil
		}
		return isInt(1, 65535)(v)
	}},
	{"retries", "1", "passes over the AS (1 = one pass; extra passes only re-probe silent IPs)", isInt(1, 5)},
	{"wait", "2s", "wait for late replies (raw)", isDur},
	{"timeout", "3s", "per-connection timeout (direct connect)", isDur},
	{"threads", "200", "concurrent connections (direct connect)", isInt(1, 5000)},
	{"egress", "auto", "egress policy: auto | direct | tor | socks5://host:port (never falls back to direct)", func(v string) error {
		if v == "auto" || v == "direct" || v == "tor" || strings.HasPrefix(v, "socks5://") || strings.HasPrefix(v, "socks5h://") {
			return nil
		}
		return fmt.Errorf("values: auto | direct | tor | socks5://host:port")
	}},
	{"egress.check", "15s", "egress watchdog interval during scans (min 2s)", func(v string) error {
		d, err := time.ParseDuration(v)
		if err != nil || d < 2*time.Second {
			return fmt.Errorf("a duration of at least 2s")
		}
		return nil
	}},
	{"proxy.rate", "200", "connections/s through Tor or a SOCKS5 proxy", isInt(1, 10000)},
	{"proxy.threads", "512", "max concurrent connections through Tor or a SOCKS5 proxy (starts at 64 and adapts to the latency)", isInt(1, 1000)},
	{"proxy.timeout", "10s", "per-connection timeout through Tor or a SOCKS5 proxy", isDur},
	{"fw.ratio", "0.95", "share of a /24 answering identically => firewall", func(v string) error {
		f, err := strconv.ParseFloat(v, 64)
		if err != nil || f <= 0.5 || f > 1 {
			return fmt.Errorf("must be between 0.5 and 1")
		}
		return nil
	}},
	{"fw.minsample", "64", "settled IPs of a /24 before deciding", isInt(8, 256)},
	{"sources", "ripe,radb", "prefix sources (ripe, radb)", func(v string) error {
		for _, s := range strings.Split(v, ",") {
			s = strings.TrimSpace(s)
			if s != "ripe" && s != "radb" && s != "" {
				return fmt.Errorf("unknown source %q (ripe, radb)", s)
			}
		}
		return nil
	}},
}

func Lookup(key string) (Option, bool) {
	for _, o := range Options {
		if o.Key == key {
			return o, true
		}
	}
	return Option{}, false
}

// ParsePorts parses "80,443,8000-8010".
func ParsePorts(v string) ([]uint16, error) {
	var out []uint16
	seen := map[uint16]bool{}
	for _, part := range strings.Split(v, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		lo, hi := part, part
		if i := strings.Index(part, "-"); i > 0 {
			lo, hi = part[:i], part[i+1:]
		}
		a, err1 := strconv.Atoi(lo)
		b, err2 := strconv.Atoi(hi)
		if err1 != nil || err2 != nil || a < 1 || b > 65535 || a > b {
			return nil, fmt.Errorf("invalid port: %q", part)
		}
		for p := a; p <= b; p++ {
			if !seen[uint16(p)] {
				seen[uint16(p)] = true
				out = append(out, uint16(p))
			}
		}
	}
	return out, nil
}
