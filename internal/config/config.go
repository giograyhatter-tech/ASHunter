// Package config define rutas del sistema y opciones configurables.
package config

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

const Version = "1.0.0"

type Paths struct {
	Data string // árbol de resultados
	DB   string // base de datos SQLite
	Sock string // socket unix del servicio
	Log  string // log cuando el servicio se lanza sin systemd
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

// Option es una opción ajustable con `set`.
type Option struct {
	Key, Default, Desc string
	Check              func(string) error
}

func isInt(min, max int) func(string) error {
	return func(v string) error {
		n, err := strconv.Atoi(v)
		if err != nil || n < min || n > max {
			return fmt.Errorf("debe ser un entero entre %d y %d", min, max)
		}
		return nil
	}
}

func isDur(v string) error {
	if _, err := time.ParseDuration(v); err != nil {
		return fmt.Errorf("duración no válida (ej: 2s, 500ms)")
	}
	return nil
}

func isOnOff(v string) error {
	if v != "on" && v != "off" {
		return fmt.Errorf("valores: on | off")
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
	{"rate", "2000", "paquetes/s (raw) o conexiones/s (connect)", isInt(1, 1000000)},
	{"ports", "80,443,22", "puertos TCP sondeados", isPorts},
	{"ackport", "80", "puerto de la sonda ACK (vacío = sin sonda ACK)", isPorts},
	{"icmp", "on", "ping ICMP echo (on|off)", isOnOff},
	{"canary", "auto", "puerto canario anti-firewall: auto | <puerto> | off", func(v string) error {
		if v == "auto" || v == "off" {
			return nil
		}
		return isInt(1, 65535)(v)
	}},
	{"retries", "2", "pasadas; las siguientes solo a IPs sin respuesta", isInt(1, 5)},
	{"wait", "2s", "espera de respuestas tardías (raw)", isDur},
	{"timeout", "3s", "timeout por conexión (connect/socks)", isDur},
	{"threads", "200", "conexiones simultáneas (connect/socks)", isInt(1, 5000)},
	{"egress", "auto", "salida: auto | raw | direct | socks5://host:puerto", func(v string) error {
		if v == "auto" || v == "raw" || v == "direct" || strings.HasPrefix(v, "socks5://") || strings.HasPrefix(v, "socks5h://") {
			return nil
		}
		return fmt.Errorf("valores: auto | raw | direct | socks5://host:puerto")
	}},
	{"fw.ratio", "0.95", "fracción de un /24 respondiendo idéntico => firewall", func(v string) error {
		f, err := strconv.ParseFloat(v, 64)
		if err != nil || f <= 0.5 || f > 1 {
			return fmt.Errorf("debe estar entre 0.5 y 1")
		}
		return nil
	}},
	{"fw.minsample", "64", "IPs asentadas de un /24 antes de decidir", isInt(8, 256)},
	{"sources", "ripe,radb", "fuentes de prefijos (ripe, radb)", func(v string) error {
		for _, s := range strings.Split(v, ",") {
			s = strings.TrimSpace(s)
			if s != "ripe" && s != "radb" && s != "" {
				return fmt.Errorf("fuente desconocida %q (ripe, radb)", s)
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

// ParsePorts parsea "80,443,8000-8010".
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
			return nil, fmt.Errorf("puerto no válido: %q", part)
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
