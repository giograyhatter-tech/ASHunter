// Package sched parses scan schedules, crontab style:
//
//	30 2 * * 1-5            (min hour day-of-month month day-of-week)
//	@hourly @daily @weekly @monthly @yearly
//	@every 6h | every 30m | every 2d
//	daily 03:00 | weekly mon,thu 02:30 | once 2026-12-24 03:00
package sched

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

type Spec struct {
	Raw   string
	every time.Duration
	cron  *cronExpr
	once  time.Time
}

func (s Spec) Once() bool { return !s.once.IsZero() }

// Parse accepts the formats documented above (as a list of words).
func Parse(args []string) (Spec, error) {
	if len(args) == 0 {
		return Spec{}, fmt.Errorf("missing schedule")
	}
	raw := strings.Join(args, " ")
	sp := Spec{Raw: raw}
	// Crontab format: 5 plain fields, or shortcuts like @daily, @every 6h...
	if len(args) == 5 && looksCron(args[0]) {
		return withCron(sp, raw)
	}
	switch strings.ToLower(args[0]) {
	case "@hourly":
		return withCron(sp, "0 * * * *")
	case "@daily", "@midnight":
		return withCron(sp, "0 0 * * *")
	case "@weekly":
		return withCron(sp, "0 0 * * 0")
	case "@monthly":
		return withCron(sp, "0 0 1 * *")
	case "@yearly", "@annually":
		return withCron(sp, "0 0 1 1 *")
	case "@every":
		args = append([]string{"every"}, args[1:]...)
	}
	switch strings.ToLower(args[0]) {
	case "every":
		if len(args) != 2 {
			return sp, fmt.Errorf("usage: every <duration>  (e.g. every 6h, every 1d)")
		}
		d, err := parseDur(args[1])
		if err != nil {
			return sp, err
		}
		if d < 5*time.Minute {
			return sp, fmt.Errorf("the minimum interval is 5m")
		}
		sp.every = d
		return sp, nil
	case "hourly":
		return withCron(sp, "0 * * * *")
	case "daily":
		if len(args) != 2 {
			return sp, fmt.Errorf("usage: daily HH:MM")
		}
		h, m, err := hhmm(args[1])
		if err != nil {
			return sp, err
		}
		return withCron(sp, fmt.Sprintf("%d %d * * *", m, h))
	case "weekly":
		if len(args) != 3 {
			return sp, fmt.Errorf("usage: weekly mon,thu HH:MM")
		}
		h, m, err := hhmm(args[2])
		if err != nil {
			return sp, err
		}
		return withCron(sp, fmt.Sprintf("%d %d * * %s", m, h, args[1]))
	case "cron":
		expr := strings.Trim(strings.Join(args[1:], " "), `"'`)
		return withCron(sp, expr)
	case "once", "at":
		if len(args) != 3 {
			return sp, fmt.Errorf("usage: once YYYY-MM-DD HH:MM")
		}
		t, err := time.ParseInLocation("2006-01-02 15:04", args[1]+" "+args[2], time.Local)
		if err != nil {
			return sp, fmt.Errorf("invalid date: %v", err)
		}
		sp.once = t
		return sp, nil
	}
	return sp, fmt.Errorf("unknown schedule %q (crontab fields, @daily, @every, daily, weekly, once)", args[0])
}

func looksCron(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if !strings.ContainsRune("0123456789*,-/", r) {
			return false
		}
	}
	return true
}

// SplitLine splits an ASHunter crontab line into schedule and AS:
//
//	30 2 * * 1-5  AS64500
//	@every 6h     AS64500
func SplitLine(line string) (Spec, string, error) {
	f := strings.Fields(line)
	if len(f) < 2 {
		return Spec{}, "", fmt.Errorf("incomplete line: %q", line)
	}
	as := f[len(f)-1]
	sp, err := Parse(f[:len(f)-1])
	return sp, as, err
}

func withCron(sp Spec, expr string) (Spec, error) {
	c, err := parseCron(expr)
	if err != nil {
		return sp, err
	}
	sp.cron = c
	return sp, nil
}

func parseDur(s string) (time.Duration, error) {
	if strings.HasSuffix(s, "d") {
		n, err := strconv.Atoi(strings.TrimSuffix(s, "d"))
		if err != nil || n <= 0 {
			return 0, fmt.Errorf("invalid duration %q", s)
		}
		return time.Duration(n) * 24 * time.Hour, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil {
		return 0, fmt.Errorf("invalid duration %q (e.g. 30m, 6h, 1d)", s)
	}
	return d, nil
}

func hhmm(s string) (int, int, error) {
	t, err := time.Parse("15:04", s)
	if err != nil {
		return 0, 0, fmt.Errorf("invalid time %q (HH:MM)", s)
	}
	return t.Hour(), t.Minute(), nil
}

// Next returns the next run strictly after "after".
// For a "once" already in the past it returns the zero time.
func (s Spec) Next(after time.Time) time.Time {
	switch {
	case s.every > 0:
		return after.Add(s.every)
	case s.cron != nil:
		return s.cron.next(after)
	case !s.once.IsZero():
		if s.once.After(after) {
			return s.once
		}
	}
	return time.Time{}
}

// ---------- 5-field cron ----------

type cronExpr struct {
	min, hour, dom, mon, dow [64]bool
	domStar, dowStar         bool
}

var dowNames = map[string]int{"sun": 0, "mon": 1, "tue": 2, "wed": 3, "thu": 4, "fri": 5, "sat": 6}

func parseCron(expr string) (*cronExpr, error) {
	f := strings.Fields(expr)
	if len(f) != 5 {
		return nil, fmt.Errorf("cron needs 5 fields: min hour day-of-month month day-of-week")
	}
	c := &cronExpr{domStar: f[2] == "*", dowStar: f[4] == "*"}
	specs := []struct {
		set      *[64]bool
		lo, hi   int
		names    map[string]int
		fieldTxt string
	}{
		{&c.min, 0, 59, nil, f[0]},
		{&c.hour, 0, 23, nil, f[1]},
		{&c.dom, 1, 31, nil, f[2]},
		{&c.mon, 1, 12, nil, f[3]},
		{&c.dow, 0, 7, dowNames, f[4]},
	}
	for _, s := range specs {
		if err := parseField(s.fieldTxt, s.lo, s.hi, s.names, s.set); err != nil {
			return nil, fmt.Errorf("cron %q: %v", s.fieldTxt, err)
		}
	}
	if c.dow[7] {
		c.dow[0] = true
	}
	return c, nil
}

func parseField(txt string, lo, hi int, names map[string]int, set *[64]bool) error {
	for _, part := range strings.Split(txt, ",") {
		step := 1
		if i := strings.Index(part, "/"); i >= 0 {
			n, err := strconv.Atoi(part[i+1:])
			if err != nil || n <= 0 {
				return fmt.Errorf("invalid step")
			}
			step = n
			part = part[:i]
		}
		a, b := lo, hi
		if part != "*" {
			val := func(s string) (int, error) {
				if v, ok := names[strings.ToLower(s)]; ok {
					return v, nil
				}
				return strconv.Atoi(s)
			}
			var err error
			if i := strings.Index(part, "-"); i > 0 {
				if a, err = val(part[:i]); err != nil {
					return err
				}
				if b, err = val(part[i+1:]); err != nil {
					return err
				}
			} else {
				if a, err = val(part); err != nil {
					return err
				}
				b = a
				if step > 1 {
					b = hi
				}
			}
		}
		if a < lo || b > hi || a > b {
			return fmt.Errorf("out of range %d-%d", lo, hi)
		}
		for v := a; v <= b; v += step {
			set[v] = true
		}
	}
	return nil
}

func (c *cronExpr) dayOK(t time.Time) bool {
	d := c.dom[t.Day()]
	w := c.dow[int(t.Weekday())]
	switch {
	case c.domStar && c.dowStar:
		return true
	case c.domStar:
		return w
	case c.dowStar:
		return d
	default:
		return d || w
	}
}

func (c *cronExpr) next(after time.Time) time.Time {
	t := after.Truncate(time.Minute).Add(time.Minute)
	limit := t.AddDate(5, 0, 0)
	for t.Before(limit) {
		if !c.mon[int(t.Month())] {
			t = time.Date(t.Year(), t.Month()+1, 1, 0, 0, 0, 0, t.Location())
			continue
		}
		if !c.dayOK(t) {
			t = time.Date(t.Year(), t.Month(), t.Day()+1, 0, 0, 0, 0, t.Location())
			continue
		}
		if !c.hour[t.Hour()] {
			t = time.Date(t.Year(), t.Month(), t.Day(), t.Hour()+1, 0, 0, 0, t.Location())
			continue
		}
		if !c.min[t.Minute()] {
			t = t.Add(time.Minute)
			continue
		}
		return t
	}
	return time.Time{}
}
