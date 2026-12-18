package sched

import (
	"strings"
	"testing"
	"time"
)

func TestCronWeekdays(t *testing.T) {
	sp, err := Parse(strings.Fields("30 2 * * 1-5"))
	if err != nil {
		t.Fatal(err)
	}
	// Friday 2026-12-18 03:00 UTC -> Monday 2026-12-21 02:30
	from := time.Date(2026, 12, 18, 3, 0, 0, 0, time.UTC)
	want := time.Date(2026, 12, 21, 2, 30, 0, 0, time.UTC)
	if got := sp.Next(from); !got.Equal(want) {
		t.Fatalf("got %v want %v", got, want)
	}
}

func TestShortcuts(t *testing.T) {
	from := time.Date(2026, 12, 18, 3, 0, 0, 0, time.UTC)
	cases := map[string]time.Time{
		"@daily":          time.Date(2026, 12, 19, 0, 0, 0, 0, time.UTC),
		"@hourly":         time.Date(2026, 12, 18, 4, 0, 0, 0, time.UTC),
		"@monthly":        time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC),
		"@every 6h":       from.Add(6 * time.Hour),
		"*/15 * * * *":    time.Date(2026, 12, 18, 3, 15, 0, 0, time.UTC),
		"0 9 * * mon,thu": time.Date(2026, 12, 21, 9, 0, 0, 0, time.UTC),
	}
	for spec, want := range cases {
		sp, err := Parse(strings.Fields(spec))
		if err != nil {
			t.Fatalf("%s: %v", spec, err)
		}
		if got := sp.Next(from); !got.Equal(want) {
			t.Fatalf("%s: got %v want %v", spec, got, want)
		}
	}
}

func TestSplitLine(t *testing.T) {
	sp, as, err := SplitLine("0 3 * * *   AS64500")
	if err != nil || as != "AS64500" || sp.Raw != "0 3 * * *" {
		t.Fatalf("%v %q %q", err, as, sp.Raw)
	}
	if _, _, err := SplitLine("61 3 * * * AS64500"); err == nil {
		t.Fatal("minute 61 must fail")
	}
	if _, err := Parse([]string{"@every", "1m"}); err == nil {
		t.Fatal("intervals under 5m must fail")
	}
}
