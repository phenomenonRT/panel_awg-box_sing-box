package stats

import (
	"testing"
	"time"
)

func TestBadThisHourNeedsTwoDays(t *testing.T) {
	now := time.Date(2026, 12, 20, 21, 10, 0, 0, time.UTC)
	s := New()
	s.Now = func() time.Time { return now }
	s.SetSuspect("a", time.Minute, "x")
	if len(s.BadThisHour()) != 0 {
		t.Fatal("одного дня мало")
	}
	now = now.Add(24 * time.Hour)
	s.SetSuspect("a", time.Minute, "x")
	if got := s.BadThisHour(); len(got) != 1 || got[0] != "a" {
		t.Fatalf("два дня в один час: %v", got)
	}
	if q := s.Report(map[string]string{"a": "vless"}, "24h", 0).Nodes[0].Quality; q[21] != 3 || q[5] != 0 {
		t.Fatalf("качество по часам: %v", q)
	}
	now = now.Add(3 * time.Hour)
	if len(s.BadThisHour()) != 0 {
		t.Fatal("другой час")
	}
	now = now.Add(21*time.Hour + 30*24*time.Hour)
	if len(s.BadThisHour()) != 0 {
		t.Fatal("давнее не считается")
	}
}
