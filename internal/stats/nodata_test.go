package stats

import (
	"testing"
	"time"
)

// Неотвечающий узел — не «пинг есть, данных нет»: ни в счётчике, ни в событиях.
func TestDownIsNotNoData(t *testing.T) {
	s := New()
	s.Check("a", false, 0)
	s.SetSuspect("a", time.Hour, WhyDown)
	count := func() (nodata, events int) {
		rep := s.Report(map[string]string{"a": "snell"}, "all", 20)
		for _, e := range rep.Events {
			if e.Kind == EvNoData {
				events++
			}
		}
		return rep.Protocols[0].NoData, events
	}
	if n, e := count(); n != 0 || e != 0 {
		t.Fatalf("не отвечает: без данных %d, событий %d", n, e)
	}
	// позже он стал отвечать на пинг, а данных нет — это уже считается, один раз
	s.SetSuspect("a", time.Hour, WhyNoData)
	s.SetSuspect("a", time.Hour, WhyNoData)
	if n, e := count(); n != 1 || e != 1 {
		t.Fatalf("нет данных: %d, событий %d", n, e)
	}
}
