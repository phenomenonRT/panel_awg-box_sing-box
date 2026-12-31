package stats

import (
	"testing"
	"time"
)

var markProtos = map[string]string{"a": "snell", "b": "vless"}

func countKind(rep Report, kind string) (n int) {
	for _, e := range rep.Events {
		if e.Kind == kind {
			n++
		}
	}
	return n
}

// Узел просто не отвечал: когда он ожил, это не «данные снова идут».
func TestRecoveredFromDownIsNotDataOK(t *testing.T) {
	s := New()
	s.Check("a", false, 0)
	s.SetSuspect("a", time.Hour, WhyDown)
	s.Check("a", true, 10)
	s.ClearSuspectIf("a", WhyDown)
	if n := countKind(s.Report(markProtos, "all", 20), EvDataOK); n != 0 {
		t.Fatalf("событий «данные снова идут»: %d", n)
	}
}

// Отметку «нет данных» нельзя снять одним пингом, даже если обход потом не получил ответа.
func TestPingDoesNotClearDataMark(t *testing.T) {
	s := New()
	s.SetSuspect("a", time.Hour, "загрузка не прошла")
	s.SetSuspect("a", time.Hour, WhyDown)
	if s.ClearSuspectIf("a", WhyDown) || !s.IsSuspect("a") {
		t.Fatal("отметка «нет данных» снята проверкой пинга")
	}
}

// Обход раз в 30 минут: между обходами неотвечающий узел остаётся «не отвечает».
func TestDeadNodeStaysDownBetweenSweeps(t *testing.T) {
	s := New()
	now := time.Now()
	s.Now = func() time.Time { return now }
	s.Check("a", false, 0)
	s.SetSuspect("a", time.Hour, WhyDown)
	now = now.Add(29 * time.Minute)
	rep := s.Report(markProtos, "all", 20)
	if rep.Nodes[0].Status != StatusDown || rep.Summary.Down != 1 || rep.Summary.Level == LevelOK {
		t.Fatalf("состояние %s, не отвечают %d, уровень %s", rep.Nodes[0].Status, rep.Summary.Down, rep.Summary.Level)
	}
	// ответил на пинг, а отметка обхода ещё не снята — это не «данные не идут»
	s.Check("a", true, 10)
	if st := s.Report(markProtos, "all", 20).Nodes[0].Status; st != StatusOK {
		t.Fatalf("после ответа: %s", st)
	}
}

// Выбор узла после запуска ядра — не переключение.
func TestFirstChoiceIsNotASwitch(t *testing.T) {
	s := New()
	s.Switch("g", "a", "b", WhyStart)
	s.Switch("g", "b", "a", WhyDown)
	s.Switch("g", "a", "b", WhyStart)
	rep := s.Report(markProtos, "all", 20)
	if rep.Summary.Switches != 1 || rep.Groups[0].LastWhy != WhyStart || countKind(rep, EvSwitch) != 3 {
		t.Fatalf("переключений %d, событий %d", rep.Summary.Switches, countKind(rep, EvSwitch))
	}
}
