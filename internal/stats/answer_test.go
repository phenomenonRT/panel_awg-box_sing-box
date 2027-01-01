package stats

import (
	"testing"
	"time"
)

// Узел, помеченный обходом как неотвечающий, ответил на проверку: «не отвечает» не должно держаться до следующего обхода.
func TestAnswerClearsDownMark(t *testing.T) {
	s := New()
	s.Check("a", false, 0)
	s.SetSuspect("a", time.Hour, WhyDown)
	s.Check("a", true, 206)
	if s.IsSuspect("a") {
		t.Fatal("отметка «не отвечает» осталась")
	}
	r := s.Report(markProtos, "all", 10)
	if r.Nodes[0].Status != StatusOK || countKind(r, EvDataOK) != 0 {
		t.Fatalf("статус %s, события %+v", r.Nodes[0].Status, r.Events)
	}
}

// Отметку «пинг есть, данных нет» ответ на пинг по-прежнему не снимает.
func TestAnswerKeepsDataMark(t *testing.T) {
	s := New()
	s.SetSuspect("a", time.Hour, "загрузка не прошла")
	s.Check("a", true, 100)
	if !s.IsSuspect("a") {
		t.Fatal("отметку «нет данных» снял пинг")
	}
}
