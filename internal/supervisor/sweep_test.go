package supervisor

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"corepanel/internal/model"
	"corepanel/internal/stats"
)

func sweepSetup(t *testing.T, delays map[string]int) (*Supervisor, *model.Settings) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name, isDelay := strings.CutSuffix(strings.TrimPrefix(r.URL.Path, "/proxies/"), "/delay")
		switch {
		case r.URL.Path == "/version":
			fmt.Fprint(w, `{"version":"test"}`)
		case isDelay && delays[name] > 0:
			fmt.Fprintf(w, `{"delay":%d}`, delays[name])
		default:
			w.WriteHeader(http.StatusGatewayTimeout)
		}
	}))
	t.Cleanup(srv.Close)
	set := model.Default()
	set.General.Controller = strings.TrimPrefix(srv.URL, "http://")
	set.Nodes = []model.Node{{Name: "a"}, {Name: "b"}, {Name: "c"}, {Name: "off", Disabled: true}}
	set.Groups = []model.Group{{Name: "Proxy", Type: "failover", Members: []string{"a", "b", "c", "off"}}}
	s := &Supervisor{Logs: NewLogBuffer(10), Stats: stats.New()}
	s.Stats.Prune(func(string) bool { return true }, func(string) bool { return true })
	return s, set
}

func TestSweepMarksDeadNodes(t *testing.T) {
	d := map[string]int{"a": 80, "b": 0, "c": 120}
	s, set := sweepSetup(t, d)
	if n := s.sweepOnce(context.Background(), set); n != 1 {
		t.Fatalf("не ответили %d, ожидался 1", n)
	}
	if !s.Stats.IsSuspect("b") || s.Stats.IsSuspect("a") || s.Stats.IsSuspect("c") {
		t.Errorf("отметка только у b, отмечены: %v", s.Stats.Suspects())
	}
	// узел ожил: отметка обхода снимается
	d["b"] = 60
	if n := s.sweepOnce(context.Background(), set); n != 0 {
		t.Fatalf("не ответили %d, ожидалось 0", n)
	}
	if s.Stats.IsSuspect("b") {
		t.Error("отметка у ожившего узла осталась")
	}
}

func TestSweepKeepsDataMarkAndSkipsWhenOffline(t *testing.T) {
	d := map[string]int{"a": 80, "b": 50, "c": 120}
	s, set := sweepSetup(t, d)
	s.Stats.SetSuspect("b", 1<<40, stats.WhyNoData)
	s.sweepOnce(context.Background(), set)
	if !s.Stats.IsSuspect("b") {
		t.Error("обход снял отметку «данные не идут», поставленную проверкой загрузкой")
	}
	// не отвечает ни один — это роутер без связи, отметок быть не должно
	d["a"], d["b"], d["c"] = 0, 0, 0
	s2, set2 := sweepSetup(t, d)
	if n := s2.sweepOnce(context.Background(), set2); n != -1 || len(s2.Stats.Suspects()) != 0 {
		t.Errorf("при полном молчании отметок быть не должно: n=%d suspects=%v", n, s2.Stats.Suspects())
	}
}

func TestSweepTargetsAndPeriod(t *testing.T) {
	set := model.Default()
	set.Nodes = []model.Node{{Name: "a"}, {Name: "b", Disabled: true}, {Name: "c"}}
	set.Groups = []model.Group{{Name: "G1", Members: []string{"a", "b"}}, {Name: "G2", Members: []string{"a", "c"}}}
	if got := strings.Join(set.SweepTargets(), ","); got != "a,c" {
		t.Errorf("цели обхода %q, ожидалось a,c", got)
	}
	if set.Monitor.SweepEvery().Minutes() != 30 {
		t.Errorf("период по умолчанию %v", set.Monitor.SweepEvery())
	}
}
