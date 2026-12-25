package supervisor

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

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

// Соединение работало и встало: клиент шлёт запрос, ответа нет. Крупная отдача файла и закрытие — не в счёт.
func TestAnalyzeFrozenConnection(t *testing.T) {
	nodes := map[string]bool{"a": true}
	now := time.Now()
	conn := func(id string, up, down uint64) clashConn {
		return clashConn{ID: id, Upload: up, Download: down, Start: now.Add(-time.Hour).Format(time.RFC3339Nano), Chains: []string{"a"}}
	}
	step := func(prev map[string]connRec, up, down uint64) (*nodeRound, map[string]connRec) {
		r, next := analyzeConnections([]clashConn{conn("1", up, down)}, prev, now, nodes, map[string]bool{})
		return r["a"], next
	}
	_, prev := step(map[string]connRec{}, 5000, 900000)
	r, prev := step(prev, 7000, 900000) // запрос без ответа
	if r.stalled != 1 {
		t.Fatalf("вставшее соединение не замечено: %+v", r)
	}
	r, prev = step(prev, 7000, 900000) // клиент ждёт молча — всё ещё стоит
	if r.stalled != 1 {
		t.Fatalf("состояние ожидания потеряно: %+v", r)
	}
	r, _ = step(prev, 7000, 950000) // данные пошли
	if r.stalled != 0 || r.healthy != 1 {
		t.Fatalf("после новых данных: %+v", r)
	}
	for name, up := range map[string]uint64{"закрытие": 5031, "отдача файла": 5000 + 10<<20, "тишина": 5000} {
		_, p := step(map[string]connRec{}, 5000, 900000)
		if r, _ := step(p, up, 900000); r.stalled != 0 {
			t.Errorf("%s принято за зависание", name)
		}
	}
}

func TestProbeSpeedFloor(t *testing.T) {
	ok := probeResult{ProbeResult: stats.ProbeResult{OK: true, Mbit: 0.2, Bytes: 256 << 10}}
	var m model.Monitor
	if r := tooSlow(ok, m.MinMbit()); r.OK || r.Err == "" {
		t.Errorf("0,2 Мбит/с при пороге по умолчанию: %+v", r)
	}
	m.ProbeMinKbit = -1
	if !tooSlow(ok, m.MinMbit()).OK {
		t.Error("с -1 скорость не проверяется")
	}
	m.ProbeMinKbit = 100
	if !tooSlow(ok, m.MinMbit()).OK {
		t.Error("скорость выше порога забракована")
	}
}

// Файл качается по поводу: обвал скорости после быстрой передачи; тихий или всегда медленный узел не подозрителен.
func TestHealthTriggers(t *testing.T) {
	const floor = 0.5
	now := time.Now()
	at := func(i int) time.Time { return now.Add(time.Duration(i) * 15 * time.Second) }
	var h health
	for i := range 10 {
		if h.observe("chat", 0.05, floor, at(i)) {
			t.Fatal("всегда медленный узел принят за обвал")
		}
	}
	h.observe("a", 20, floor, at(0))
	if h.needsProbe("a", false) {
		t.Error("узел с настоящим быстрым трафиком проверять незачем")
	}
	if !h.needsProbe("a", true) {
		t.Error("узел с отметкой надо перепроверять")
	}
	got := 0
	for i := 1; i <= 8; i++ {
		if h.observe("a", 0.05, floor, at(i)) {
			got++
		}
	}
	if got != 1 {
		t.Errorf("проверок по обвалу %d, нужна одна (дальше пауза)", got)
	}
	h.observe("b", 20, floor, at(0))
	for i := 1; i <= 8; i++ {
		if h.observe("b", 0, floor, at(i)) {
			t.Fatal("тишина после загрузки принята за обвал")
		}
	}
	if !h.needsProbe("new", false) {
		t.Error("о новом узле ничего не известно")
	}
	h.checked("new")
	if h.needsProbe("new", false) {
		t.Error("только что проверенный простаивающий узел проверяется снова")
	}
}
