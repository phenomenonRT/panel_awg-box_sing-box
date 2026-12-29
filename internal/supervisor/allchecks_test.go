package supervisor

// Все проверки включены одновременно: переключение, запасные, другая подсеть, память по часам, диагноз.

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"corepanel/internal/model"
	"corepanel/internal/stats"
)

// withDirect добавляет к стенду рабочий прямой вход.
func withDirect(t *testing.T, r *rig) {
	t.Helper()
	r.set.Monitor.Diagnose = true
	px := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.Write(make([]byte, 80*1024)) }))
	t.Cleanup(px.Close)
	old, port := probeAddr, r.set.ProbePort("direct")
	probeAddr = func(p int) string {
		if p == port {
			return strings.TrimPrefix(px.URL, "http://")
		}
		return old(p)
	}
	t.Cleanup(func() { probeAddr = old })
}

// Узлы, про которые судить нечем (не входят в проверку), не должны занимать очередь диагноза навсегда.
func TestDiagnoseNoStarvation(t *testing.T) {
	r := newRig(t, "failover", true)
	withDirect(t, r)
	for _, n := range []string{"0x", "0y"} { // ни в одной группе
		r.set.Nodes = append(r.set.Nodes, model.Node{Name: n, Type: "vless", Server: "s.example", Port: 443})
		r.sup.Stats.SetSuspect(n, time.Hour, stats.WhyDown)
		r.delays[n] = 10 // пинг есть, а проверочного входа нет
	}
	r.data["c"] = "stall"
	r.sup.Stats.SetSuspect("c", time.Hour, "x")
	for range 2 {
		r.sup.diagnoseRound(context.Background(), r.set)
	}
	if need := r.sup.Stats.NeedDiag(diagEvery); len(need) != 0 {
		t.Fatalf("без диагноза остались: %v", need)
	}
}

// Ошибка самого сервера проверки (HTTP 4xx/5xx) — не «соединение замораживают».
func TestDiagnoseHTTPErrorNotFrozen(t *testing.T) {
	r := newRig(t, "failover", true)
	withDirect(t, r)
	r.data["c"] = "dead"
	kind, known := r.sup.diagnose(context.Background(), r.set, r.set.Nodes[2])
	if known && kind == diagFrozen {
		t.Fatal("ответ 502 от сервера проверки назван заморозкой")
	}
}

// Запасной выбирается из другой подсети, если эта галочка включена.
func TestSparesPreferOtherSubnet(t *testing.T) {
	r := newRig(t, "failover", false)
	r.set.Monitor.AvoidSubnet = true
	r.g.Watch, r.g.Spares = model.WatchReserve, 1
	servers := map[string]string{"a": "198.51.100.1", "b": "203.0.113.1", "c": "203.0.113.2"}
	for i := range r.set.Nodes {
		r.set.Nodes[i].Server = servers[r.set.Nodes[i].Name]
	}
	st := &failoverState{}
	r.sup.failoverStep(context.Background(), r.set, r.g, st) // выбран b
	r.sup.failoverStep(context.Background(), r.set, r.g, st) // набран запасной
	if len(st.spares) != 1 || st.spares[0] != "a" {
		t.Fatalf("запасной в подсети текущего: %v", st.spares)
	}
}

// Запасным не берётся узел, который в этот час обычно подводит.
func TestSparesSkipBadHour(t *testing.T) {
	r := newRig(t, "failover", false)
	r.set.Monitor.HourMemory = true
	r.g.Watch, r.g.Spares = model.WatchReserve, 2
	now := time.Now()
	for _, days := range []int{2, 1} {
		r.sup.Stats.Now = func() time.Time { return now.AddDate(0, 0, -days) }
		r.sup.Stats.SetSuspect("a", time.Minute, "x")
	}
	r.sup.Stats.Now = time.Now
	st := &failoverState{}
	r.sup.failoverStep(context.Background(), r.set, r.g, st) // b
	r.sup.failoverStep(context.Background(), r.set, r.g, st)
	if len(st.spares) != 1 || st.spares[0] != "c" {
		t.Fatalf("запасные: %v", st.spares)
	}
}

// Недоступен сам адрес проверки: единственный запасной не должен получить за это отметку.
func TestSpareNotBlamedForDeadTestURL(t *testing.T) {
	r := newRig(t, "failover", true)
	r.g.Watch, r.g.Spares = model.WatchReserve, 1
	st := &failoverState{}
	r.sup.failoverStep(context.Background(), r.set, r.g, st) // b
	r.sup.failoverStep(context.Background(), r.set, r.g, st)
	for n := range r.data {
		r.data[n] = "dead"
	}
	r.kill("b")
	r.sup.failoverStep(context.Background(), r.set, r.g, st)
	if s := r.sup.Stats.Suspects(); len(s) != 0 {
		t.Fatalf("отмечены из-за адреса проверки: %v (запасные %v)", s, st.spares)
	}
}

// Много мёртвых кандидатов не должны задерживать надзор за текущим узлом.
func TestSparesLimitedPerStep(t *testing.T) {
	r := newRig(t, "failover", false)
	members := []string{"a", "d1", "d2", "d3", "d4", "d5", "d6", "d7", "d8", "d9", "c"}
	g := model.Group{Name: "Proxy", Type: "failover", Watch: model.WatchReserve, Spares: 1}
	st := &failoverState{}
	total := func() (n int) {
		r.mu.Lock()
		defer r.mu.Unlock()
		for _, v := range r.pings {
			n += v
		}
		return
	}
	for step := 1; step <= 3; step++ {
		before := total()
		r.sup.keepSpares(context.Background(), r.set, g, st, members, "a", "http://t", 1000)
		if d := total() - before; d > 4 {
			t.Fatalf("за шаг %d проверок: %d", step, d)
		}
	}
	if len(st.spares) != 1 || st.spares[0] != "c" {
		t.Fatalf("рабочий запасной не найден: %v", st.spares)
	}
}
