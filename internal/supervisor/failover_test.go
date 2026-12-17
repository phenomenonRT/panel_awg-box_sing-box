package supervisor

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"corepanel/internal/model"
	"corepanel/internal/stats"
)

// failoverCore изображает Clash API ядра с группой из a, b, c и direct. delays: 0 — не отвечает.
func failoverCore(t *testing.T, typ string, delays map[string]int) func(want, what string, change func()) {
	var mu sync.Mutex
	now := "a"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		name, isDelay := strings.CutSuffix(strings.TrimPrefix(r.URL.Path, "/proxies/"), "/delay")
		switch {
		case isDelay && delays[name] > 0:
			fmt.Fprintf(w, `{"delay":%d}`, delays[name])
		case isDelay:
			w.WriteHeader(http.StatusGatewayTimeout)
		case r.Method == http.MethodPut:
			var body struct{ Name string }
			json.NewDecoder(r.Body).Decode(&body)
			now = body.Name
			w.WriteHeader(http.StatusNoContent)
		default:
			fmt.Fprintf(w, `{"type":"Selector","now":%q,"all":["a","b","c","direct"]}`, now)
		}
	}))
	t.Cleanup(srv.Close)

	set := model.Default()
	set.General.Controller = strings.TrimPrefix(srv.URL, "http://")
	g := model.Group{Name: "Proxy", Type: typ, Interval: 30}
	s := &Supervisor{Logs: NewLogBuffer(10), Stats: stats.New()}
	st := &failoverState{}
	return func(want, what string, change func()) {
		t.Helper()
		mu.Lock()
		change()
		mu.Unlock()
		s.failoverStep(context.Background(), set, g, st)
		mu.Lock()
		defer mu.Unlock()
		if now != want {
			t.Errorf("%s: выбран %s, ожидался %s", what, now, want)
		}
	}
}

func TestFailoverKeepsNodeUntilItFails(t *testing.T) {
	d := map[string]int{"a": 200, "b": 50, "c": 90, "direct": 1}
	step := failoverCore(t, "failover", d)
	step("b", "после запуска — самый быстрый", func() {})
	step("b", "появился узел быстрее — не переключаемся", func() { d["c"] = 10 })
	step("c", "текущий упал — самый быстрый из живых", func() { d["b"] = 0; d["a"] = 40 })
	step("b", "поднявшийся узел снова участвует в выборе", func() { d["c"] = 0; d["b"] = 20 })
	step("direct", "живых узлов нет — запасной direct", func() { d["a"], d["b"], d["c"] = 0, 0, 0 })
	step("a", "узел поднялся — уходим с direct", func() { d["a"] = 100 })
	step("a", "всё лежит, direct тоже — остаёмся", func() { d["a"], d["direct"] = 0, 0 })
}

func TestFailoverReserveAvoidsFailedNodes(t *testing.T) {
	d := map[string]int{"a": 200, "b": 50, "c": 90, "direct": 1}
	step := failoverCore(t, "failover_reserve", d)
	step("b", "после запуска — самый быстрый", func() {})
	step("c", "b упал — самый быстрый из остальных", func() { d["b"] = 0 })
	step("c", "b поднялся — не возвращаемся", func() { d["b"] = 10 })
	step("a", "c упал — берём a, хотя b быстрее", func() { d["c"] = 0 })
	step("b", "других нет — берём из резерва", func() { d["a"] = 0 })
	step("direct", "лежит всё — direct", func() { d["b"] = 0 })
	step("c", "из резерва поднялся узел — уходим с direct", func() { d["c"] = 90 })
	step("c", "остальные поднялись — не переключаемся", func() { d["a"], d["b"] = 10, 10 })
}
