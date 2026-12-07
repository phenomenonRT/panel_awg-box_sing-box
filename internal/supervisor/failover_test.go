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
)

func TestFailoverKeepsNodeUntilItFails(t *testing.T) {
	var mu sync.Mutex
	now := "a"
	delays := map[string]int{"a": 200, "b": 50, "c": 90, "direct": 1} // 0 — не отвечает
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
	defer srv.Close()

	set := model.Default()
	set.General.Controller = strings.TrimPrefix(srv.URL, "http://")
	g := model.Group{Name: "Proxy", Type: "failover", Interval: 30}
	s := &Supervisor{Logs: NewLogBuffer(10)}
	st := &failoverState{}
	step := func(want, what string, change func()) {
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
	step("b", "после запуска — самый быстрый", func() {})
	step("b", "появился узел быстрее — не переключаемся", func() { delays["c"] = 10 })
	step("c", "текущий упал — самый быстрый из живых", func() { delays["b"] = 0; delays["a"] = 40 })
	step("direct", "живых узлов нет — запасной direct", func() { delays["a"], delays["c"] = 0, 0 })
	step("direct", "всё лежит — остаёмся", func() { delays["direct"] = 0 })
}
