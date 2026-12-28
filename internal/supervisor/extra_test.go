package supervisor

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"corepanel/internal/model"
	"corepanel/internal/stats"
)

func TestDirectCheckClearsNode(t *testing.T) {
	r := newRig(t, "failover", true)
	old := probeAddr
	direct := "ok"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if direct == "ok" {
			w.Write(make([]byte, 80*1024))
		} else {
			w.WriteHeader(http.StatusBadGateway)
		}
	}))
	t.Cleanup(srv.Close)
	probeAddr = func(int) string { return strings.TrimPrefix(srv.URL, "http://") }
	t.Cleanup(func() { probeAddr = old })
	r.set.Monitor.DirectCheck = true

	direct = "bad"
	if r.sup.markNoData(r.set, "a", "x") || r.sup.Stats.IsSuspect("a") {
		t.Fatal("напрямую тоже плохо — узел отмечать нельзя")
	}
	r.sup.extra.directAt = time.Time{}
	direct = "ok"
	if !r.sup.markNoData(r.set, "a", "x") || !r.sup.Stats.IsSuspect("a") {
		t.Fatal("напрямую хорошо — виноват узел")
	}
}

func TestKillConnsOnlyThroughNodeAndGroup(t *testing.T) {
	var mu sync.Mutex
	var deleted []string
	core := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.Method == http.MethodDelete {
			mu.Lock()
			deleted = append(deleted, strings.TrimPrefix(req.URL.Path, "/connections/"))
			mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
			return
		}
		io.WriteString(w, `{"connections":[{"id":"1","chains":["a","G"]},{"id":"2","chains":["b","G"]},{"id":"3","chains":["a","Other"]}]}`)
	}))
	t.Cleanup(core.Close)
	set := model.Default()
	set.General.Controller = strings.TrimPrefix(core.URL, "http://")
	s := &Supervisor{Stats: stats.New(), Logs: NewLogBuffer(20)}
	s.killConns(context.Background(), set, "G", "a")
	if len(deleted) != 1 || deleted[0] != "1" {
		t.Fatalf("разорваны не те соединения: %v", deleted)
	}
}

func TestProtoHintAndTelegram(t *testing.T) {
	set := model.Default()
	set.Monitor.ProtoHint = true
	for name, typ := range map[string]string{"r1": "vless", "r2": "vless", "h": "hysteria2"} {
		set.Nodes = append(set.Nodes, model.Node{Name: name, Type: typ})
	}
	s := &Supervisor{Stats: stats.New(), Logs: NewLogBuffer(20), Alerts: &Alerts{}}
	s.Logs.Hook(s.Alerts.Add)
	s.Stats.SetSuspect("r1", time.Hour, "x")
	s.protoHint(set, []string{"r1", "r2", "h"})
	if len(s.Alerts.List()) != 0 {
		t.Fatal("один из двух ещё работает")
	}
	s.Stats.SetSuspect("r2", time.Hour, "x")
	s.protoHint(set, []string{"r1", "r2", "h"})
	s.protoHint(set, []string{"r1", "r2", "h"})
	if l := s.Alerts.List(); len(l) != 1 || !strings.Contains(l[0].Text, "vless") || l[0].Count != 1 {
		t.Fatalf("колокольчик: %+v", l)
	}

	got := make(chan string, 4)
	tg := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		got <- req.URL.Path + " " + req.FormValue("chat_id") + " " + req.FormValue("text")
	}))
	t.Cleanup(tg.Close)
	old := telegramAPI
	telegramAPI = tg.URL
	t.Cleanup(func() { telegramAPI = old })
	set.Monitor.Telegram, set.Monitor.TGToken, set.Monitor.TGChat = true, "1:abc", "42"
	s.notifyDown(set, "G")
	s.notifyDown(set, "G") // не чаще раза в час
	select {
	case m := <-got:
		if !strings.HasPrefix(m, "/bot1:abc/sendMessage 42 ") || !strings.Contains(m, "«G»") {
			t.Fatalf("сообщение: %s", m)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("сообщение не отправлено")
	}
	select {
	case m := <-got:
		t.Fatalf("повтор: %s", m)
	case <-time.After(200 * time.Millisecond):
	}
}

func TestTelegramRetriesAfterFailure(t *testing.T) {
	tg := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusBadGateway) }))
	t.Cleanup(tg.Close)
	old := telegramAPI
	telegramAPI = tg.URL
	t.Cleanup(func() { telegramAPI = old })
	set := model.Default()
	set.Monitor.Telegram, set.Monitor.TGToken, set.Monitor.TGChat = true, "1:abc", "42"
	s := &Supervisor{Stats: stats.New(), Logs: NewLogBuffer(20)}
	s.notifyDown(set, "G")
	for range 100 {
		time.Sleep(50 * time.Millisecond)
		s.extra.mu.Lock()
		left := notifyEvery - time.Since(s.extra.notified["G"])
		s.extra.mu.Unlock()
		if left <= notifyRetry {
			return
		}
	}
	t.Fatal("после неудачи повтор должен быть раньше чем через час")
}
