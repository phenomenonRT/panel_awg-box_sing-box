package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"corepanel/internal/installer"
	"corepanel/internal/model"
	"corepanel/internal/platform"
	"corepanel/internal/store"
	"corepanel/internal/supervisor"
)

func TestStatsAndWidgetAcceptReadOnlyKey(t *testing.T) {
	dir := t.TempDir()
	info := platform.Info{OS: "linux", DataDir: dir, BinDir: dir + "/bin"}
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	st.Panel(":0")
	inst := installer.New(info)
	sup := supervisor.New(info, inst, st.Get)
	ts := httptest.NewServer(New("test", info, st, sup, inst).Handler())
	t.Cleanup(ts.Close)
	c := ts.Client()

	_, body := do(t, c, "POST", ts.URL+"/api/apikey", `{"action":"create"}`)
	i := strings.Index(body, `"key":"`)
	if i < 0 {
		t.Fatalf("ключ не создан: %s", body)
	}
	key := body[i+7:]
	key = key[:strings.Index(key, `"`)]
	if h := st.PanelInfo().APIKeyHash; h == "" || strings.Contains(h, key) {
		t.Fatalf("в panel.json должен лежать только хэш: %q", h)
	}

	// вход по паролю включён: без ключа и без входа статистику не видно
	if err := st.SetAuth(true); err != nil {
		t.Fatal(err)
	}
	get := func(path string, hdr map[string]string) int {
		req, _ := http.NewRequest("GET", ts.URL+path, nil)
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	if code := get("/api/stats", nil); code != 401 {
		t.Fatalf("без ключа: %d", code)
	}
	if code := get("/api/stats?key=wrong", nil); code != 401 {
		t.Fatalf("чужой ключ: %d", code)
	}
	for name, got := range map[string]int{
		"bearer": get("/api/widget", map[string]string{"Authorization": "Bearer " + key}),
		"header": get("/api/stats", map[string]string{"X-API-Key": key}),
		"query":  get("/api/widget?key="+key, nil),
	} {
		if got != 200 {
			t.Errorf("%s: %d", name, got)
		}
	}
	// ключ открывает только чтение статистики
	if code := get("/api/settings", map[string]string{"Authorization": "Bearer " + key}); code != 401 {
		t.Fatalf("ключ открыл настройки: %d", code)
	}
	req, _ := http.NewRequest("POST", ts.URL+"/api/stats/reset", nil)
	req.Header.Set("X-Requested-With", "corepanel")
	req.Header.Set("Authorization", "Bearer "+key)
	if resp, err := c.Do(req); err != nil || resp.StatusCode != 401 {
		t.Fatalf("ключ позволил сбросить статистику: %v %v", resp, err)
	}

	// отзыв ключа
	st.SetAuth(false)
	do(t, c, "POST", ts.URL+"/api/apikey", `{"action":"revoke"}`)
	st.SetAuth(true)
	if code := get("/api/widget", map[string]string{"Authorization": "Bearer " + key}); code != 401 {
		t.Fatalf("отозванный ключ работает: %d", code)
	}
}

func TestWidgetSummaryWhenCoreStopped(t *testing.T) {
	ts, _ := newTest(t)
	_, body := do(t, ts.Client(), "GET", ts.URL+"/api/widget", "")
	if !strings.Contains(body, `"level":"bad"`) || !strings.Contains(body, "Ядро не запущено") {
		t.Fatalf("%s", body)
	}
	_, body = do(t, ts.Client(), "GET", ts.URL+"/api/stats?window=24h", "")
	if !strings.Contains(body, `"report"`) || !strings.Contains(body, `"scan"`) {
		t.Fatalf("%s", body)
	}
	if resp, _ := do(t, ts.Client(), "POST", ts.URL+"/api/stats/scan", ""); resp.StatusCode != 400 {
		t.Fatalf("обход при выключенной проверке: %d", resp.StatusCode)
	}
}

func TestManualDelayTestFeedsStatistics(t *testing.T) {
	core := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "bad") {
			w.WriteHeader(http.StatusGatewayTimeout)
			return
		}
		w.Write([]byte(`{"delay":123}`))
	}))
	t.Cleanup(core.Close)
	dir := t.TempDir()
	info := platform.Info{OS: "linux", DataDir: dir, BinDir: dir + "/bin"}
	st, _ := store.Open(dir)
	st.Panel(":0")
	set := st.Get()
	set.General.Controller = strings.TrimPrefix(core.URL, "http://")
	set.Nodes = append(set.Nodes, model.Node{Name: "good", Type: "vless", Server: "g.example", Port: 443}, model.Node{Name: "bad", Type: "trojan", Server: "b.example", Port: 443})
	if err := st.Set(set); err != nil {
		t.Fatal(err)
	}
	inst := installer.New(info)
	ts := httptest.NewServer(New("test", info, st, supervisor.New(info, inst, st.Get), inst).Handler())
	t.Cleanup(ts.Close)
	for _, n := range []string{"good", "bad"} {
		if resp, body := do(t, ts.Client(), "GET", ts.URL+"/api/clash/proxies/"+n+"/delay?url=http://x&timeout=3000", ""); resp.StatusCode != 200 && n == "good" {
			t.Fatalf("%d %s", resp.StatusCode, body)
		}
	}
	_, body := do(t, ts.Client(), "GET", ts.URL+"/api/stats", "")
	if !strings.Contains(body, `"name":"good"`) || !strings.Contains(body, `"delay":123`) || !strings.Contains(body, `"name":"bad"`) {
		t.Fatalf("%s", body)
	}
}
