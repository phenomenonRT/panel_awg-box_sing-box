package server

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"corepanel/internal/installer"
	"corepanel/internal/platform"
	"corepanel/internal/store"
	"corepanel/internal/supervisor"
)

func TestFetchSubscriptionPicksRichestAnswer(t *testing.T) {
	link := "socks://a.example:1080#a\n"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.UserAgent(), "sing-box") {
			w.Write([]byte(link + "socks://b.example:1080#b\n"))
			return
		}
		w.Write([]byte(link))
	}))
	defer srv.Close()
	got, err := fetchSubscription(context.Background(), srv.Client(), srv.URL, autoSubAgents)
	if err != nil || len(got.Nodes) != 2 || got.UserAgent != "sing-box 1.15.0" {
		t.Fatalf("%v %+v", err, got)
	}
	got, err = fetchSubscription(context.Background(), srv.Client(), srv.URL, []string{"x"})
	if err != nil || len(got.Nodes) != 1 || got.UserAgent != "x" {
		t.Fatalf("%v %+v", err, got)
	}
}

const infoSub = "#No Time Limit\n" +
	"trojan://1@17.10--2026.12.13.time:1710?sni=fake_ip_for_sub_link&security=tls#default%20%E2%8F%B3%200.066%2F3TB\n" +
	"vless://11111111-1111-1111-1111-111111111111@example.com:443?type=ws&security=tls&sni=a.b#real\n"

func infoServer(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Subscription-Userinfo", "upload=100; download=200; total=1000; expire=2218532293")
		w.Header().Set("Profile-Title", "base64:TXkgVlBO")
		w.Write([]byte(infoSub))
	}))
	t.Cleanup(srv.Close)
	return srv
}

// Заголовки главнее тела; служебный узел в список серверов не попадает.
func TestFetchSubscriptionCollectsInfo(t *testing.T) {
	srv := infoServer(t)
	got, err := fetchSubscription(context.Background(), srv.Client(), srv.URL, []string{"x"})
	if err != nil || len(got.Nodes) != 1 || got.Nodes[0].Name != "real" || got.Info == nil {
		t.Fatalf("%v %+v", err, got)
	}
	i := got.Info
	if i.Title != "My VPN" || i.Total != 1000 || i.Upload != 100 || i.Download != 200 || i.Expire != 2218532293 {
		t.Errorf("сведения из заголовков должны быть главнее расхода в названии узла: %+v", i)
	}
	if len(i.Notes) != 2 {
		t.Errorf("пояснения провайдера: %v", i.Notes)
	}
}

// «Остаток» — только чтение: настройки не меняются и ничего не пишется на флеш-память.
func TestSubInfoEndpointChangesNothing(t *testing.T) {
	sub := infoServer(t)
	dir := t.TempDir()
	info := platform.Info{OS: "linux", DataDir: dir, BinDir: dir + "/bin"}
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	st.Panel(":0")
	inst := installer.New(info)
	ts := httptest.NewServer(New("test", info, st, supervisor.New(info, inst, st.Get), inst).Handler())
	defer ts.Close()
	snapshot := func() map[string]string {
		out := map[string]string{}
		ents, _ := os.ReadDir(dir)
		for _, e := range ents {
			fi, _ := e.Info()
			out[e.Name()] = fi.ModTime().String() + "/" + strconv.FormatInt(fi.Size(), 10)
		}
		return out
	}
	before, settingsBefore := snapshot(), st.Get()
	time.Sleep(20 * time.Millisecond)

	c := &http.Client{}
	r, body := do(t, c, "POST", ts.URL+"/api/import/info", `{"url":"`+sub.URL+`"}`)
	if r.StatusCode != 200 || !strings.Contains(body, `"title":"My VPN"`) || !strings.Contains(body, `"nodes":1`) || strings.Contains(body, "example.com") {
		t.Fatalf("ответ: %d %s", r.StatusCode, body)
	}
	if got := st.Get(); len(got.Nodes) != len(settingsBefore.Nodes) || len(got.Subscriptions) != len(settingsBefore.Subscriptions) {
		t.Fatalf("запрос сведений изменил настройки")
	}
	if after := snapshot(); fmt.Sprint(after) != fmt.Sprint(before) {
		t.Fatalf("запрос сведений что-то записал на диск:\n%v\n%v", before, after)
	}
	if r, _ := do(t, c, "POST", ts.URL+"/api/import/info", `{"url":"ftp://x"}`); r.StatusCode != 400 {
		t.Errorf("не-http адрес должен отклоняться: %d", r.StatusCode)
	}
}
