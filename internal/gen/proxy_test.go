package gen

import (
	"encoding/json"
	"testing"

	"corepanel/internal/model"
)

func TestProxyInbounds(t *testing.T) {
	s := model.Default()
	s.Proxies = []model.ProxyServer{
		{Name: "a", Type: "socks", Port: 1080, LAN: true, Username: "u", Password: "p", Outbound: "direct"},
		{Name: "b", Type: "http", Port: 1081},
		{Name: "c", Type: "mixed", Port: 1082, Disabled: true},
	}
	b, err := json.Marshal(sbInbounds(s, nil))
	if err != nil {
		t.Fatal(err)
	}
	var in []map[string]any
	json.Unmarshal(b, &in)
	got := map[string]map[string]any{}
	for _, m := range in {
		got[m["tag"].(string)] = m
	}
	a, c := got["proxy-in-1"], got["proxy-in-2"]
	if a == nil || a["type"] != "socks" || a["listen"] != "0.0.0.0" || a["users"] == nil {
		t.Errorf("первый прокси: %v", a)
	}
	if c == nil || c["type"] != "http" || c["listen"] != "127.0.0.1" || c["users"] != nil {
		t.Errorf("второй прокси: %v", c)
	}
	if got["proxy-in-3"] != nil {
		t.Error("выключенный прокси попал в конфиг")
	}
}
