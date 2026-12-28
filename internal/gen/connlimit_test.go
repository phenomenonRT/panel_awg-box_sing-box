package gen

import (
	"encoding/json"
	"strings"
	"testing"

	"corepanel/internal/model"
)

func TestConnLimit(t *testing.T) {
	s := model.Default()
	s.Nodes = []model.Node{
		{Name: "x", Type: "vless", Server: "x.example", Port: 443, UUID: "11111111-1111-1111-1111-111111111111", Network: "xhttp",
			XHTTPExtra: json.RawMessage(`{"xmux":{"max_concurrency":"8-16","h_keep_alive_period":30}}`)},
		{Name: "t", Type: "trojan", Server: "t.example", Port: 443, Password: "p"},
		{Name: "off", Type: "trojan", Server: "o.example", Port: 443, Password: "p"},
		{Name: "v", Type: "vless", Server: "v.example", Port: 443, UUID: "11111111-1111-1111-1111-111111111111", Flow: "xtls-rprx-vision"},
	}
	s.ConnLimit = model.ConnLimit{Max: 2, MuxNodes: []string{"t", "v"}}
	out := map[string]string{}
	for _, n := range s.Nodes {
		b, err := json.Marshal(sbNode(s, &plan{}, n))
		if err != nil {
			t.Fatal(err)
		}
		out[n.Name] = string(b)
	}
	var x struct {
		Transport struct {
			Xmux map[string]any `json:"xmux"`
		} `json:"transport"`
	}
	json.Unmarshal([]byte(out["x"]), &x)
	if x.Transport.Xmux["max_connections"] != float64(2) || x.Transport.Xmux["max_concurrency"] != nil || x.Transport.Xmux["h_keep_alive_period"] != float64(30) {
		t.Fatalf("xmux: %s", out["x"])
	}
	mux := func(name string) bool {
		var v map[string]any
		json.Unmarshal([]byte(out[name]), &v)
		return v["multiplex"] != nil
	}
	if !mux("t") || mux("off") || mux("v") || mux("x") {
		t.Fatalf("мультиплексирование: %v", out)
	}
	s.ConnLimit.Max = 0 // по умолчанию — 3
	if b, _ := json.Marshal(sbNode(s, &plan{}, s.Nodes[0])); !strings.Contains(string(b), `"max_connections":3`) {
		t.Fatalf("по умолчанию: %s", b)
	}
	s.ConnLimit.Max = -1
	if b, _ := json.Marshal(sbNode(s, &plan{}, s.Nodes[1])); string(b) == out["t"] {
		t.Fatal("без ограничения мультиплексирования нет")
	}
}
