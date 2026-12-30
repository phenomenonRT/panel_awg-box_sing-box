package subs

import (
	"testing"

	"corepanel/internal/model"
)

func TestFilterSecurity(t *testing.T) {
	nodes := []model.Node{
		{Name: "rv", Type: "vless", TLS: true, Reality: true, Flow: "xtls-rprx-vision"},
		{Name: "tls", Type: "vless", TLS: true},
		{Name: "plain", Type: "vmess"},
		{Name: "ss", Type: "shadowsocks", Method: "aes-256-gcm"},
		{Name: "hy", Type: "hysteria2"},
	}
	got := ""
	for _, n := range Apply(nodes, &model.ImportFilter{Security: []string{"reality-vision", "ss:aes-256-gcm"}}, "amnezia") {
		got += n.Name + " "
	}
	if got != "rv ss hy " {
		t.Fatalf("отобраны: %q", got)
	}
}
