package model

import (
	"encoding/json"
	"strings"
	"testing"
)

// Каждый из этих узлов ядро отвергло бы вместе со всем конфигом.
func TestCoreProblem(t *testing.T) {
	key := strings.Repeat("A", 43)
	reality := Node{Type: "vless", Server: "s", Port: 443, UUID: "u", TLS: true, Reality: true, PublicKey: key, ShortID: "ab"}
	with := func(n Node, f func(*Node)) Node { f(&n); return n }
	ss := Node{Type: "shadowsocks", Server: "s", Port: 1, Method: "aes-128-gcm", Password: "p"}
	xh := Node{Type: "vless", Server: "s", Port: 1, UUID: "u", Network: "xhttp"}
	wg := Node{Type: "wireguard", Server: "s", Port: 1, PrivateKey: key + "=", PeerPublicKey: key + "=", Addresses: []string{"10.0.0.2"}}
	ssh := Node{Type: "ssh", Server: "s", Port: 22, Username: "u", Password: "p"}

	good := map[string]Node{
		"reality":       reality,
		"reality std64": with(reality, func(n *Node) { n.PublicKey = key + "=" }),
		"чужой fp":      with(reality, func(n *Node) { n.Fingerprint = "HelloChrome_Auto" }),
		"vision-udp443": with(reality, func(n *Node) { n.Flow = "xtls-rprx-vision-udp443" }),
		"ss синоним":    with(ss, func(n *Node) { n.Method = "CHACHA20-POLY1305" }),
		"wg без маски":  wg,
		"xhttp": with(xh, func(n *Node) {
			n.XHTTPExtra = json.RawMessage(`{"неизвестное":1,"headers":{"Host":"x"},"x_padding_bytes":"0"}`)
		}),
		"ssh host key": with(ssh, func(n *Node) { n.HostKey = []string{"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5 user@host"} }),
	}
	for name, n := range good {
		if p := NodeError(n.Normalized()); p != "" {
			t.Errorf("%s: лишний отказ: %s", name, p)
		}
	}
	if x := good["xhttp"].Normalized().XHTTPExtra; len(x) != 0 {
		t.Errorf("лишние параметры xhttp не убраны: %s", x)
	}

	bad := map[string]Node{
		"public key":   with(reality, func(n *Node) { n.PublicKey = "abc" }),
		"short id":     with(reality, func(n *Node) { n.ShortID = "abc" }),
		"длинный sid":  with(reality, func(n *Node) { n.ShortID = strings.Repeat("ab", 9) }),
		"старый flow":  with(reality, func(n *Node) { n.Flow = "xtls-rprx-direct" }),
		"vmess":        {Type: "vmess", Server: "s", Port: 1, UUID: "u", Method: "rc4"},
		"ss метод":     with(ss, func(n *Node) { n.Method = "salsa20" }),
		"ss 2022":      with(ss, func(n *Node) { n.Method = "2022-blake3-aes-256-gcm" }),
		"obfs":         with(ss, func(n *Node) { n.Plugin, n.PluginOpts = "obfs-local", "obfs=quic" }),
		"quic без tls": {Type: "vless", Server: "s", Port: 1, UUID: "u", Network: "quic"},
		"tuic uuid":    {Type: "tuic", Server: "s", Port: 1, UUID: "u"},
		"hy2 obfs":     {Type: "hysteria2", Server: "s", Port: 1, Password: "p", Obfs: "xplus", ObfsPassword: "p"},
		"hy2 без пароля обфускации": {Type: "hysteria2", Server: "s", Port: 1, Password: "p", Obfs: "salamander"},
		"snell obfs":  {Type: "snell", Server: "s", Port: 1, Password: "p", SnellVersion: 4, Obfs: "tls"},
		"mieru ports": {Type: "mieru", Server: "s", Username: "u", Password: "p", MieruTransport: "TCP", ServerPorts: []string{"9-1"}},
		"xhttp get":   with(xh, func(n *Node) { n.XHTTPExtra = json.RawMessage(`{"uplink_http_method":"GET"}`) }),
		"wg ключ":     with(wg, func(n *Node) { n.PrivateKey = "abc" }),
		"wg reserved": with(wg, func(n *Node) { n.Reserved = []int{1} }),
		"ssh ключ":    with(ssh, func(n *Node) { n.PrivateKey = "abc" }),
		"ssh пароль на ключе": with(ssh, func(n *Node) {
			n.PrivateKey = "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\n\nAAAA\n-----END RSA PRIVATE KEY-----"
		}),
	}
	for name, n := range bad {
		if NodeError(n.Normalized()) == "" {
			t.Errorf("%s: ждали отказ", name)
		}
	}
}

func TestSubscriptionGroupSurvivesJSON(t *testing.T) {
	s := Default()
	s.Subscriptions = []Subscription{{URL: "https://x", Group: "x"}}
	b, _ := json.Marshal(s)
	var back Settings
	if err := json.Unmarshal(b, &back); err != nil || back.Subscriptions[0].Group != "x" {
		t.Fatalf("группа подписки потерялась: %v %+v", err, back.Subscriptions)
	}
}

// Группа подписки не должна давать циклов при вложении в другую группу.
func TestSubscriptionGroupCycle(t *testing.T) {
	s := Default()
	s.Nodes = []Node{{Name: "a", Type: "socks", Server: "s", Port: 1}}
	s.Groups = []Group{
		{Name: "sub", Type: "urltest", Members: []string{"a", "main"}},
		{Name: "main", Type: "selector", Members: []string{"sub"}},
	}
	for _, i := range s.Validate() {
		if i.Level == "error" {
			return
		}
	}
	t.Error("цикл между подпиской и группой не замечен")
}
