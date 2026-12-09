package importer

import (
	"net/url"
	"strings"
	"testing"

	"corepanel/internal/gen"
	"corepanel/internal/model"
)

func TestParseXHTTPAndMieruLinks(t *testing.T) {
	extra := url.QueryEscape(`{"xPaddingBytes":"100-1000","noGRPCHeader":true,"xmux":{"maxConcurrency":"16-32"},"headers":{"X-My":"1"}}`)
	r := Parse("vless://11111111-1111-1111-1111-111111111111@a.example:443?type=xhttp&mode=packet-up&path=%2Fx&security=tls&sni=a.example&extra=" + extra + "#x\n" +
		"mierus://user:secret@b.example?profile=p&port=2090-2099&protocol=TCP&port=6489&protocol=TCP&port=7000&protocol=UDP&multiplexing=MULTIPLEXING_LOW#m")
	if len(r.Errors) != 0 || len(r.Nodes) != 2 {
		t.Fatalf("%+v", r)
	}
	x, m := r.Nodes[0], r.Nodes[1]
	for _, want := range []string{`"x_padding_bytes":"100-1000"`, `"no_grpc_header":true`, `"max_concurrency":"16-32"`, `"X-My":"1"`} {
		if !strings.Contains(string(x.XHTTPExtra), want) {
			t.Errorf("в extra нет %s: %s", want, x.XHTTPExtra)
		}
	}
	if x.Network != "xhttp" || x.XHTTPMode != "packet-up" || x.Path != "/x" {
		t.Errorf("xhttp: %+v", x)
	}
	if m.Port != 6489 || m.MieruTransport != "TCP" || len(m.ServerPorts) != 1 || m.ServerPorts[0] != "2090-2099" || m.Name != "m" {
		t.Errorf("mieru: %+v", m)
	}

	set := model.Default()
	set.Nodes, set.Core = r.Nodes, model.CoreAmnezia
	for _, is := range set.Validate() {
		if is.Level == "error" {
			t.Errorf("amnezia: %s", is.Message)
		}
	}
	res, err := gen.Singbox(set)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"type": "xhttp"`, `"mode": "packet-up"`, `"type": "mieru"`, `"server_ports"`} {
		if !strings.Contains(res.Config, want) {
			t.Errorf("в конфиге нет %s", want)
		}
	}
	set.Core = model.CoreSingbox
	n := 0
	for _, is := range set.Validate() {
		if is.Level == "error" && strings.Contains(is.Message, "только на ядре amnezia-box") {
			n++
		}
	}
	if n != 2 {
		t.Errorf("на sing-box должно быть две ошибки, получено %d", n)
	}
}

func TestParseSingboxJSON(t *testing.T) {
	r := Parse(`{"outbounds":[
	 {"type":"selector","tag":"Select","outbounds":["a"]},
	 {"type":"direct","tag":"direct"},
	 {"type":"vless","tag":"a","server":"a.example","server_port":443,"uuid":"u","tls":{"enabled":true,"server_name":"s","reality":{"enabled":true,"public_key":"kAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","short_id":"01"},"utls":{"enabled":true,"fingerprint":"chrome"}},"transport":{"type":"grpc","service_name":"svc"}},
	 {"type":"trojan","tag":"b","server":"b.example","server_port":8443,"password":"p","transport":{"type":"ws","path":"/w","headers":{"Host":"h.example"}}},
	 {"type":"mieru","tag":"c","server":"c.example","server_ports":["2000-2010"],"transport":"UDP","username":"u","password":"p"},
	 {"type":"tor","tag":"d","server":"d.example","server_port":22},
	 {"type":"naive","tag":"e","server":"e.example","server_port":443}],
	 "endpoints":[{"type":"wireguard","tag":"w","address":["10.0.0.2/32"],"private_key":"kAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","peers":[{"address":"w.example","port":51820,"public_key":"pAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","allowed_ips":["0.0.0.0/0"]}]}]}`)
	var names []string
	for _, n := range r.Nodes {
		names = append(names, n.Name)
	}
	if strings.Join(names, ",") != "a,b,c,w" || len(r.Errors) != 2 {
		t.Fatalf("%v %v", names, r.Errors)
	}
	a, b := r.Nodes[0], r.Nodes[1]
	if !a.Reality || a.PublicKey != "kAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" || a.Fingerprint != "chrome" || a.Network != "grpc" || a.ServiceName != "svc" || b.Host != "h.example" || b.Network != "ws" {
		t.Errorf("%+v %+v", a, b)
	}
}

func TestParseHysteriaSSHSnell(t *testing.T) {
	r := Parse("hysteria://a.example:13013/?auth=secret&upmbps=20&downmbps=100&peer=s.example&insecure=1&obfsParam=o#h\n" +
		"ssh://user:secret@b.example:22#s\n" +
		"snell://psk@c.example:6000?version=5&obfs=http&obfs-host=bing.com#n")
	if len(r.Errors) != 0 || len(r.Nodes) != 3 {
		t.Fatalf("%+v", r)
	}
	set := model.Default()
	set.Core, set.Nodes = model.CoreAmnezia, r.Nodes
	for _, is := range set.Validate() {
		if is.Level == "error" {
			t.Errorf("%s", is.Message)
		}
	}
	res, err := gen.Singbox(set)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"auth_str": "secret"`, `"obfs": "o"`, `"up_mbps": 20`, `"type": "ssh"`, `"user": "user"`, `"type": "snell"`, `"version": 4`, `"psk": "psk"`, `"obfs_host": "bing.com"`} {
		if !strings.Contains(res.Config, want) {
			t.Errorf("в конфиге нет %s", want)
		}
	}
}

func TestParseOtherLinks(t *testing.T) {
	r := Parse("anytls://secret@a.example:8443?sni=s.example#a\n" +
		"ss://YWVzLTI1Ni1nY206cGFzcw@b.example:8388/?plugin=obfs-local%3Bobfs%3Dhttp%3Bobfs-host%3Dbing.com#b\n" +
		"ss://YWVzLTI1Ni1nY206cGFzcw@c.example:8388/?plugin=simple-obfs;obfs=tls#c\n" +
		"https://user:pass@d.example:8443#d\n" +
		"vless://11111111-1111-1111-1111-111111111111@e.example:80?type=tcp&headerType=http&host=h.example#e\n" +
		"trojan://p@f.example:443?type=quic#f\n" +
		"https://t.me/channel\n" +
		"naive+https://u:p@g.example:443#g")
	if len(r.Nodes) != 6 || len(r.Errors) != 2 {
		t.Fatalf("%d %v", len(r.Nodes), r.Errors)
	}
	set := model.Default()
	set.Nodes = r.Nodes
	res, err := gen.Singbox(set)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"type": "anytls"`, `"plugin": "obfs-local"`, `"plugin_opts": "obfs=http;obfs-host=bing.com"`, `"plugin_opts": "obfs=tls"`, `"type": "quic"`, `"h.example"`} {
		if !strings.Contains(res.Config, want) {
			t.Errorf("в конфиге нет %s", want)
		}
	}
}
