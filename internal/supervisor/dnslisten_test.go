package supervisor

import (
	"net"
	"slices"
	"strings"
	"testing"

	"corepanel/internal/model"
)

func TestResolveDNSListen(t *testing.T) {
	oldIP, oldIf := localIPs, ifaceIPv4
	defer func() { localIPs, ifaceIPv4 = oldIP, oldIf }()
	table := map[string]string{"br-lan": "192.168.28.1", "br-guest": "10.10.0.1"}
	ifaceIPv4 = func(n string) string { return table[n] }
	localIPs = func() []net.IP { return []net.IP{net.ParseIP("192.168.28.1"), net.ParseIP("10.10.0.1")} }

	cases := []struct {
		name, listen string
		ifaces, lan  []string
		redirect     bool
		want         []string // адреса по интерфейсам
		wantListen   string
	}{
		{"ручной адрес не меняется", "127.0.0.1:1053", nil, nil, false, nil, "127.0.0.1:1053"},
		{"устаревший адрес заменяется на LAN", "192.168.1.1:1053", nil, nil, false, []string{"192.168.28.1:1053"}, "192.168.28.1:1053"},
		{"несколько интерфейсов", "127.0.0.1:5353", []string{"br-lan", "br-guest"}, nil, false, []string{"192.168.28.1:5353", "10.10.0.1:5353"}, "192.168.28.1:5353"},
		{"перехват добавляет LAN брандмауэра", "127.0.0.1:1053", []string{"br-guest"}, []string{"br-lan"}, true, []string{"10.10.0.1:1053", "192.168.28.1:1053"}, "10.10.0.1:1053"},
		{"перехват на всех интерфейсах", "127.0.0.1:1053", []string{"br-lan"}, nil, true, nil, "0.0.0.0:1053"},
		{"у интерфейса нет адреса", "127.0.0.1:1053", []string{"wg9"}, nil, false, nil, "0.0.0.0:1053"},
	}
	for _, c := range cases {
		s := model.Default()
		s.DNS.Listen, s.DNS.ListenIfaces, s.Firewall.LANIfaces = c.listen, c.ifaces, c.lan
		if c.redirect {
			s.Firewall.Mode, s.Firewall.DNSRedirect = "redirect", true
		}
		resolveDNSListen(s)
		if !slices.Equal(s.DNS.ListenAddrs, c.want) || s.DNS.Listen != c.wantListen {
			t.Errorf("%s: addrs=%v listen=%s", c.name, s.DNS.ListenAddrs, s.DNS.Listen)
		}
	}
}

func TestRenderSeveralDNSInbounds(t *testing.T) {
	oldIf := ifaceIPv4
	defer func() { ifaceIPv4 = oldIf }()
	ifaceIPv4 = func(n string) string { return map[string]string{"a": "192.168.28.1", "b": "10.10.0.1"}[n] }
	s := model.Default()
	s.DNS.ListenIfaces = []string{"a", "b"}
	res, err := Render(s)
	if err != nil {
		t.Fatal(err)
	}
	out := res.Config
	for _, w := range []string{`"dns-in"`, `"dns-in-2"`, "192.168.28.1", "10.10.0.1"} {
		if !strings.Contains(out, w) {
			t.Errorf("в конфиге нет %s", w)
		}
	}
	if len(s.DNS.ListenAddrs) != 0 || s.DNS.Listen != "127.0.0.1:1053" {
		t.Error("Render изменил исходные настройки")
	}
}

func TestPickDNSIfaces(t *testing.T) {
	oldIP, oldIf, oldNames := localIPs, ifaceIPv4, interfaceNames
	defer func() { localIPs, ifaceIPv4, interfaceNames = oldIP, oldIf, oldNames }()
	table := map[string]string{"br-lan": "192.168.3.1", "br-guest": "10.10.0.1"}
	ifaceIPv4 = func(n string) string { return table[n] }
	interfaceNames = func() []string { return []string{"br-guest", "br-lan"} }
	localIPs = func() []net.IP { return []net.IP{net.ParseIP("192.168.3.1"), net.ParseIP("10.10.0.1")} }

	cases := []struct {
		listen, lan   string
		want          []string
		changed, done bool
	}{
		{"192.168.3.1:1053", "br-lan", []string{"br-lan"}, true, true},
		{"10.10.0.1:1053", "br-lan", []string{"br-guest"}, true, true},
		{"192.168.1.1:1053", "br-lan", []string{"br-lan"}, true, true}, // адреса больше нет
		{"192.168.1.1:1053", "br0", nil, false, false},                 // сеть не поднялась — позже
		{"127.0.0.1:1053", "br-lan", nil, false, true},
		{"0.0.0.0:1053", "br-lan", nil, false, true},
	}
	for _, c := range cases {
		s := model.Default()
		s.DNS.Listen = c.listen
		changed, done := PickDNSIfaces(s, c.lan)
		if !slices.Equal(s.DNS.ListenIfaces, c.want) || changed != c.changed || done != c.done {
			t.Errorf("%s/%s: ifaces=%v changed=%v done=%v", c.listen, c.lan, s.DNS.ListenIfaces, changed, done)
		}
	}
}
