package model

import (
	"strings"
	"testing"
	"time"
)

func monitorSet() *Settings {
	s := Default()
	s.Nodes = []Node{
		{Name: "a", Type: "vless", Server: "a.example", Port: 443},
		{Name: "b", Type: "trojan", Server: "b.example", Port: 443},
		{Name: "c", Type: "vless", Server: "c.example", Port: 443, Disabled: true},
		{Name: "d", Type: "vless", Server: "d.example", Port: 443, Offline: true},
		{Name: "e", Type: "vless", Server: "e.example", Port: 443},
	}
	s.Groups = []Group{
		{Name: "auto", Type: "urltest", Members: []string{"e", "a"}},
		{Name: "fast", Type: "failover", Members: []string{"b", "a", "c", "d", "direct"}},
	}
	return s
}

func problems(s *Settings, level string) []string {
	var out []string
	for _, p := range s.Validate() {
		if p.Level == level {
			out = append(out, p.Message)
		}
	}
	return out
}

func TestProbeTargetsOrderAndFilter(t *testing.T) {
	s := monitorSet()
	if s.ProbeTargets() != nil {
		t.Fatal("без включённой проверки целей нет")
	}
	s.Monitor.DataCheck = true
	got := strings.Join(s.ProbeTargets(), ",")
	if got != "b,a,e" { // сначала failover-группа; выключенные, заглушки и direct не берутся; без повторов
		t.Fatalf("targets = %s", got)
	}
	if s.ProbePort("b") != DefaultProbePort || s.ProbePort("e") != DefaultProbePort+2 || s.ProbePort("c") != 0 {
		t.Fatalf("порты: b=%d e=%d c=%d", s.ProbePort("b"), s.ProbePort("e"), s.ProbePort("c"))
	}
}

func TestProbeTargetsAreCapped(t *testing.T) {
	s := Default()
	g := Group{Name: "big", Type: "failover"}
	for i := range MaxProbeTargets + 10 {
		name := "n" + string(rune('a'+i%26)) + string(rune('a'+i/26))
		s.Nodes = append(s.Nodes, Node{Name: name, Type: "vless", Server: "x.example", Port: 443})
		g.Members = append(g.Members, name)
	}
	s.Groups = []Group{g}
	s.Monitor.DataCheck = true
	if n := len(s.ProbeTargets()); n != MaxProbeTargets {
		t.Fatalf("целей %d", n)
	}
}

func TestMonitorDefaultsAndClamps(t *testing.T) {
	var m Monitor
	if m.KB() != DefaultProbeKB || m.ProbeEvery() != 15*time.Minute || m.SuspectTTL() != 30*time.Minute || m.PortBase() != DefaultProbePort {
		t.Fatalf("умолчания: %d %v %v %d", m.KB(), m.ProbeEvery(), m.SuspectTTL(), m.PortBase())
	}
	m = Monitor{ProbeKB: 999999, ProbeMinutes: 1, SuspectMinutes: 99999}
	if m.KB() != MaxProbeKB || m.ProbeEvery() != 5*time.Minute || m.SuspectTTL() != 1440*time.Minute {
		t.Fatalf("границы: %d %v %v", m.KB(), m.ProbeEvery(), m.SuspectTTL())
	}
}

func TestMonitorURL(t *testing.T) {
	u, want, sized := (Monitor{ProbeKB: 64}).URL()
	if !sized || want != 64*1024 || !strings.HasSuffix(u, "bytes=65536") {
		t.Fatalf("%s %d %v", u, want, sized)
	}
	u, _, sized = (Monitor{ProbeURL: "http://files.example/10mb.bin"}).URL()
	if sized || u != "http://files.example/10mb.bin" {
		t.Fatalf("%s %v", u, sized)
	}
}

func TestMonitorValidation(t *testing.T) {
	s := monitorSet()
	s.Monitor = Monitor{ProbeKB: 5, ProbeMinutes: 2, SuspectMinutes: 5000, ProbeURL: "ftp://x"}
	if n := len(problems(s, "error")); n < 4 {
		t.Fatalf("ожидалось ≥4 ошибок, получено %v", problems(s, "error"))
	}
	s = monitorSet()
	s.Monitor = Monitor{DataCheck: true, ProbePort: 1000}
	if e := problems(s, "error"); len(e) == 0 || !strings.Contains(strings.Join(e, ";"), "от 1024") {
		t.Fatalf("порт ниже 1024: %v", e)
	}
	// порт проверки совпал с портом прокси
	s = monitorSet()
	s.Proxies = []ProxyServer{{Name: "p", Type: "socks", Port: DefaultProbePort + 1}}
	s.Monitor.DataCheck = true
	if e := strings.Join(problems(s, "error"), ";"); !strings.Contains(e, "уже занят") {
		t.Fatalf("конфликт портов не замечен: %q", e)
	}
	s = monitorSet()
	s.Monitor.DataCheck = true
	for _, p := range problems(s, "error") {
		if strings.Contains(p, "наблюдение") {
			t.Fatalf("нормальные настройки отвергнуты: %s", p)
		}
	}
}

func TestNormalizeFixesGeoIPCategoryURL(t *testing.T) {
	s := Default()
	s.RuleSets = []RuleSet{
		{Name: "geoip-telegram", URL: "https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-telegram.srs", Format: "srs"},
		{Name: "geoip-ru", URL: "https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-ru.srs", Format: "srs"},
	}
	s.Normalize()
	if got := s.RuleSets[0].URL; got != "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo/geoip/telegram.srs" {
		t.Fatalf("category url not migrated: %s", got)
	}
	if got := s.RuleSets[1].URL; got != "https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-ru.srs" {
		t.Fatalf("country url changed: %s", got)
	}
}
