package gen

import (
	"encoding/json"
	"strings"
	"testing"

	"corepanel/internal/model"
)

func probeSettings() *model.Settings {
	s := sample()
	s.Groups = append(s.Groups, model.Group{Name: "fast", Type: "failover_reserve", Members: []string{"ss", "hy2", "unknown-type"}})
	s.Nodes = append(s.Nodes, model.Node{Name: "unknown-type", Type: "nonexistent", Server: "1.1.1.1", Port: 1})
	s.Monitor.DataCheck = true
	s.Normalize()
	return s
}

func parse(t *testing.T, s *model.Settings) (inbounds []map[string]any, rules []map[string]any, warns []string) {
	t.Helper()
	res, err := Singbox(s)
	if err != nil {
		t.Fatal(err)
	}
	var m struct {
		Inbounds []map[string]any `json:"inbounds"`
		Route    struct {
			Rules []map[string]any `json:"rules"`
		} `json:"route"`
	}
	if err := json.Unmarshal([]byte(res.Config), &m); err != nil {
		t.Fatal(err)
	}
	return m.Inbounds, m.Route.Rules, res.Warnings
}

func TestProbeInboundsOffByDefault(t *testing.T) {
	s := sample()
	in, _, _ := parse(t, s)
	for _, i := range in {
		if strings.HasPrefix(i["tag"].(string), "probe-in-") {
			t.Fatalf("проверочный вход без включённой проверки: %v", i)
		}
	}
}

func TestProbeInboundsRouteEachNodeAlone(t *testing.T) {
	s := probeSettings()
	in, rules, _ := parse(t, s)
	port := map[string]float64{}
	for _, i := range in {
		tag := i["tag"].(string)
		if !strings.HasPrefix(tag, "probe-in-") {
			continue
		}
		if i["listen"] != "127.0.0.1" || i["type"] != "mixed" {
			t.Errorf("проверочный вход должен слушать только локальный адрес: %v", i)
		}
		port[tag] = i["listen_port"].(float64)
	}
	// порядок: сначала участники failover-группы (ss, hy2), затем остальных групп
	targets := s.ProbeTargets()
	if len(targets) < 2 || targets[0] != "ss" || targets[1] != "hy2" {
		t.Fatalf("targets: %v", targets)
	}
	if port["probe-in-1"] != float64(s.Monitor.PortBase()) || port["probe-in-2"] != float64(s.Monitor.PortBase()+1) {
		t.Fatalf("порты: %v", port)
	}
	routed := map[string]string{}
	idx := map[string]int{}
	for n, r := range rules {
		if ib, ok := r["inbound"].([]any); ok && len(ib) == 1 && strings.HasPrefix(ib[0].(string), "probe-in-") {
			routed[ib[0].(string)], _ = r["outbound"].(string)
			idx[ib[0].(string)] = n
		}
	}
	if routed["probe-in-1"] != "ss" || routed["probe-in-2"] != "hy2" {
		t.Fatalf("маршруты проверочных входов: %v", routed)
	}
	// правило должно стоять раньше пользовательских, иначе трафик уйдёт по общим правилам
	for n, r := range rules {
		if _, ok := r["rule_set"]; ok && n < idx["probe-in-1"] {
			t.Fatalf("правило проверки позже правил пользователя")
		}
	}
}

func TestProbeSkipsUnsupportedNodeButKeepsPorts(t *testing.T) {
	s := probeSettings()
	idx := -1
	for i, n := range s.ProbeTargets() {
		if n == "unknown-type" {
			idx = i
		}
	}
	if idx < 0 {
		t.Fatalf("узел должен быть среди целей: %v", s.ProbeTargets())
	}
	in, _, warns := parse(t, s)
	for _, i := range in {
		if i["tag"] == probeTag(idx) {
			t.Fatalf("для неподдерживаемого узла создан проверочный вход: %v", i)
		}
	}
	if !containsWarn(warns, "unknown-type") {
		t.Errorf("нет предупреждения о неподдерживаемом узле: %v", warns)
	}
	if s.ProbePort("unknown-type") == 0 {
		t.Error("номера портов остальных узлов не должны сдвигаться")
	}
}

func TestProbeDirectInbound(t *testing.T) {
	s := probeSettings()
	s.Monitor.DirectCheck = true
	port := s.ProbePort("direct")
	if port != s.Monitor.PortBase()+model.MaxProbeTargets {
		t.Fatalf("порт прямой проверки: %d", port)
	}
	in, rules, _ := parse(t, s)
	tag := ""
	for _, i := range in {
		if p, ok := i["listen_port"].(float64); ok && int(p) == port {
			tag = i["tag"].(string)
		}
	}
	if tag == "" {
		t.Fatal("нет входа для прямой проверки")
	}
	for _, r := range rules {
		if v, ok := r["inbound"].([]any); ok && len(v) == 1 && v[0] == tag && r["outbound"] == "direct" {
			return
		}
	}
	t.Fatalf("вход %s не направлен в direct: %v", tag, rules)
}
