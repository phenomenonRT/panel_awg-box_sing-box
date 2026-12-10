package gen

import (
	"encoding/json"
	"testing"

	"corepanel/internal/model"
)

// Группа подписки годится как выход правила и как участник другой группы.
func TestSubscriptionGroupRoutableAndNested(t *testing.T) {
	s := sample()
	s.Subscriptions = []model.Subscription{{URL: "https://sub.example/x", Group: "sub.example",
		Nodes: []model.SubscriptionNode{{SourceName: "de", NodeName: "de-reality"}, {SourceName: "nl", NodeName: "nl-ws"}}}}
	s.Groups = append(s.Groups,
		model.Group{Name: "sub.example", Type: "urltest", Members: []string{"de-reality", "nl-ws"}, URL: "https://1.1.1.1", Interval: 180, Tolerance: 50},
		model.Group{Name: "main", Type: "selector", Members: []string{"sub.example", "direct"}})
	s.Rules = append(s.Rules, model.Rule{Type: "domain_suffix", Values: []string{"example.org"}, Outbound: "sub.example"})
	s.Final = "main"
	s.Normalize()
	if errs := s.Validate(); hasError(errs) {
		t.Fatalf("настройки не проходят проверку: %+v", errs)
	}
	res, err := Singbox(s)
	if err != nil {
		t.Fatal(err)
	}
	var m struct {
		Outbounds []map[string]any `json:"outbounds"`
		Route     struct {
			Rules []map[string]any `json:"rules"`
		} `json:"route"`
	}
	if err := json.Unmarshal([]byte(res.Config), &m); err != nil {
		t.Fatal(err)
	}
	find := func(tag string) map[string]any {
		for _, o := range m.Outbounds {
			if o["tag"] == tag {
				return o
			}
		}
		return nil
	}
	sub, main := find("sub.example"), find("main")
	if sub == nil || sub["type"] != "urltest" || len(sub["outbounds"].([]any)) != 2 {
		t.Fatalf("группа подписки: %v", sub)
	}
	if main == nil || main["outbounds"].([]any)[0] != "sub.example" {
		t.Fatalf("подписка не стала участником группы: %v", main)
	}
	routed := false
	for _, r := range m.Route.Rules {
		routed = routed || r["outbound"] == "sub.example"
	}
	if !routed {
		t.Error("нет правила, ведущего в подписку")
	}
}
