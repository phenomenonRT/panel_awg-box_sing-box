package model

import (
	"strings"
	"testing"
)

func ramSettings() *Settings {
	s := Default()
	s.Nodes = []Node{
		{Name: "own", Type: "vless", Server: "own.example", Port: 443, UUID: "u"},
		{Name: "NL", Type: "vless", Server: "nl.example", Port: 443, UUID: "secret-nl"},
		{Name: "DE", Type: "trojan", Server: "de.example", Port: 443, Password: "secret-de"},
	}
	s.Subscriptions = []Subscription{{URL: "http://sub/", Group: "Sub", RAM: true, Nodes: []SubscriptionNode{{"nl", "NL"}, {"de", "DE"}}}}
	s.Groups = []Group{{Name: "Sub", Type: "selector", Members: []string{"NL", "DE"}}}
	s.Rules = []Rule{{Type: "domain_suffix", Values: []string{"a.com"}, Outbound: "Sub"}, {Type: "domain_suffix", Values: []string{"b.com"}, Outbound: "NL"}}
	s.Final = "Sub"
	return s
}

func TestPersistableDropsRAMNodesButKeepsNames(t *testing.T) {
	s := ramSettings()
	p := s.Persistable()
	if len(p.Nodes) != 1 || p.Nodes[0].Name != "own" {
		t.Fatalf("на диск должны попасть только обычные узлы: %+v", p.Nodes)
	}
	if len(p.Subscriptions[0].Nodes) != 2 || len(p.Groups[0].Members) != 2 || p.Rules[1].Outbound != "NL" {
		t.Fatal("имена узлов подписки в связях, группе и правилах должны остаться")
	}
	if len(s.Nodes) != 3 {
		t.Fatal("исходные настройки менять нельзя")
	}
	b := strings.Join([]string{p.Nodes[0].Server}, "")
	if strings.Contains(b, "nl.example") {
		t.Fatal("данные узла подписки просочились")
	}
}

func TestPersistableWithoutRAMKeepsEverything(t *testing.T) {
	s := ramSettings()
	s.Subscriptions[0].RAM = false
	if p := s.Persistable(); len(p.Nodes) != 3 {
		t.Fatalf("обычная подписка хранится как раньше: %d узлов", len(p.Nodes))
	}
	// extraURLs: убираем узлы подписки, которую только что перевели в ОЗУ (чистка копии .bak)
	if p := s.Persistable("http://sub/"); len(p.Nodes) != 1 {
		t.Fatalf("с extraURLs узлы подписки должны уйти: %d", len(p.Nodes))
	}
}

func TestPlaceholdersAfterReload(t *testing.T) {
	disk := ramSettings().Persistable()
	disk.AddPlaceholders()
	if len(disk.Nodes) != 3 {
		t.Fatalf("после загрузки должны быть заглушки: %+v", disk.Nodes)
	}
	for _, n := range disk.Nodes[1:] {
		if !n.Offline || !n.Disabled {
			t.Fatalf("заглушка выключена и помечена Offline: %+v", n)
		}
	}
	if disk.Persistable().Nodes[0].Name != "own" || len(disk.Persistable().Nodes) != 1 {
		t.Fatal("заглушки на диск не пишутся")
	}
	if issues := disk.Validate(); hasErr(issues) {
		t.Fatalf("настройки с заглушками должны проходить проверку: %+v", issues)
	}
	disk.AddPlaceholders()
	if len(disk.Nodes) != 3 {
		t.Fatal("повторный вызов не должен дублировать заглушки")
	}
}

func hasErr(is []Issue) bool {
	for _, i := range is {
		if i.Level == "error" {
			return true
		}
	}
	return false
}

func TestReplaceRAMNodesKeepsServerCopy(t *testing.T) {
	cur := ramSettings() // в памяти сервера — настоящие узлы
	// страница открыта до загрузки подписки и присылает заглушки
	page := ramSettings().Persistable()
	page.AddPlaceholders()
	page.Final = "direct"
	page.ReplaceRAMNodes(cur)
	var nl Node
	for _, n := range page.Nodes {
		if n.Name == "NL" {
			nl = n
		}
	}
	if nl.Offline || nl.Server != "nl.example" {
		t.Fatalf("настоящий узел сервера должен вытеснить заглушку: %+v", nl)
	}
	if page.Final != "direct" {
		t.Fatal("остальные правки страницы должны сохраниться")
	}
	if len(page.Nodes) != 3 {
		t.Fatalf("дублей быть не должно: %d", len(page.Nodes))
	}
}

func TestReplaceRAMNodesTurnOnAndOff(t *testing.T) {
	// включили ОЗУ: в cur подписка обычная, узлы приходят со страницы и остаются как есть
	cur := ramSettings()
	cur.Subscriptions[0].RAM = false
	page := ramSettings()
	page.Nodes[1].Server = "edited.example"
	page.ReplaceRAMNodes(cur)
	if page.Nodes[1].Server != "edited.example" {
		t.Fatal("при включении ОЗУ узлы со страницы не заменяются")
	}
	// вернули в обычный режим, а узлы так и не загрузились: заглушки не должны остаться навсегда
	cur = ramSettings().Persistable()
	cur.AddPlaceholders()
	page = cur.Persistable()
	page.AddPlaceholders()
	page.Subscriptions[0].RAM = false
	page.ReplaceRAMNodes(cur)
	for _, n := range page.Nodes {
		if n.Offline {
			t.Fatalf("заглушка осталась: %+v", n)
		}
	}
	if len(page.Subscriptions[0].Nodes) != 0 || len(page.Groups[0].Members) != 0 {
		t.Fatalf("связи с несуществующими узлами должны уйти: %+v %+v", page.Subscriptions[0].Nodes, page.Groups[0].Members)
	}
	// а загруженные узлы при возврате в обычный режим остаются обычными
	cur = ramSettings()
	page = ramSettings()
	page.Subscriptions[0].RAM = false
	page.ReplaceRAMNodes(cur)
	if len(page.Nodes) != 3 || page.Persistable().Nodes[1].Name != "NL" {
		t.Fatalf("загруженные узлы становятся обычными: %+v", page.Nodes)
	}
}

func TestPruneRefs(t *testing.T) {
	s := ramSettings()
	s.Nodes = s.Nodes[:2] // DE пропал из подписки
	s.Rules[1].Outbound = "DE"
	notes := s.PruneRefs()
	if len(notes) == 0 {
		t.Fatal("правки должны быть описаны")
	}
	if s.Rules[1].Outbound != "direct" {
		t.Fatalf("правило на исчезнувший узел → direct: %q", s.Rules[1].Outbound)
	}
	if len(s.Groups[0].Members) != 1 || s.Groups[0].Members[0] != "NL" {
		t.Fatalf("группа теряет исчезнувшего участника: %+v", s.Groups[0].Members)
	}
	if len(s.Subscriptions[0].Nodes) != 1 {
		t.Fatal("связь с исчезнувшим узлом должна уйти")
	}
	if issues := s.Validate(); hasErr(issues) {
		t.Fatalf("после чистки ошибок быть не должно: %+v", issues)
	}
}

func TestWithoutOfflineRefs(t *testing.T) {
	s := ramSettings().Persistable()
	s.AddPlaceholders()
	c := s.WithoutOfflineRefs()
	if c.Rules[1].Outbound != "direct" {
		t.Fatalf("правило на узел-заглушку → direct: %q", c.Rules[1].Outbound)
	}
	if c.Rules[0].Outbound != "Sub" || c.Final != "Sub" {
		t.Fatal("ссылки на группу подписки остаются")
	}
	if s.Rules[1].Outbound != "NL" {
		t.Fatal("исходные настройки менять нельзя")
	}
	plain := ramSettings()
	if plain.WithoutOfflineRefs() != plain {
		t.Fatal("без заглушек возвращается тот же объект")
	}
}

func TestSafeName(t *testing.T) {
	for in, want := range map[string]string{"a,b": "a b", "x\"y": "x y", "direct": "direct (узел)", "  ": "Узел", "ok": "ok"} {
		if got := SafeName(in); got != want {
			t.Errorf("SafeName(%q) = %q, ожидалось %q", in, got, want)
		}
	}
}
