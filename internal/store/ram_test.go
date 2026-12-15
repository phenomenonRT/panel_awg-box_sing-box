package store

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"corepanel/internal/model"
)

func ramSet() *model.Settings {
	s := model.Default()
	s.Nodes = []model.Node{
		{Name: "own", Type: "vless", Server: "own.example", Port: 443, UUID: "u"},
		{Name: "NL", Type: "vless", Server: "nl.secret.example", Port: 443, UUID: "11111111-secret-uuid"},
	}
	s.Subscriptions = []model.Subscription{{URL: "http://sub/", Group: "Sub", RAM: true, Nodes: []model.SubscriptionNode{{SourceName: "nl", NodeName: "NL"}}}}
	s.Groups = []model.Group{{Name: "Sub", Type: "selector", Members: []string{"NL"}}}
	s.Final = "Sub"
	return s
}

func readAll(t *testing.T, dir string) string {
	t.Helper()
	var sb strings.Builder
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		b, _ := os.ReadFile(filepath.Join(dir, e.Name()))
		sb.WriteString(e.Name() + ":\n" + string(b) + "\n")
	}
	return sb.String()
}

func TestRAMNodesNeverReachFlash(t *testing.T) {
	dir := t.TempDir()
	st, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	// первое сохранение, потом второе — чтобы появился и .bak
	if err := st.Set(ramSet()); err != nil {
		t.Fatal(err)
	}
	if err := st.Set(ramSet()); err != nil {
		t.Fatal(err)
	}
	all := readAll(t, dir)
	for _, leak := range []string{"nl.secret.example", "11111111-secret-uuid"} {
		if strings.Contains(all, leak) {
			t.Fatalf("данные узла подписки в ОЗУ попали на диск (%s):\n%s", leak, all)
		}
	}
	if !strings.Contains(all, `"own.example"`) {
		t.Fatal("обычный узел должен быть на диске")
	}
	// в памяти узлы на месте
	if got := st.Get(); len(got.Nodes) != 2 || got.Nodes[1].Server != "nl.secret.example" {
		t.Fatalf("в памяти узлы подписки должны остаться: %+v", got.Nodes)
	}
}

func TestRAMBackupScrubbedWhenSwitchedOn(t *testing.T) {
	dir := t.TempDir()
	st, _ := Open(dir)
	normal := ramSet()
	normal.Subscriptions[0].RAM = false
	if err := st.Set(normal); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(readAll(t, dir), "nl.secret.example") {
		t.Fatal("в обычном режиме узлы на диске, как и раньше")
	}
	// переключили на ОЗУ: и settings.json, и копия .bak не должны хранить узлы подписки
	if err := st.Set(ramSet()); err != nil {
		t.Fatal(err)
	}
	if all := readAll(t, dir); strings.Contains(all, "nl.secret.example") {
		t.Fatalf("после перехода в ОЗУ узлы остались на диске (в том числе в .bak):\n%s", all)
	}
}

func TestReopenGivesPlaceholdersAndUpdateStaysInMemory(t *testing.T) {
	dir := t.TempDir()
	st, _ := Open(dir)
	_ = st.Set(ramSet())
	before := readAll(t, dir)

	st2, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	got := st2.Get()
	if len(got.Nodes) != 2 || !got.Nodes[1].Offline || !got.Nodes[1].Disabled {
		t.Fatalf("после перезапуска вместо узла подписки — заглушка: %+v", got.Nodes)
	}
	if issues := got.Validate(); len(issues) > 0 {
		for _, i := range issues {
			if i.Level == "error" {
				t.Fatalf("настройки с заглушками невалидны: %+v", issues)
			}
		}
	}
	// подписка скачалась: узлы подставляются только в памяти
	err = st2.Update(func(s *model.Settings) error {
		s.Nodes[1] = model.Node{Name: "NL", Type: "vless", Server: "fresh.example", Port: 443, UUID: "x"}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if st2.Get().Nodes[1].Server != "fresh.example" {
		t.Fatal("Update должен менять настройки в памяти")
	}
	if after := readAll(t, dir); after != before {
		t.Fatalf("Update не должен ничего писать на диск:\n--- до\n%s\n--- после\n%s", before, after)
	}
}

func TestSetKeepsServerCopyAgainstStalePage(t *testing.T) {
	dir := t.TempDir()
	st, _ := Open(dir)
	_ = st.Set(ramSet())
	st2, _ := Open(dir) // перезапуск: заглушки
	page := st2.Get()   // страница открыта, пока подписка не скачана
	_ = st2.Update(func(s *model.Settings) error {
		s.Nodes[1] = model.Node{Name: "NL", Type: "vless", Server: "fresh.example", Port: 443, UUID: "x"}
		return nil
	})
	page.Final = "direct"
	if err := st2.Set(page); err != nil { // пользователь сохраняет устаревший вид
		t.Fatal(err)
	}
	got := st2.Get()
	if got.Nodes[1].Offline || got.Nodes[1].Server != "fresh.example" {
		t.Fatalf("свежий узел не должен затираться заглушкой со страницы: %+v", got.Nodes[1])
	}
	if got.Final != "direct" {
		t.Fatal("остальные изменения страницы должны сохраниться")
	}
}
