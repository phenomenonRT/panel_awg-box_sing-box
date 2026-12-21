package subs

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"corepanel/internal/importer"
	"corepanel/internal/model"
	"corepanel/internal/store"
)

func node(name, typ, server string, port int) model.Node {
	return model.Node{Name: name, Type: typ, Server: server, Port: port, UUID: "u-" + name, Password: "p-" + name}
}

func TestFilterMatchesLikeInterface(t *testing.T) {
	ns := []model.Node{
		node("NL Amsterdam", "vless", "a", 443),
		node("DE Frankfurt", "trojan", "b", 8443),
		node("⏳ Trial NL", "vless", "c", 443),
		node("Mieru", "mieru", "d", 1000),
	}
	ns[3].ServerPorts = []string{"2000-2010"}
	count := func(f *model.ImportFilter, core string) int { return len(Apply(ns, f, core)) }
	if count(nil, model.CoreAmnezia) != 4 {
		t.Fatal("без фильтра подходят все")
	}
	if count(&model.ImportFilter{Name: "nl"}, model.CoreAmnezia) != 2 {
		t.Fatal("«Имя содержит» без учёта регистра")
	}
	if count(&model.ImportFilter{Name: "nl", Exclude: "trial, expire"}, model.CoreAmnezia) != 1 {
		t.Fatal("«Имя не содержит» отсекает узел")
	}
	if count(&model.ImportFilter{Exclude: "⏳"}, model.CoreAmnezia) != 3 {
		t.Fatal("исключение по символу")
	}
	if count(&model.ImportFilter{Types: []string{"trojan"}}, model.CoreAmnezia) != 1 {
		t.Fatal("по протоколу")
	}
	if count(&model.ImportFilter{Ports: "8000-9000"}, model.CoreAmnezia) != 1 {
		t.Fatal("по диапазону портов")
	}
	if count(&model.ImportFilter{Ports: "2005"}, model.CoreAmnezia) != 1 {
		t.Fatal("порт внутри server_ports")
	}
	if count(nil, model.CoreSingbox) != 3 {
		t.Fatal("sing-box не умеет mieru")
	}
}

func newSettings(filter *model.ImportFilter) *model.Settings {
	s := model.Default()
	s.Subscriptions = []model.Subscription{{URL: "http://sub/", Group: "Sub", RAM: true, Filter: filter, Nodes: []model.SubscriptionNode{}}}
	s.Groups = []model.Group{{Name: "Sub", Type: "selector", Members: []string{}}}
	return s
}

func TestMergeKeepsNamesAndUserEdits(t *testing.T) {
	s := newSettings(nil)
	res := importer.Result{Nodes: []model.Node{node("NL", "vless", "a", 443), node("DE", "vless", "b", 443), node("DE", "vless", "c", 443)}}
	if _, err := Merge(s, 0, res); err != nil {
		t.Fatal(err)
	}
	names := []string{}
	for _, n := range s.Nodes {
		names = append(names, n.Name)
	}
	if strings.Join(names, "|") != "NL|DE|DE 2" {
		t.Fatalf("одинаковые имена получают номера: %v", names)
	}
	if len(s.Groups[0].Members) != 3 {
		t.Fatalf("группа подписки собирает все узлы: %v", s.Groups[0].Members)
	}
	// пользователь выключил NL и задал цепочку; при обновлении это сохраняется, DE 2 исчез, пришёл новый
	s.Nodes[0].Disabled, s.Nodes[0].Detour = true, "DE"
	res = importer.Result{Nodes: []model.Node{node("NL", "vless", "a2", 443), node("DE", "vless", "b", 443), node("FR", "vless", "f", 443)}}
	if _, err := Merge(s, 0, res); err != nil {
		t.Fatal(err)
	}
	var nl model.Node
	got := map[string]bool{}
	for _, n := range s.Nodes {
		got[n.Name] = true
		if n.Name == "NL" {
			nl = n
		}
	}
	if !got["NL"] || !got["DE"] || !got["FR"] || got["DE 2"] || len(s.Nodes) != 3 {
		t.Fatalf("состав после обновления: %v", got)
	}
	if nl.Server != "a2" || !nl.Disabled || nl.Detour != "DE" {
		t.Fatalf("данные обновились, правки пользователя сохранились: %+v", nl)
	}
	members := strings.Join(s.Groups[0].Members, "|")
	if strings.Contains(members, "NL") || !strings.Contains(members, "FR") {
		t.Fatalf("выключенный узел вне группы, новый — в группе: %s", members)
	}
}

func TestMergeErrors(t *testing.T) {
	s := newSettings(&model.ImportFilter{Name: "zzz"})
	if _, err := Merge(s, 0, importer.Result{Nodes: []model.Node{node("NL", "vless", "a", 443)}}); err == nil || !strings.Contains(err.Error(), "фильтр") {
		t.Fatalf("под фильтр не подошло ничего: %v", err)
	}
	if _, err := Merge(s, 0, importer.Result{}); err == nil {
		t.Fatal("пустая подписка — ошибка, прежние узлы не трогаются")
	}
	if _, err := Merge(s, 5, importer.Result{}); err == nil {
		t.Fatal("нет такой подписки")
	}
}

func TestMergeIgnoresPlaceholderFlags(t *testing.T) {
	s := newSettings(nil)
	s.Subscriptions[0].Nodes = []model.SubscriptionNode{{SourceName: "NL", NodeName: "NL"}}
	s.Nodes = []model.Node{{Name: "NL", Disabled: true, Offline: true}}
	s.Groups[0].Members = []string{"NL"}
	if _, err := Merge(s, 0, importer.Result{Nodes: []model.Node{node("NL", "vless", "a", 443)}}); err != nil {
		t.Fatal(err)
	}
	if s.Nodes[0].Disabled || s.Nodes[0].Offline || s.Nodes[0].Server != "a" {
		t.Fatalf("заглушка не должна переносить «выключен» на настоящий узел: %+v", s.Nodes[0])
	}
	if len(s.Groups[0].Members) != 1 {
		t.Fatalf("узел снова в группе: %v", s.Groups[0].Members)
	}
}

// ---------- менеджер ----------

type fakeFetch struct {
	mu    sync.Mutex
	calls int
	fail  int // сколько первых обращений проваливаются
	nodes []model.Node
}

func (f *fakeFetch) fetch(ctx context.Context, address string, agents []string) (Fetched, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if f.calls <= f.fail {
		return Fetched{}, errors.New("не удалось скачать подписку: сеть ещё не поднялась")
	}
	return Fetched{Result: importer.Result{Nodes: append([]model.Node(nil), f.nodes...), Info: &importer.SubInfo{Title: "Мой провайдер"}}, UserAgent: "x"}, nil
}

func newManager(t *testing.T, ff *fakeFetch) (*Manager, *store.Store, *[]string, *int) {
	t.Helper()
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Set(newSettings(nil)); err != nil {
		t.Fatal(err)
	}
	m := New(st, filepath.Join(t.TempDir(), "subs"))
	m.Fetch = ff.fetch
	m.PrimeEvery = time.Millisecond
	var logs []string
	changed := 0
	m.Log = func(s string) { logs = append(logs, s) }
	m.Changed = func(string) { changed++ }
	return m, st, &logs, &changed
}

func TestPrimeRetriesUntilNetworkIsUp(t *testing.T) {
	ff := &fakeFetch{fail: 2, nodes: []model.Node{node("NL", "vless", "nl.example", 443), node("DE", "vless", "de.example", 443)}}
	m, st, logs, changed := newManager(t, ff)
	now := time.Now()
	m.Now = func() time.Time { return now }
	// ускоряем ожидание между попытками: часы сдвигаются вместе с вызовами
	orig := m.Fetch
	m.Fetch = func(ctx context.Context, a string, ag []string) (Fetched, error) {
		now = now.Add(5 * time.Second)
		return orig(ctx, a, ag)
	}
	m.Prime(context.Background(), 60*time.Second)
	if ff.calls < 3 {
		t.Fatalf("должно быть не меньше трёх попыток, было %d", ff.calls)
	}
	got := st.Get()
	if len(got.Nodes) != 2 || got.Nodes[0].Offline || got.Nodes[0].Server != "nl.example" {
		t.Fatalf("узлы должны подставиться: %+v", got.Nodes)
	}
	if len(got.Groups[0].Members) != 2 {
		t.Fatalf("группа подписки собрана: %v", got.Groups[0].Members)
	}
	if len(*logs) != 1 || !strings.Contains((*logs)[0], "загружено узлов") {
		t.Fatalf("при запуске пишется один итог, а не строка на каждую попытку: %v", *logs)
	}
	if *changed != 1 {
		t.Fatalf("о смене узлов сообщаем один раз: %d", *changed)
	}
	states := m.States()
	if len(states) != 1 || !states[0].Loaded || states[0].Count != 2 || states[0].Info == nil || states[0].Info.Title != "Мой провайдер" {
		t.Fatalf("состояние: %+v", states)
	}
}

func TestPrimeGivesUpAndRunRetries(t *testing.T) {
	ff := &fakeFetch{fail: 1000, nodes: []model.Node{node("NL", "vless", "nl.example", 443)}}
	m, st, logs, _ := newManager(t, ff)
	now := time.Now()
	m.Now = func() time.Time { return now }
	m.Fetch = func(ctx context.Context, a string, ag []string) (Fetched, error) {
		now = now.Add(20 * time.Second)
		return ff.fetch(ctx, a, ag)
	}
	m.Prime(context.Background(), 60*time.Second)
	got := st.Get()
	if len(got.Nodes) != 0 {
		t.Fatalf("узлов нет: %+v", got.Nodes)
	}
	if s := m.States(); s[0].Loaded || s[0].Error == "" || s[0].RetryAt == 0 {
		t.Fatalf("ошибка и время повтора видны: %+v", s[0])
	}
	if len(*logs) != 1 || !strings.Contains((*logs)[0], "не скачалась при запуске") {
		t.Fatalf("один итоговый журнал: %v", *logs)
	}
	// сеть появилась
	ff.mu.Lock()
	ff.fail = 0
	ff.mu.Unlock()
	if err := m.Refresh(context.Background(), ""); err != nil {
		t.Fatal(err)
	}
	if got := st.Get(); len(got.Nodes) != 1 || got.Nodes[0].Server != "nl.example" {
		t.Fatalf("после успешного обновления узлы подставились: %+v", got.Nodes)
	}
}

func TestRestoreFromSnapshotAndNothingOnFlash(t *testing.T) {
	dir := t.TempDir()
	st, _ := store.Open(dir)
	_ = st.Set(newSettings(nil))
	ramDir := filepath.Join(t.TempDir(), "subs")
	m := New(st, ramDir)
	ff := &fakeFetch{nodes: []model.Node{node("NL", "vless", "nl.secret.example", 443)}}
	m.Fetch = ff.fetch
	if err := m.Refresh(context.Background(), ""); err != nil {
		t.Fatal(err)
	}
	// то, что нужно сохранить на флеш (пользователь нажал «Сохранить»), узлов подписки не содержит
	if err := st.Set(st.Get()); err != nil {
		t.Fatal(err)
	}
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		b, _ := os.ReadFile(filepath.Join(dir, e.Name()))
		if strings.Contains(string(b), "nl.secret.example") || strings.Contains(string(b), "p-NL") {
			t.Fatalf("узлы подписки попали на флеш-память: %s", e.Name())
		}
	}
	// перезапуск панели: узлы возвращаются из снимка без обращения к серверу
	st2, _ := store.Open(dir)
	m2 := New(st2, ramDir)
	m2.Fetch = func(context.Context, string, []string) (Fetched, error) {
		t.Fatal("сеть при восстановлении не нужна")
		return Fetched{}, nil
	}
	m2.Restore()
	got := st2.Get()
	if len(got.Nodes) != 1 || got.Nodes[0].Offline || got.Nodes[0].Server != "nl.secret.example" {
		t.Fatalf("узлы должны вернуться из снимка: %+v", got.Nodes)
	}
	if s := m2.States(); !s[0].Loaded || !s[0].FromCache || s[0].Count != 1 {
		t.Fatalf("состояние после восстановления: %+v", s)
	}
	// свежий снимок заново не скачивается, устаревший — да
	set := st2.Get()
	if d := m2.due(set, set.Subscriptions[0]); !d.IsZero() {
		t.Fatalf("свежий снимок и нет расписания: скачивать не нужно (%v)", d)
	}
	m2.Now = func() time.Time { return time.Now().Add(time.Hour) }
	if d := m2.due(set, set.Subscriptions[0]); d.IsZero() || d.After(m2.Now()) {
		t.Fatal("старый снимок — скачать сейчас")
	}
	// расписание
	set.Update.SubsHours = 6
	m2.Now = time.Now
	if d := m2.due(set, set.Subscriptions[0]); d.IsZero() || d.Before(time.Now().Add(5*time.Hour)) {
		t.Fatalf("при расписании следующая загрузка через ~6 ч: %v", d)
	}
}

func TestSyncDropsSnapshotWhenSubscriptionLeavesRAM(t *testing.T) {
	ff := &fakeFetch{nodes: []model.Node{node("NL", "vless", "a", 443), node("DE", "vless", "b", 443)}}
	m, st, _, _ := newManager(t, ff)
	if err := m.Refresh(context.Background(), ""); err != nil {
		t.Fatal(err)
	}
	files, _ := os.ReadDir(m.Dir)
	if len(files) != 1 {
		t.Fatalf("после загрузки должен появиться снимок: %v", files)
	}
	// изменили фильтр: узлы пересобираются из снимка без сети
	set := st.Get()
	set.Subscriptions[0].Filter = &model.ImportFilter{Exclude: "DE"}
	if err := st.Set(set); err != nil {
		t.Fatal(err)
	}
	callsBefore := ff.calls
	m.Sync()
	if ff.calls != callsBefore {
		t.Fatal("смена фильтра не требует нового скачивания")
	}
	if got := st.Get(); len(got.Nodes) != 1 || got.Nodes[0].Name != "NL" {
		t.Fatalf("фильтр применился к скачанному: %+v", got.Nodes)
	}
	// подписку вернули в обычный режим: снимок удаляется
	set = st.Get()
	set.Subscriptions[0].RAM = false
	if err := st.Set(set); err != nil {
		t.Fatal(err)
	}
	m.Sync()
	if files, _ := os.ReadDir(m.Dir); len(files) != 0 {
		t.Fatalf("снимок должен быть удалён: %v", files)
	}
	if len(m.States()) != 0 {
		t.Fatal("состояния обычной подписки не нужны")
	}
}

func TestRefreshOfUnknownSubscription(t *testing.T) {
	ff := &fakeFetch{nodes: []model.Node{node("NL", "vless", "a", 443)}}
	m, _, _, _ := newManager(t, ff)
	if err := m.Refresh(context.Background(), "http://other/"); err == nil {
		t.Fatal("подписка не в ОЗУ — понятная ошибка")
	}
}

func TestChangedOnlyWhenNodesDiffer(t *testing.T) {
	ff := &fakeFetch{nodes: []model.Node{node("NL", "vless", "a", 443)}}
	m, _, _, changed := newManager(t, ff)
	_ = m.Refresh(context.Background(), "")
	_ = m.Refresh(context.Background(), "")
	if *changed != 1 {
		t.Fatalf("тот же набор узлов не должен перезапускать ядро: %d", *changed)
	}
	ff.mu.Lock()
	ff.nodes = []model.Node{node("NL", "vless", "a-new", 443)}
	ff.mu.Unlock()
	_ = m.Refresh(context.Background(), "")
	if *changed != 2 {
		t.Fatalf("изменился сервер узла — перезапуск нужен: %d", *changed)
	}
}

func TestPruneAfterRefreshKeepsConfigValid(t *testing.T) {
	ff := &fakeFetch{nodes: []model.Node{node("NL", "vless", "a", 443), node("DE", "vless", "b", 443)}}
	m, st, _, _ := newManager(t, ff)
	_ = m.Refresh(context.Background(), "")
	set := st.Get()
	set.Rules = []model.Rule{{Type: "domain_suffix", Values: []string{"x.com"}, Outbound: "DE"}}
	if err := st.Set(set); err != nil {
		t.Fatal(err)
	}
	ff.mu.Lock()
	ff.nodes = []model.Node{node("NL", "vless", "a", 443)} // DE исчез
	ff.mu.Unlock()
	_ = m.Refresh(context.Background(), "")
	got := st.Get()
	if got.Rules[0].Outbound != "direct" {
		t.Fatalf("правило на исчезнувший узел не должно ломать запуск ядра: %q", got.Rules[0].Outbound)
	}
	for _, i := range got.Validate() {
		if i.Level == "error" {
			t.Fatalf("после обновления подписки настройки должны оставаться корректными: %+v", i)
		}
	}
}

func autoManager(t *testing.T, ff *fakeFetch, write bool) (*Manager, *store.Store, *[]string, *int) {
	t.Helper()
	m, st, logs, changed := newManager(t, ff)
	s := newSettings(nil)
	s.Subscriptions[0].RAM = false
	s.Update.SubsAutoHours = 6
	s.Update.SubsAutoWrite = write
	if err := st.Set(s); err != nil {
		t.Fatal(err)
	}
	return m, st, logs, changed
}

func TestAutoUpdateOffByDefault(t *testing.T) {
	ff := &fakeFetch{nodes: []model.Node{node("NL", "vless", "nl.example", 443)}}
	m, st, _, _ := autoManager(t, ff, true)
	s := st.Get()
	s.Update.SubsAutoHours = 0
	_ = st.Set(s)
	if next := m.autoStep(context.Background()); !next.IsZero() || ff.calls != 0 {
		t.Fatalf("при 0 подписки не проверяются: next=%v calls=%d", next, ff.calls)
	}
}

func TestAutoUpdateOverwritesWhenChanged(t *testing.T) {
	ff := &fakeFetch{nodes: []model.Node{node("NL", "vless", "nl.example", 443), node("DE", "vless", "de.example", 443)}}
	m, st, logs, changed := autoManager(t, ff, true)
	now := time.Now()
	m.Now = func() time.Time { return now }
	if next := m.autoStep(context.Background()); ff.calls != 0 || next.IsZero() {
		t.Fatalf("первая проверка — не сразу: calls=%d", ff.calls)
	}
	now = now.Add(6 * time.Minute)
	m.autoStep(context.Background())
	if ff.calls != 1 || len(st.Get().Nodes) != 2 || *changed != 1 {
		t.Fatalf("первое скачивание записывает узлы: calls=%d nodes=%d changed=%d logs=%v", ff.calls, len(st.Get().Nodes), *changed, *logs)
	}
	// ничего не изменилось — тишина
	now = now.Add(7 * time.Hour)
	m.autoStep(context.Background())
	if ff.calls != 2 || *changed != 1 || len(*logs) != 1 {
		t.Fatalf("без изменений ничего не пишем: calls=%d changed=%d logs=%v", ff.calls, *changed, *logs)
	}
	// изменился один ключ
	ff.nodes[1] = node("DE", "vless", "de2.example", 443)
	now = now.Add(7 * time.Hour)
	m.autoStep(context.Background())
	got := st.Get()
	if *changed != 2 || got.Nodes[1].Server != "de2.example" {
		t.Fatalf("изменение одного ключа перезаписывается: changed=%d %+v", *changed, got.Nodes)
	}
}

func TestAutoUpdateOnlyReportsWithoutWriteFlag(t *testing.T) {
	ff := &fakeFetch{nodes: []model.Node{node("NL", "vless", "nl.example", 443)}}
	m, st, logs, changed := autoManager(t, ff, false)
	now := time.Now()
	m.Now = func() time.Time { return now }
	m.autoStep(context.Background())
	now = now.Add(6 * time.Minute)
	m.autoStep(context.Background())
	if len(st.Get().Nodes) != 0 || *changed != 0 {
		t.Fatalf("без галочки настройки не меняются: %+v changed=%d", st.Get().Nodes, *changed)
	}
	if len(*logs) != 1 || !strings.Contains((*logs)[0], "не перезаписаны") {
		t.Fatalf("об изменении пишется в журнал: %v", *logs)
	}
}
