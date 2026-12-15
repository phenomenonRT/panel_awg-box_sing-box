package supervisor

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"corepanel/internal/installer"
	"corepanel/internal/model"
	"corepanel/internal/platform"
)

func fakeCore(t *testing.T, runBody string) (*Supervisor, *model.Settings) {
	t.Helper()
	return fakeCoreIn(t, t.TempDir(), runBody)
}

func fakeCoreIn(t *testing.T, dir, runBody string) (*Supervisor, *model.Settings) {
	t.Helper()
	bin := filepath.Join(dir, "bin")
	os.MkdirAll(bin, 0o755)
	script := `#!/bin/sh
case "$1" in
  version) echo "sing-box version 1.12.3"; exit 0;;
  check) exit 0;;
  run) ` + runBody + `;;
esac
`
	if err := os.WriteFile(filepath.Join(bin, "amnezia-box"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	info := platform.Info{OS: platform.Linux, DataDir: filepath.Join(dir, "data"), BinDir: bin}
	set := model.Default()
	set.Normalize()
	sup := New(info, installer.New(info), func() *model.Settings { return set })
	t.Cleanup(func() { sup.Stop(); os.Remove(sup.logPath(set.Core)) })
	return sup, set
}

func TestStartStop(t *testing.T) {
	sup, set := fakeCore(t, `echo "hello from core"; trap 'exit 0' TERM; while true; do sleep 0.1; done`)
	if err := sup.Start(set); err != nil {
		t.Fatal(err)
	}
	st := sup.Status()
	if st.State != "running" || st.PID == 0 || st.Version != "1.12.3" {
		t.Fatalf("статус: %+v", st)
	}
	if err := sup.Start(set); err == nil {
		t.Error("повторный запуск должен быть отклонён")
	}
	time.Sleep(200 * time.Millisecond)
	if !strings.Contains(strings.Join(sup.Logs.Tail(10), "\n"), "hello from core") {
		t.Errorf("лог ядра не попал в буфер: %v", sup.Logs.Tail(10))
	}
	if _, err := os.Stat(filepath.Join(sup.RuntimeDir("amnezia"), "config.json")); err != nil {
		t.Error("конфиг не записан:", err)
	}
	if err := sup.Stop(); err != nil {
		t.Fatal(err)
	}
	if st := sup.Status(); st.State != "stopped" {
		t.Errorf("после Stop: %+v", st)
	}
}

func TestImmediateCrashReported(t *testing.T) {
	sup, set := fakeCore(t, `echo "FATAL bad option" >&2; exit 3`)
	err := sup.Start(set)
	if err == nil || !strings.Contains(err.Error(), "FATAL bad option") {
		t.Fatalf("ожидалась ошибка с текстом из лога ядра, получено: %v", err)
	}
	if st := sup.Status(); st.State != "failed" {
		t.Errorf("статус после падения: %+v", st)
	}
}

func TestConfigRejectedByCore(t *testing.T) {
	sup, set := fakeCore(t, `sleep 5`)
	// подменяем check на отказ
	p := filepath.Join(sup.Info.BinDir, "amnezia-box")
	b, _ := os.ReadFile(p)
	os.WriteFile(p, []byte(strings.Replace(string(b), "check) exit 0;;", `check) echo "bad outbound" ; exit 1;;`, 1)), 0o755)
	err := sup.Start(set)
	if err == nil || !strings.Contains(err.Error(), "bad outbound") {
		t.Fatalf("ожидался отказ с причиной: %v", err)
	}
}

func TestNotInstalled(t *testing.T) {
	sup, set := fakeCore(t, `sleep 1`)
	os.Remove(filepath.Join(sup.Info.BinDir, "amnezia-box"))
	set.Download.Mirror = ""
	if err := sup.Start(set); err == nil || !strings.Contains(err.Error(), "не установлено") {
		// допускаем, что в PATH окажется настоящий sing-box
		if _, e := os.Stat("/usr/bin/sing-box"); e != nil {
			t.Fatalf("ожидалось «не установлено», получено %v", err)
		}
	}
}

func TestInvalidSettingsBlocked(t *testing.T) {
	sup, set := fakeCore(t, `sleep 1`)
	set.Final = "нет-такого"
	if err := sup.Start(set); err == nil || !strings.Contains(err.Error(), "ошибки") {
		t.Fatalf("невалидные настройки должны блокировать запуск: %v", err)
	}
}

func TestStaleDNSListen(t *testing.T) {
	old := localIPs
	defer func() { localIPs = old }()
	localIPs = func() []net.IP { return []net.IP{net.ParseIP("192.168.28.1"), net.ParseIP("127.0.0.1")} }
	cases := []struct {
		listen string
		stale  bool
	}{
		{"192.168.1.1:1053", true},   // старый LAN-адрес, на роутере его уже нет
		{"192.168.28.1:1053", false}, // актуальный адрес
		{"0.0.0.0:1053", false},
		{"127.0.0.1:1053", false},
		{"localhost:1053", false},
		{"мусор", false},
	}
	for _, c := range cases {
		if _, _, got := staleDNSListen(c.listen); got != c.stale {
			t.Errorf("%s: stale=%v, ожидалось %v", c.listen, got, c.stale)
		}
	}
	localIPs = func() []net.IP { return nil } // интерфейсы не прочитались — не гадаем
	if _, _, got := staleDNSListen("192.168.1.1:1053"); got {
		t.Error("при пустом списке адресов слушатель считать устаревшим нельзя")
	}
}

// Пока s.mu занят долгим запуском ядра, Status не должен виснуть: отдаётся последнее состояние.
func TestStatusDoesNotBlockWhileLocked(t *testing.T) {
	sup, set := fakeCore(t, `trap 'exit 0' TERM; while true; do sleep 0.1; done`)
	if err := sup.Start(set); err != nil {
		t.Fatal(err)
	}
	if st := sup.Status(); st.State != "running" || st.PID == 0 {
		t.Fatalf("статус: %+v", st)
	}

	sup.mu.Lock() // имитируем startLocked, который держит блокировку
	sup.transition.Add(1)
	done := make(chan Status, 1)
	go func() { done <- sup.Status() }()
	select {
	case st := <-done:
		if st.State != "running" || st.PID == 0 || st.Notice == "" {
			t.Errorf("при занятой блокировке ждали последний статус с пометкой: %+v", st)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Status завис на занятой блокировке")
	}
	sup.transition.Add(-1)
	sup.mu.Unlock()

	if st := sup.Status(); st.Notice != "" {
		t.Errorf("после освобождения пометка должна исчезнуть: %+v", st)
	}
}

// Пока ядро запускается и прежнего состояния «работает» нет, UI должен видеть «starting».
func TestStatusStartingWhenBusy(t *testing.T) {
	sup, _ := fakeCore(t, `exit 0`)
	sup.mu.Lock()
	sup.transition.Add(1)
	st := sup.Status()
	sup.transition.Add(-1)
	sup.mu.Unlock()
	if st.State != "starting" || st.Notice == "" {
		t.Errorf("ждали starting с пометкой: %+v", st)
	}
}

func ramSub(set *model.Settings, inRAM bool) {
	set.Nodes = []model.Node{{Name: "NL", Type: "vless", Server: "nl.secret.example", Port: 443, UUID: "11111111-1111-1111-1111-111111111111"}}
	set.Groups = []model.Group{{Name: "Sub", Type: "selector", Members: []string{"NL"}}}
	set.Subscriptions = []model.Subscription{{URL: "http://sub/", Group: "Sub", RAM: inRAM, Nodes: []model.SubscriptionNode{{SourceName: "nl", NodeName: "NL"}}}}
}

func TestConfigGoesToRAMWhenSubscriptionIsInRAM(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	sup, set := fakeCore(t, `trap 'exit 0' TERM; while true; do sleep 0.1; done`)
	flash := filepath.Join(sup.RuntimeDir("amnezia"), "config.json")
	ram := filepath.Join(tmp, "corepanel", "run", "amnezia", "config.json")

	// конфиг, оставшийся на флеш-памяти от прежнего режима, должен исчезнуть
	os.MkdirAll(filepath.Dir(flash), 0o755)
	os.WriteFile(flash, []byte(`{"old":"nl.secret.example"}`), 0o600)
	ramSub(set, true)
	if err := sup.Start(set); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(flash); err == nil {
		t.Fatal("конфиг с узлами подписки в ОЗУ остался на флеш-памяти")
	}
	b, err := os.ReadFile(ram)
	if err != nil || !strings.Contains(string(b), "nl.secret.example") {
		t.Fatalf("конфиг должен лежать во временном каталоге: %v", err)
	}
	if fi, _ := os.Stat(ram); fi.Mode().Perm() != 0o600 {
		t.Fatalf("права на конфиг: %v", fi.Mode().Perm())
	}
	if err := sup.Stop(); err != nil {
		t.Fatal(err)
	}

	// подписку вернули в обычный режим: конфиг снова на месте, а временная копия убрана
	ramSub(set, false)
	if err := sup.Start(set); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(flash); err != nil {
		t.Fatal("в обычном режиме конфиг лежит как раньше:", err)
	}
	if _, err := os.Stat(ram); err == nil {
		t.Fatal("временная копия конфига должна быть удалена")
	}
}

func TestRenderWithUnloadedRAMSubscription(t *testing.T) {
	set := model.Default()
	ramSub(set, true)
	set.Nodes = []model.Node{{Name: "NL", Disabled: true, Offline: true}} // подписка ещё не скачана
	set.Rules = []model.Rule{{Type: "domain_suffix", Values: []string{"a.com"}, Outbound: "Sub"}, {Type: "domain_suffix", Values: []string{"b.com"}, Outbound: "NL"}}
	set.Normalize()
	res, err := Render(set)
	if err != nil {
		t.Fatalf("до загрузки подписки конфиг должен собираться: %v", err)
	}
	if strings.Contains(res.Config, `"NL"`) && strings.Contains(res.Config, `"server"`) {
		t.Fatalf("заглушка не должна попадать в конфиг как сервер: %s", res.Config)
	}
	if set.Rules[1].Outbound != "NL" {
		t.Fatal("настройки пользователя генерация менять не должна")
	}
}
