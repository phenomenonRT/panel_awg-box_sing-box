package store

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"corepanel/internal/model"
)

func TestSettingsRoundTripAndBackup(t *testing.T) {
	dir := t.TempDir()
	st, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	s := st.Get()
	s.Core = model.CoreAmnezia
	s.Nodes = []model.Node{{Name: "a", Type: "socks", Server: "1.1.1.1", Port: 1080}}
	if err := st.Set(s); err != nil {
		t.Fatal(err)
	}
	s.Final = "a"
	if err := st.Set(s); err != nil {
		t.Fatal(err)
	}
	st2, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	got := st2.Get()
	if got.Core != model.CoreAmnezia || got.Final != "a" || len(got.Nodes) != 1 {
		t.Errorf("не сохранилось: %+v", got)
	}
	if _, err := os.Stat(filepath.Join(dir, "settings.json.bak")); err != nil {
		t.Error("нет резервной копии")
	}
	fi, _ := os.Stat(filepath.Join(dir, "settings.json"))
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("права settings.json = %v, ожидалось 0600 (там пароли узлов)", fi.Mode().Perm())
	}
}

func TestGetReturnsCopy(t *testing.T) {
	st, _ := Open(t.TempDir())
	a := st.Get()
	a.Final = "mutated"
	if st.Get().Final == "mutated" {
		t.Error("Get должен возвращать копию")
	}
}

func TestAuthSwitch(t *testing.T) {
	dir := t.TempDir()
	st, _ := Open(dir)
	p, err := st.Panel(":8088")
	if err != nil || p.AuthEnabled || p.Epoch == "" {
		t.Fatalf("первый запуск: вход должен быть выключен: %+v %v", p, err)
	}
	if err := st.SetAuth(true); err != nil {
		t.Fatal(err)
	}
	st2, _ := Open(dir)
	p2, _ := st2.Panel(":8088")
	if !p2.AuthEnabled || p2.Epoch == p.Epoch {
		t.Errorf("включение входа не сохранилось или не сменило epoch: %+v", p2)
	}
}

// После отключения питания на флеш-памяти файл настроек может оказаться пустым или оборванным.
// Панель должна запуститься с копией предыдущей версии, а не отказываться стартовать.
func TestOpenRecoversFromTornSettings(t *testing.T) {
	for name, torn := range map[string][]byte{"пустой": {}, "оборван": []byte(`{"core":"amnezia","nodes":[{"name":"a","ty`)} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			st, err := Open(dir)
			if err != nil {
				t.Fatal(err)
			}
			s := st.Get()
			s.Nodes = []model.Node{{Name: "a", Type: "socks", Server: "1.1.1.1", Port: 1080}}
			if err := st.Set(s); err != nil {
				t.Fatal(err)
			}
			s.Final = "a"
			if err := st.Set(s); err != nil { // теперь в .bak предыдущая версия: узел a без Final
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "settings.json"), torn, 0o600); err != nil {
				t.Fatal(err)
			}
			st2, err := Open(dir)
			if err != nil {
				t.Fatalf("панель не должна отказываться стартовать из-за оборванного файла: %v", err)
			}
			if got := st2.Get(); len(got.Nodes) != 1 || got.Nodes[0].Name != "a" {
				t.Errorf("копия не восстановлена: %+v", got.Nodes)
			}
			if len(st2.Recovered()) != 1 {
				t.Errorf("о восстановлении нужно сообщить: %v", st2.Recovered())
			}
			if _, err := os.Stat(filepath.Join(dir, "settings.json.corrupt")); err != nil {
				t.Error("испорченный файл нужно сохранить для разбора")
			}
			// файл на месте снова целый: следующий запуск обходится без восстановления
			if st3, err := Open(dir); err != nil || len(st3.Recovered()) != 0 {
				t.Errorf("повторный запуск: err=%v recovered=%v", err, st3.Recovered())
			}
		})
	}
}

// Испорченный файл не должен затирать последнюю хорошую копию.
func TestBackupKeepsLastGoodCopy(t *testing.T) {
	dir := t.TempDir()
	st, _ := Open(dir)
	s := st.Get()
	s.Nodes = []model.Node{{Name: "good", Type: "socks", Server: "1.1.1.1", Port: 1}}
	st.Set(s)
	s.Final = "good"
	st.Set(s) // .bak = версия с узлом good
	os.WriteFile(filepath.Join(dir, "settings.json"), []byte("{"), 0o600)
	st.Set(s) // запись поверх испорченного файла
	b, _ := os.ReadFile(filepath.Join(dir, "settings.json.bak"))
	if !json.Valid(b) || !strings.Contains(string(b), "good") {
		t.Fatalf("хорошая копия потеряна: %q", b)
	}
}

func TestOpenSettingsBrokenWithoutBackupStillErrors(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "settings.json"), nil, 0o600)
	if _, err := Open(dir); err == nil || !strings.Contains(err.Error(), "settings.json") {
		t.Fatalf("без копии нужна понятная ошибка, получили %v", err)
	}
}

// panel.json оборван: восстанавливаем из копии; если копии нет, панель всё равно запускается
// (иначе роутером нельзя управлять), но вход выключается и это явно сообщается.
func TestOpenRecoversPanelJSON(t *testing.T) {
	dir := t.TempDir()
	st, _ := Open(dir)
	if _, err := st.Panel(":8088"); err != nil {
		t.Fatal(err)
	}
	st.SetListen(":9000")
	st.SetAuth(true) // в .bak предыдущая версия, в panel.json вход включён
	os.WriteFile(filepath.Join(dir, "panel.json"), nil, 0o600)
	st2, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	p, err := st2.Panel(":8088")
	if err != nil || p.Listen != ":9000" || len(st2.Recovered()) != 1 {
		t.Fatalf("восстановление panel.json: %+v err=%v rec=%v", p, err, st2.Recovered())
	}

	os.Remove(filepath.Join(dir, "panel.json.bak"))
	os.WriteFile(filepath.Join(dir, "panel.json"), []byte("{\"lis"), 0o600)
	st3, err := Open(dir)
	if err != nil {
		t.Fatalf("без копии панель всё равно должна запуститься: %v", err)
	}
	p, err = st3.Panel(":8088")
	if err != nil || p.Listen != ":8088" || p.AuthEnabled || p.Epoch == "" || len(st3.Recovered()) != 1 {
		t.Fatalf("сброс panel.json: %+v err=%v rec=%v", p, err, st3.Recovered())
	}
}
