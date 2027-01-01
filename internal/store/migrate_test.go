package store

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Файл прежней панели: интервал меняется при загрузке, о чём есть заметка; выбор пользователя потом сохраняется.
func TestOpenMigratesOldSettings(t *testing.T) {
	dir := t.TempDir()
	old := `{"version":1,"groups":[{"name":"Польша","type":"failover_reserve","members":["direct"],"interval":180}]}`
	if err := os.WriteFile(filepath.Join(dir, "settings.json"), []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}
	st, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	s := st.Get()
	if s.Groups[0].Interval != 30 {
		t.Fatalf("интервал %d", s.Groups[0].Interval)
	}
	if n := st.Notes(); len(n) != 1 || !strings.Contains(n[0], "Польша") {
		t.Fatalf("заметки: %q", n)
	}
	s.Groups[0].Interval = 180
	if err := st.Set(s); err != nil {
		t.Fatal(err)
	}
	st2, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got := st2.Get().Groups[0].Interval; got != 180 || len(st2.Notes()) != 0 {
		t.Fatalf("после выбора пользователя: %d, %q", got, st2.Notes())
	}
}
