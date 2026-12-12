package sysauth

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestCheckVectors(t *testing.T) {
	for _, h := range []string{
		"$1$abcdefgh$irWbblnpmw.5z7wgBnprh0",
		"$5$abcdefgh$qdvcTv0LZNZdlT5oJZ49o5SQ8X7bA9/X.MJjvjS5cW8",
		"$6$abcdefgh$3rj1vTLX64btReFsM4MQ22otcD40l7vbtw7qCyr0dxc4kxNmgx53xVM8gWiLYbCqTHTbXFaVFU7ZT28pnvdyu0",
	} {
		if ok, err := Check("test", h); !ok || err != nil {
			t.Errorf("%s: %v %v", h[:4], ok, err)
		}
		if ok, _ := Check("wrong", h); ok {
			t.Errorf("%s: принят неверный пароль", h[:4])
		}
	}
	if _, err := Check("x", "$y$j9T$abc$def"); err != ErrUnsupported {
		t.Error("yescrypt должен давать ErrUnsupported")
	}
}

func TestVerifyFile(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "shadow")
	os.WriteFile(f, []byte("daemon:*:0:0:::::\nroot:$1$abcdefgh$irWbblnpmw.5z7wgBnprh0:19000:0:99999:7:::\n"), 0o600)
	old := ShadowFiles
	ShadowFiles = []string{f}
	defer func() { ShadowFiles = old }()
	if ok, err := Verify("root", "test"); !ok || err != nil {
		t.Fatal(ok, err)
	}
	if ok, _ := Verify("root", "nope"); ok {
		t.Fatal("неверный пароль принят")
	}
	os.WriteFile(f, []byte("root:::0:0:::::\n"), 0o600)
	if ok, err := Verify("root", "x"); ok || err == nil {
		t.Fatal("пустой пароль root должен давать ошибку")
	}
}

// Пустое поле не пароль: Verify его не принимает никогда. «Пароля нет» отдельно определяет Blank,
// и только для пустого хеша: закрытые записи (`*`, `!`) под это не подпадают.
func TestVerifyAndBlank(t *testing.T) {
	dir := t.TempDir()
	f, f2 := filepath.Join(dir, "shadow"), filepath.Join(dir, "shadow2")
	old := ShadowFiles
	ShadowFiles = []string{f, f2}
	defer func() { ShadowFiles = old }()
	const hash = "root:$1$abcdefgh$irWbblnpmw.5z7wgBnprh0:19000:0:99999:7:::\n"
	for _, c := range []struct {
		name, a, b string
		blank      bool
		err        error // что вернёт Verify("root", "")
	}{
		{"пароля нет", "root::19000:0:99999:7:::\n", "", true, ErrNoPassword},
		{"пароль задан", hash, "", false, nil},
		{"закрыт звёздочкой", "root:*:19000:0:99999:7:::\n", "", false, ErrLocked},
		{"закрыт восклицательным", "root:!:19000:0:99999:7:::\n", "", false, ErrLocked},
		{"закрыт, пустой во втором файле", "root:*:19000:0:99999:7:::\n", "root::19000:0:99999:7:::\n", false, ErrLocked},
		{"пусто в первом, пароль во втором", "root::19000:0:99999:7:::\n", hash, false, nil},
		{"записи root нет", "daemon:*:0:0:::::\n", "", false, nil},
	} {
		os.WriteFile(f, []byte(c.a), 0o600)
		os.WriteFile(f2, []byte(c.b), 0o600)
		if got := Blank("root"); got != c.blank {
			t.Errorf("%s: Blank = %v, ожидалось %v", c.name, got, c.blank)
		}
		ok, err := Verify("root", "")
		if ok {
			t.Errorf("%s: Verify принял пустой пароль", c.name)
		}
		if c.err != nil && !errors.Is(err, c.err) {
			t.Errorf("%s: Verify(\"\") err = %v, ожидалось %v", c.name, err, c.err)
		}
		if c.err == nil && c.name != "записи root нет" && err != nil {
			t.Errorf("%s: неожиданная ошибка %v", c.name, err)
		}
	}
	os.Remove(f)
	os.Remove(f2)
	if Blank("root") {
		t.Fatal("без файлов shadow «пароля нет» быть не может")
	}
}
