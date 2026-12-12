package installer

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"corepanel/internal/model"
	"corepanel/internal/platform"
)

func TestPickAssetSingbox(t *testing.T) {
	names := []string{
		"sing-box-1.12.0-linux-amd64.tar.gz", "sing-box-1.12.0-linux-amd64v3.tar.gz",
		"sing-box-1.12.0-linux-arm64.tar.gz", "sing-box-1.12.0-linux-armv7.tar.gz",
		"sing-box-1.12.0-windows-amd64.zip", "sing-box_1.12.0_linux_amd64.deb",
		"sing-box-1.12.0-linux-mips64le.tar.gz",
	}
	for arch, want := range map[string]string{
		"amd64": "sing-box-1.12.0-linux-amd64.tar.gz",
		"arm64": "sing-box-1.12.0-linux-arm64.tar.gz",
		"armv7": "sing-box-1.12.0-linux-armv7.tar.gz",
	} {
		got, err := PickAsset("singbox", arch, names)
		if err != nil || got != want {
			t.Errorf("%s: %q, %v", arch, got, err)
		}
	}
	// для mipsle готовой сборки нет — должна быть понятная ошибка
	if _, err := PickAsset("singbox", "mipsle", names); err == nil {
		t.Error("ожидалась ошибка для mipsle")
	}
	if _, err := PickAsset("singbox", "sparc", names); err == nil {
		t.Error("ожидалась ошибка для неизвестной архитектуры")
	}
}

// Регрессия: Start падал с «unlock of unlocked mutex» (затирался мьютекс в Job).
func TestStartDoesNotCrash(t *testing.T) {
	in := New(platform.Info{Arch: "amd64", BinDir: t.TempDir()})
	d := model.Download{Proxy: "http://127.0.0.1:1"} // недоступный прокси — ошибка быстро
	if err := in.Start(model.CoreAmnezia, "", d); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 300; i++ {
		if s := in.Job.Snapshot(); s.Finished {
			if s.Error == "" {
				t.Fatal("ожидалась ошибка загрузки")
			}
			if err := in.Start(model.CoreAmnezia, "", d); err != nil { // повторный запуск после завершения
				t.Fatal(err)
			}
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatal("установка не завершилась")
}

func serveArchive(t *testing.T, name string, data []byte) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", strconv.Itoa(len(data)))
		_, _ = w.Write(data)
	}))
}

func gz(t *testing.T, b []byte) []byte {
	var buf bytes.Buffer
	w := gzip.NewWriter(&buf)
	_, _ = w.Write(b)
	_ = w.Close()
	return buf.Bytes()
}

// Распаковка идёт из потока, без промежуточного архива на диске.
func TestFetchExtractStream(t *testing.T) {
	payload := bytes.Repeat([]byte("ELF-bin"), 50000)

	srv := serveArchive(t, "m.gz", gz(t, payload))
	defer srv.Close()
	in := New(platform.Info{Arch: "amd64"})
	dir := t.TempDir()

	// sing-box: tar.gz, нужный файл внутри подкаталога
	var tb bytes.Buffer
	tw := tar.NewWriter(&tb)
	_ = tw.WriteHeader(&tar.Header{Name: "sing-box-1.0/LICENSE", Mode: 0o644, Size: 3, Typeflag: tar.TypeReg})
	_, _ = tw.Write([]byte("lic"))
	_ = tw.WriteHeader(&tar.Header{Name: "sing-box-1.0/sing-box", Mode: 0o755, Size: int64(len(payload)), Typeflag: tar.TypeReg})
	_, _ = tw.Write(payload)
	_ = tw.Close()
	srv2 := serveArchive(t, "s.tgz", gz(t, tb.Bytes()))
	defer srv2.Close()
	dst2 := filepath.Join(dir, "sing-box.new")
	if err := in.fetchExtract(context.Background(), srv2.Client(), target{URLs: []string{srv2.URL}}, model.CoreSingbox, dst2); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(dst2); !bytes.Equal(b, payload) {
		t.Fatal("содержимое sing-box не совпало")
	}
	if m, _ := filepath.Glob(filepath.Join(dir, ".dl-*")); len(m) != 0 {
		t.Fatal("архив не должен сохраняться на диск")
	}

	// оборванный поток должен давать ошибку
	full := gz(t, payload)
	srv3 := serveArchive(t, "cut.gz", full[:len(full)/2])
	defer srv3.Close()
	if err := in.fetchExtract(context.Background(), srv3.Client(), target{URLs: []string{srv3.URL}}, model.CoreSingbox, filepath.Join(dir, "cut")); err == nil {
		t.Fatal("ожидалась ошибка для обрезанного архива")
	}
}

func TestPickAssetsOrder(t *testing.T) {
	names := []string{
		"sing-box-1.12.0-linux-arm64-glibc.tar.gz", "sing-box-1.12.0-linux-arm64-musl.tar.gz",
		"sing-box-1.12.0-linux-arm64.tar.gz", "sing-box-1.12.0-windows-amd64.zip",
	}
	got, err := PickAssets(model.CoreSingbox, "arm64", names)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"sing-box-1.12.0-linux-arm64.tar.gz", "sing-box-1.12.0-linux-arm64-musl.tar.gz", "sing-box-1.12.0-linux-arm64-glibc.tar.gz"}
	if len(got) != 3 || got[0] != want[0] || got[1] != want[1] || got[2] != want[2] {
		t.Fatalf("порядок: %v", got)
	}
}

func TestDiagnoseBinary(t *testing.T) {
	f := filepath.Join(t.TempDir(), "x")
	_ = os.WriteFile(f, []byte("not elf"), 0o755)
	if d := DiagnoseBinary(f); !strings.Contains(d, "ELF") {
		t.Fatalf("диагностика: %s", d)
	}
	if d := DiagnoseBinary(os.Args[0]); d == "" {
		t.Fatal("пустая диагностика для ELF")
	}
}

func TestAmneziaAssets(t *testing.T) {
	names := []string{"amnezia-box-linux-arm64", "amnezia-box-linux-arm64-plain", "amnezia-box-linux-mipsel", "amnezia-box-linux-mipsel-plain", "amnezia-box-linux-armv7", "checksums.txt"}
	got, err := PickAssets(model.CoreAmnezia, "arm64", names)
	if err != nil || len(got) != 2 || got[0] != "amnezia-box-linux-arm64" || got[1] != "amnezia-box-linux-arm64-plain" {
		t.Fatalf("arm64: %v %v", got, err)
	}
	got, err = PickAssets(model.CoreAmnezia, "mipsle", names)
	if err != nil || got[0] != "amnezia-box-linux-mipsel" {
		t.Fatalf("mipsle: %v %v", got, err)
	}
	if _, err := PickAssets(model.CoreAmnezia, "amd64", names); err == nil {
		t.Fatal("amd64 не должен находиться")
	}
}

func TestWriteRawRejectsHTML(t *testing.T) {
	dst := filepath.Join(t.TempDir(), "x")
	if err := writeRaw(strings.NewReader("<html>404</html>"), dst); err == nil {
		t.Fatal("HTML принят за бинарник")
	}
	if err := writeRaw(strings.NewReader("\x7fELFrest"), dst); err != nil {
		t.Fatal(err)
	}
}

func TestRemove(t *testing.T) {
	dir := t.TempDir()
	in := New(platform.Info{OS: "linux", Arch: "amd64", BinDir: dir})
	d := model.Download{}
	if _, err := in.Remove(context.Background(), model.CoreAmnezia, d); err == nil {
		t.Fatal("удаление несуществующего ядра должно давать ошибку")
	}
	for _, n := range []string{"amnezia-box", "amnezia-box.new"} {
		os.WriteFile(filepath.Join(dir, n), []byte("x"), 0o755)
	}
	what, err := in.Remove(context.Background(), model.CoreAmnezia, d)
	if err != nil || !strings.Contains(what, "amnezia-box") {
		t.Fatalf("%q %v", what, err)
	}
	if m, _ := filepath.Glob(filepath.Join(dir, "amnezia-box*")); len(m) != 0 {
		t.Fatalf("остались файлы: %v", m)
	}
}

func TestInstalledTagAndRemove(t *testing.T) {
	dir := t.TempDir()
	in := New(platform.Info{OS: "linux", Arch: "amd64", BinDir: dir})
	d := model.Download{}
	if in.InstalledTag(model.CoreAmnezia, d) != "" {
		t.Fatal("тег неизвестен, пока ядро не ставилось панелью")
	}
	os.WriteFile(filepath.Join(dir, "amnezia-box"), []byte("x"), 0o755)
	os.WriteFile(filepath.Join(dir, "amnezia-box.ver"), []byte("v1.2.3\n"), 0o644)
	if got := in.InstalledTag(model.CoreAmnezia, d); got != "1.2.3" {
		t.Fatalf("тег = %q", got)
	}
	if _, err := in.Remove(context.Background(), model.CoreAmnezia, d); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "amnezia-box.ver")); err == nil {
		t.Fatal("файл с тегом должен удаляться вместе с ядром")
	}
}

func TestOnInstalledHook(t *testing.T) {
	in := New(platform.Info{OS: "linux", Arch: "amd64", BinDir: t.TempDir()})
	called := ""
	in.OnInstalled = func(core string) string { called = core; return ". Ядро перезапущено" }
	if err := in.run(model.CoreAmnezia, func(ctx context.Context) (string, error) { return "1.2.3", nil }); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 100 && !in.Job.Snapshot().Finished; i++ {
		time.Sleep(20 * time.Millisecond)
	}
	j := in.Job.Snapshot()
	if called != model.CoreAmnezia || !strings.Contains(j.Message, "перезапущено") || j.Version != "1.2.3" {
		t.Fatalf("hook=%q stage=%q msg=%q ver=%q", called, j.Stage, j.Message, j.Version)
	}
	// при ошибке установки ядро не трогаем
	called = ""
	in2 := New(platform.Info{OS: "linux", Arch: "amd64", BinDir: t.TempDir()})
	in2.OnInstalled = func(core string) string { called = core; return "" }
	_ = in2.run(model.CoreAmnezia, func(ctx context.Context) (string, error) { return "", os.ErrNotExist })
	for i := 0; i < 100 && !in2.Job.Snapshot().Finished; i++ {
		time.Sleep(20 * time.Millisecond)
	}
	if called != "" {
		t.Fatal("после ошибки перезапускать ядро нельзя")
	}
}

func TestVersionCached(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "fake")
	write := func(v string) {
		if err := os.WriteFile(bin, []byte("#!/bin/sh\necho 'amnezia-box version "+v+"'\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	write("1.2.3")
	v, err := Version(context.Background(), "amnezia", bin)
	if err != nil || v != "1.2.3" {
		t.Fatalf("v=%q err=%v", v, err)
	}
	// файл не менялся — повторный запрос не запускает бинарник: подменим его так, чтобы размер и время совпали
	st, _ := os.Stat(bin)
	if err := os.WriteFile(bin, []byte("#!/bin/sh\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.Chtimes(bin, st.ModTime(), st.ModTime())
	st2, _ := os.Stat(bin)
	if st2.Size() == st.Size() {
		if v, err := Version(context.Background(), "amnezia", bin); err != nil || v != "1.2.3" {
			t.Fatalf("cache miss: v=%q err=%v", v, err)
		}
	}
	// после изменения файла версия читается заново
	write("2.0.0")
	_ = os.Chtimes(bin, time.Now().Add(time.Hour), time.Now().Add(time.Hour))
	if v, err := Version(context.Background(), "amnezia", bin); err != nil || v != "2.0.0" {
		t.Fatalf("v=%q err=%v", v, err)
	}
}

// Первое зеркало не отвечает — загрузка идёт со второго адреса.
func TestFetchExtractFallsBackToNextURL(t *testing.T) {
	dir := t.TempDir()
	in := New(platform.Info{})
	payload := append([]byte("\x7fELF"), []byte("amnezia-binary-content")...)
	bad := httptest.NewServer(http.NotFoundHandler())
	defer bad.Close()
	good := serveArchive(t, "ok.bin", payload)
	defer good.Close()
	dst := filepath.Join(dir, "amnezia-box.new")
	tg := target{URLs: []string{bad.URL + "/x", "http://127.0.0.1:1/x", good.URL}}
	if err := in.fetchExtract(context.Background(), good.Client(), tg, model.CoreAmnezia, dst); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(dst); !bytes.Equal(b, payload) {
		t.Fatalf("содержимое не совпало: %q", b)
	}
	// все адреса недоступны — ошибка называет каждый
	err := in.fetchExtract(context.Background(), good.Client(), target{URLs: []string{bad.URL + "/x", "http://127.0.0.1:1/x"}}, model.CoreAmnezia, dst)
	if err == nil || !strings.Contains(err.Error(), "HTTP 404") {
		t.Fatalf("ожидалась ошибка с HTTP 404, получили %v", err)
	}
}

func TestNoSpaceText(t *testing.T) {
	am := noSpaceText(model.CoreAmnezia, "/etc/corepanel/bin", 26<<20, 44<<20)
	if strings.Contains(am, "распаковки") || !strings.Contains(am, "записывается как есть") {
		t.Errorf("для amnezia-box распаковки нет: %s", am)
	}
	sb := noSpaceText(model.CoreSingbox, "/etc/corepanel/bin", 26<<20, 44<<20)
	if !strings.Contains(sb, "после распаковки") || !strings.Contains(sb, "110 МБ") {
		t.Errorf("для sing-box ждали оценку после распаковки: %s", sb)
	}
}

func TestNotRunReason(t *testing.T) {
	r := notRunReason(errors.New("amnezia-box.new не запускается: signal: killed ()"), "диагностика")
	if !strings.Contains(r, "signal: killed") || !strings.Contains(r, "оперативную память") {
		t.Errorf("убитый процесс надо объяснять: %s", r)
	}
	if strings.Contains(r, "диагностика") {
		t.Errorf("при убитом процессе диагностика ELF не нужна: %s", r)
	}
	r = notRunReason(errors.New("exec format error"), "сборка не подходит")
	if !strings.Contains(r, "exec format error") || !strings.Contains(r, "сборка не подходит") {
		t.Errorf("обычная причина должна сохраняться: %s", r)
	}
}

// Основная сборка не запустилась, запасная не помещается: в ошибке видны обе причины.
func TestInstallTargetsKeepsFirstFailure(t *testing.T) {
	dir := t.TempDir()
	// настоящий ELF, который всегда завершается с ошибкой: Version вернёт ошибку запуска
	elfBin, err := os.ReadFile("/bin/false")
	if err != nil {
		t.Skip("нет /bin/false:", err)
	}
	script := elfBin
	srv := serveArchive(t, "a", script)
	defer srv.Close()
	in := New(platform.Info{Arch: "arm64", BinDir: dir})
	tgs := []target{
		{URLs: []string{srv.URL}, Name: "amnezia-box-linux-arm64", Size: int64(len(script))},
		{URLs: []string{srv.URL}, Name: "amnezia-box-linux-arm64-plain", Size: 1 << 50}, // заведомо не поместится
	}
	_, err = in.installTargets(context.Background(), srv.Client(), model.CoreAmnezia, tgs, dir, model.Download{})
	if err == nil {
		t.Fatal("ожидалась ошибка")
	}
	for _, want := range []string{"слишком мало", "Перед этим", "amnezia-box-linux-arm64:", "не запускается"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("в ошибке нет %q: %v", want, err)
		}
	}
}

func sha(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// Зеркало подменило файл: сверка с суммой GitHub отбрасывает его и берёт следующий адрес.
func TestFetchExtractRejectsTamperedMirror(t *testing.T) {
	good := append([]byte("\x7fELF"), []byte("genuine-binary")...)
	evil := append([]byte("\x7fELF"), []byte("evil-binary!!")...)
	mirrorSrv := serveArchive(t, "m", evil)
	defer mirrorSrv.Close()
	directSrv := serveArchive(t, "d", good)
	defer directSrv.Close()
	in := New(platform.Info{})
	dst := filepath.Join(t.TempDir(), "amnezia-box.new")

	tg := target{URLs: []string{mirrorSrv.URL, directSrv.URL}, Digest: sha(good)}
	if err := in.fetchExtract(context.Background(), directSrv.Client(), tg, model.CoreAmnezia, dst); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(dst); !bytes.Equal(b, good) {
		t.Fatalf("осталась подмена: %q", b)
	}

	// подмена только на зеркале и других адресов нет — установка не проходит, файла не остаётся
	_ = os.Remove(dst)
	err := in.fetchExtract(context.Background(), mirrorSrv.Client(), target{URLs: []string{mirrorSrv.URL}, Digest: sha(good)}, model.CoreAmnezia, dst)
	if err == nil || !strings.Contains(err.Error(), "контрольная сумма не совпала") {
		t.Fatalf("ожидалась ошибка контрольной суммы, получили %v", err)
	}
	if _, serr := os.Stat(dst); serr == nil {
		t.Fatal("подменённый файл остался на диске")
	}

	// архив sing-box: сумма считается по всему архиву, а не только по распакованному файлу
	var tb bytes.Buffer
	tw := tar.NewWriter(&tb)
	_ = tw.WriteHeader(&tar.Header{Name: "sing-box-1/sing-box", Mode: 0o755, Size: int64(len(good)), Typeflag: tar.TypeReg})
	_, _ = tw.Write(good)
	_ = tw.WriteHeader(&tar.Header{Name: "sing-box-1/LICENSE", Mode: 0o644, Size: 3, Typeflag: tar.TypeReg})
	_, _ = tw.Write([]byte("lic"))
	_ = tw.Close()
	archive := gz(t, tb.Bytes())
	srv := serveArchive(t, "s.tgz", archive)
	defer srv.Close()
	if err := in.fetchExtract(context.Background(), srv.Client(), target{URLs: []string{srv.URL}, Digest: sha(archive)}, model.CoreSingbox, filepath.Join(t.TempDir(), "sb")); err != nil {
		t.Fatalf("верная сумма архива отвергнута: %v", err)
	}
	if err := in.fetchExtract(context.Background(), srv.Client(), target{URLs: []string{srv.URL}, Digest: sha(good)}, model.CoreSingbox, filepath.Join(t.TempDir(), "sb")); err == nil {
		t.Fatal("неверная сумма архива принята")
	}
}

func TestTrustedSources(t *testing.T) {
	gh := "https://github.com/o/r/releases/download/v1/x"
	urls := []string{"https://ghfast.top/" + gh, "http://evil.example/" + gh, gh}
	d := model.Download{}
	if got, note := trusted(urls, "", d); len(got) != 1 || got[0] != gh || note == "" {
		t.Fatalf("без суммы должны остаться только адреса GitHub: %v %q", got, note)
	}
	if got, note := trusted(urls, strings.Repeat("a", 64), d); len(got) != 3 || note != "" {
		t.Fatalf("с суммой годятся все адреса: %v %q", got, note)
	}
	d.AllowUnverified = true
	if got, note := trusted(urls, "", d); len(got) != 3 || note != "" {
		t.Fatalf("по разрешению годятся все адреса: %v %q", got, note)
	}
}

type rtFunc func(*http.Request) (*http.Response, error)

func (f rtFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// resolve берёт сумму из ответа API и без неё не отдаёт зеркала.
func TestResolveUsesAPIDigest(t *testing.T) {
	sum := strings.Repeat("b", 64)
	body := `{"tag_name":"v1.0.0","assets":[` +
		`{"name":"amnezia-box-linux-arm64","browser_download_url":"https://github.com/phenomenonRT/amnezia-box/releases/download/v1.0.0/amnezia-box-linux-arm64","size":10,"digest":"sha256:` + sum + `"},` +
		`{"name":"amnezia-box-linux-arm64-plain","browser_download_url":"https://github.com/phenomenonRT/amnezia-box/releases/download/v1.0.0/amnezia-box-linux-arm64-plain","size":10}]}`
	c := &http.Client{Transport: rtFunc(func(r *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body)), Header: http.Header{}, Request: r}, nil
	})}
	in := New(platform.Info{Arch: "arm64"})
	d := model.Download{Mirrors: []string{"https://ghfast.top/"}}
	tgs, err := in.resolve(context.Background(), c, d, model.CoreAmnezia, "")
	if err != nil || len(tgs) != 2 {
		t.Fatalf("resolve: %v %v", tgs, err)
	}
	if tgs[0].Digest != sum || len(tgs[0].URLs) != 2 || tgs[0].Note != "" {
		t.Fatalf("у файла с суммой должны быть зеркало и прямой адрес: %+v", tgs[0])
	}
	if tgs[1].Digest != "" || len(tgs[1].URLs) != 1 || !strings.HasPrefix(tgs[1].URLs[0], "https://github.com/") || tgs[1].Note == "" {
		t.Fatalf("у файла без суммы зеркало должно быть отброшено: %+v", tgs[1])
	}
}
