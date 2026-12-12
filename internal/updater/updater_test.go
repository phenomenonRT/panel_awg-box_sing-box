package updater

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"corepanel/internal/model"
	"corepanel/internal/platform"
)

func TestNewer(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want bool
	}{
		{"v0.1.25", "0.1.24", true}, {"0.1.24", "0.1.24", false}, {"0.1.9", "0.1.10", false},
		{"0.2.0", "0.1.99", true}, {"1.0", "0.9.9", true}, {"0.1.25", "dev", false}, {"x", "0.1.0", false},
		{"0.1.82-dev.3", "0.1.82-dev.2", true}, {"0.1.82-dev.2", "0.1.82-dev.10", false}, {"0.1.83-dev.1", "0.1.82-dev.9", true},
		{"0.1.82", "0.1.82-dev.9", true}, {"0.1.82-dev.9", "0.1.82", false}, {"v0.1.82-dev.1", "0.1.81", true},
	} {
		if got := Newer(c.a, c.b); got != c.want {
			t.Errorf("Newer(%q,%q)=%v, want %v", c.a, c.b, got, c.want)
		}
	}
}

func TestParseSums(t *testing.T) {
	body := "AABB  corepanel-linux-amd64\nccdd *corepanel-linux-arm64\n"
	if parseSums(body, "corepanel-linux-amd64") != "aabb" || parseSums(body, "corepanel-linux-arm64") != "ccdd" || parseSums(body, "x") != "" {
		t.Fatal("разбор SHA256SUMS")
	}
}

func fakeRelease(t *testing.T, tag, script string, badSum bool) *httptest.Server {
	t.Helper()
	return fakeReleases(t, script, badSum, relSpec{tag, ChannelOf(tag) == ChannelDev})
}

type relSpec struct {
	tag string
	pre bool
}

// fakeReleases отдаёт список релизов (новые сверху); у каждого есть бинарник и сумма.
func fakeReleases(t *testing.T, script string, badSum bool, rels ...relSpec) *httptest.Server {
	t.Helper()
	sum := sha256.Sum256([]byte(script))
	hexsum := hex.EncodeToString(sum[:])
	if badSum {
		hexsum = strings.Repeat("0", 64)
	}
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/latest":
			var items []string
			for _, r := range rels {
				items = append(items, fmt.Sprintf(`{"tag_name":%q,"prerelease":%v,"html_url":"https://example.test/r","assets":[{"name":"corepanel-linux-amd64","browser_download_url":%q},{"name":"SHA256SUMS.txt","browser_download_url":%q}]}`,
					r.tag, r.pre, srv.URL+"/bin", srv.URL+"/sums"))
			}
			fmt.Fprint(w, "["+strings.Join(items, ",")+"]")
		case "/bin":
			fmt.Fprint(w, script)
		case "/sums":
			fmt.Fprintf(w, "%s  corepanel-linux-amd64\n", hexsum)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func newUpd(t *testing.T, srvURL, cur string) (*Updater, string, *int) {
	t.Helper()
	old := releasesURL
	releasesURL = srvURL + "/latest"
	t.Cleanup(func() { releasesURL = old })
	dir := t.TempDir()
	exe := filepath.Join(dir, "corepanel")
	os.WriteFile(exe, []byte("#!/bin/sh\necho "+cur+"\n"), 0o755)
	restarts := 0
	u := New(cur, platform.Info{OS: platform.OpenWrt, Arch: "amd64"}, func() *model.Settings { return model.Default() }, func() error { restarts++; return nil })
	u.ExePath = func() (string, error) { return exe, nil }
	return u, exe, &restarts
}

func wait(t *testing.T, u *Updater) State {
	t.Helper()
	for i := 0; i < 100; i++ {
		if s := u.State(); s.Job.Finished {
			return s
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("обновление не завершилось")
	return State{}
}

func TestCheckAndApply(t *testing.T) {
	srv := fakeRelease(t, "v0.2.0", "#!/bin/sh\necho 0.2.0\n", false)
	u, exe, restarts := newUpd(t, srv.URL, "0.1.0")
	info := u.Check(t.Context())
	if !info.Available || !info.CanApply || info.Latest != "0.2.0" {
		t.Fatalf("проверка: %+v", info)
	}
	if err := u.Apply(); err != nil {
		t.Fatal(err)
	}
	s := wait(t, u)
	if s.Job.Error != "" {
		t.Fatal(s.Job.Error)
	}
	b, _ := os.ReadFile(exe)
	if !strings.Contains(string(b), "0.2.0") || *restarts != 1 {
		t.Fatalf("файл не заменён или не было перезапуска: %q restarts=%d", b, *restarts)
	}
}

func TestApplyRejectsBadChecksum(t *testing.T) {
	srv := fakeRelease(t, "v0.2.0", "#!/bin/sh\necho 0.2.0\n", true)
	u, exe, restarts := newUpd(t, srv.URL, "0.1.0")
	u.Check(t.Context())
	u.Apply()
	s := wait(t, u)
	if !strings.Contains(s.Job.Error, "контрольная сумма") {
		t.Fatalf("ожидался отказ по сумме: %q", s.Job.Error)
	}
	b, _ := os.ReadFile(exe)
	if strings.Contains(string(b), "0.2.0") || *restarts != 0 {
		t.Fatal("файл не должен меняться")
	}
	if _, err := os.Stat(exe + ".new"); err == nil {
		t.Fatal("временный файл должен удаляться")
	}
}

func TestNoUpdateWhenSame(t *testing.T) {
	srv := fakeRelease(t, "v0.1.0", "x", false)
	u, _, _ := newUpd(t, srv.URL, "0.1.0")
	if info := u.Check(t.Context()); info.Available {
		t.Fatalf("та же версия: %+v", info)
	}
	if err := u.Apply(); err == nil {
		t.Fatal("Apply без обновления должен отказывать")
	}
}

// Обычная панель не видит предварительных релизов, dev-панель — обычных.
func TestChannels(t *testing.T) {
	script := "#!/bin/sh\necho 0.1.83\n"
	srv := fakeReleases(t, script, false, relSpec{"v0.1.83-dev.2", true}, relSpec{"v0.1.82", false}, relSpec{"v0.1.82-dev.1", true})

	u, _, _ := newUpd(t, srv.URL, "0.1.81")
	info := u.Check(t.Context())
	if info.Channel != ChannelRelease || info.Latest != "0.1.82" || !info.Available {
		t.Fatalf("обычная сборка должна видеть только 0.1.82: %+v", info)
	}

	d, _, _ := newUpd(t, srv.URL, "0.1.81-dev.1")
	info = d.Check(t.Context())
	if info.Channel != ChannelDev || info.Latest != "0.1.83-dev.2" || !info.Available {
		t.Fatalf("dev-сборка должна видеть только 0.1.83-dev.2: %+v", info)
	}

	// у dev нет обновления, если новых предварительных нет, даже когда есть более новый обычный релиз
	only := fakeReleases(t, script, false, relSpec{"v0.2.0", false})
	d2, _, _ := newUpd(t, only.URL, "0.1.81-dev.1")
	if info := d2.Check(t.Context()); info.Available || info.Reason == "" {
		t.Fatalf("dev не должен получать обычный релиз: %+v", info)
	}
	// и наоборот
	pre := fakeReleases(t, script, false, relSpec{"v0.2.0-dev.1", true})
	u2, _, _ := newUpd(t, pre.URL, "0.1.81")
	if info := u2.Check(t.Context()); info.Available || info.Reason == "" {
		t.Fatalf("обычная сборка не должна получать dev: %+v", info)
	}
	if err := u2.Apply(); err == nil {
		t.Fatal("Apply без доступного обновления должен отказывать")
	}
}

// digestRelease — релиз, где сумма приходит в самом ответе API (поле digest), без SHA256SUMS.txt.
func digestRelease(t *testing.T, tag, served, signed string, withSums bool) *httptest.Server {
	t.Helper()
	sum := sha256.Sum256([]byte(signed))
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/latest":
			sums := ""
			if withSums {
				sums = fmt.Sprintf(`,{"name":"SHA256SUMS.txt","browser_download_url":%q}`, srv.URL+"/sums")
			}
			fmt.Fprintf(w, `[{"tag_name":%q,"prerelease":false,"html_url":"https://example.test/r","assets":[{"name":"corepanel-linux-amd64","browser_download_url":%q,"digest":"sha256:%s"}%s]}]`,
				tag, srv.URL+"/bin", hex.EncodeToString(sum[:]), sums)
		case "/bin":
			fmt.Fprint(w, served)
		case "/sums":
			t.Error("при наличии суммы от API SHA256SUMS.txt качать не нужно")
			http.NotFound(w, r)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestApplyUsesAPIDigest(t *testing.T) {
	script := "#!/bin/sh\necho 0.3.0\n"
	srv := digestRelease(t, "v0.3.0", script, script, false) // SHA256SUMS.txt в релизе нет совсем
	u, exe, restarts := newUpd(t, srv.URL, "0.1.0")
	info := u.Check(t.Context())
	if !info.CanApply || !info.Available {
		t.Fatalf("с суммой от API обновление должно быть доступно: %+v", info)
	}
	if err := u.Apply(); err != nil {
		t.Fatal(err)
	}
	if s := wait(t, u); s.Job.Error != "" {
		t.Fatal(s.Job.Error)
	}
	if b, _ := os.ReadFile(exe); !strings.Contains(string(b), "0.3.0") || *restarts != 1 {
		t.Fatalf("файл не заменён: %q restarts=%d", b, *restarts)
	}
}

// Файл не совпал с суммой от GitHub — это подмена: панель не заменяется, временный файл не остаётся.
func TestApplyRejectsDigestMismatch(t *testing.T) {
	srv := digestRelease(t, "v0.3.0", "#!/bin/sh\necho evil\n", "#!/bin/sh\necho 0.3.0\n", true)
	u, exe, restarts := newUpd(t, srv.URL, "0.1.0")
	if info := u.Check(t.Context()); !info.CanApply {
		t.Fatalf("%+v", info)
	}
	if err := u.Apply(); err != nil {
		t.Fatal(err)
	}
	s := wait(t, u)
	if !strings.Contains(s.Job.Error, "контрольная сумма не совпала") {
		t.Fatalf("ожидалась ошибка контрольной суммы, получили %q", s.Job.Error)
	}
	if b, _ := os.ReadFile(exe); strings.Contains(string(b), "evil") || *restarts != 0 {
		t.Fatalf("панель заменена подменой: %q restarts=%d", b, *restarts)
	}
	if _, err := os.Stat(exe + ".new"); err == nil {
		t.Fatal("подменённый файл остался на диске")
	}
}
