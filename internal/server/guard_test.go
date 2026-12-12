package server

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"corepanel/internal/installer"
	"corepanel/internal/platform"
	"corepanel/internal/store"
	"corepanel/internal/supervisor"
	"corepanel/internal/sysauth"
)

func testGuard() (*guard, *time.Time) {
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	g := newGuard()
	g.now = func() time.Time { return now }
	return g, &now
}

func TestGuardLocksAfterFreeAttempts(t *testing.T) {
	g, now := testGuard()
	for i := 0; i < guardFree; i++ {
		if _, ok := g.begin("192.168.1.5"); !ok {
			t.Fatalf("попытка %d должна пройти", i+1)
		}
	}
	wait, ok := g.begin("192.168.1.5")
	if ok || wait <= 0 {
		t.Fatalf("после %d попыток нужна блокировка, ok=%v wait=%v", guardFree, ok, wait)
	}
	if _, ok := g.begin("192.168.1.6"); !ok {
		t.Fatal("другой адрес блокироваться не должен")
	}
	*now = now.Add(wait + time.Second)
	if _, ok := g.begin("192.168.1.5"); !ok {
		t.Fatal("после ожидания попытка должна пройти")
	}
	if wait2, ok := g.begin("192.168.1.5"); ok || wait2 <= wait {
		t.Fatalf("повторная блокировка должна быть длиннее: %v -> %v", wait, wait2)
	}
}

// Параллельный перебор не должен получить больше guardFree попыток: счёт идёт до проверки пароля.
func TestGuardParallelBurst(t *testing.T) {
	g := newGuard()
	var wg sync.WaitGroup
	var mu sync.Mutex
	allowed := 0
	for i := 0; i < 200; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, ok := g.begin("10.0.0.9"); ok {
				mu.Lock()
				allowed++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if allowed != guardFree {
		t.Fatalf("из 200 параллельных попыток прошло %d, ожидалось %d", allowed, guardFree)
	}
}

func TestGuardSuccessAndRefund(t *testing.T) {
	g, _ := testGuard()
	for i := 0; i < guardFree-1; i++ {
		g.begin("10.0.0.1")
	}
	g.begin("10.0.0.1") // пятая попытка — верный пароль
	g.success("10.0.0.1")
	for i := 0; i < guardFree; i++ {
		if _, ok := g.begin("10.0.0.1"); !ok {
			t.Fatal("после успешного входа счёт должен обнулиться")
		}
	}
	for i := 0; i < 20; i++ { // не-попытки (shadow не читается) не накапливаются
		if _, ok := g.begin("10.0.0.2"); !ok {
			t.Fatal("возвращённые попытки не должны блокировать")
		}
		g.refund("10.0.0.2")
	}
}

func TestGuardGlobalLimit(t *testing.T) {
	g, now := testGuard()
	passed := 0
	for i := 0; i < guardGlobalMax+20; i++ {
		if _, ok := g.begin(fmt.Sprintf("10.1.%d.%d", i/200, i%200)); ok {
			passed++
		}
	}
	if passed != guardGlobalMax {
		t.Fatalf("с разных адресов за минуту прошло %d, ожидалось %d", passed, guardGlobalMax)
	}
	*now = now.Add(61 * time.Second)
	if _, ok := g.begin("10.9.9.9"); !ok {
		t.Fatal("через минуту лимит должен сниматься")
	}
}

func TestGuardKeyIPv6AndPurge(t *testing.T) {
	if guardKey("2001:db8:1:2::1") != guardKey("2001:db8:1:2:ffff::9") {
		t.Fatal("адреса одной /64 должны давать один ключ")
	}
	if guardKey("2001:db8:1:3::1") == guardKey("2001:db8:1:2::1") {
		t.Fatal("разные /64 — разные ключи")
	}
	if guardKey("::ffff:192.168.1.5") != "192.168.1.5" {
		t.Fatalf("IPv4-в-IPv6: %q", guardKey("::ffff:192.168.1.5"))
	}
	g, now := testGuard()
	for i := 0; i < 300; i++ {
		g.ips[fmt.Sprintf("old%d", i)] = &failure{n: 1, last: *now}
	}
	*now = now.Add(2 * guardIdle)
	g.begin("10.0.0.1")
	if len(g.ips) > 2 {
		t.Fatalf("устаревшие записи должны удаляться, осталось %d", len(g.ips))
	}
}

func TestHostAllowed(t *testing.T) {
	for h, want := range map[string]bool{
		"192.168.1.1": true, "192.168.1.1:8088": true, "[::1]:8088": true, "[fe80::1%25br0]:80": true, "::1": true,
		"localhost": true, "localhost:8088": true, "router": true, "keenetic.lan": true, "OpenWrt.LAN:80": true, "box.home.arpa": true,
		"router.local.": true, "8.8.8.8": true,
		"evil.example.com": false, "evil.example.com:8088": false, "192.168.1.1.evil.com": false, "lan.evil.com": false, "": false,
		"attacker.net:80": false,
	} {
		if got := hostAllowed(h); got != want {
			t.Errorf("hostAllowed(%q) = %v, ожидалось %v", h, got, want)
		}
	}
}

func TestOpenPanelRejectsForeignHost(t *testing.T) {
	ts, _ := newTest(t)
	get := func(host string) int {
		req, _ := http.NewRequest("GET", ts.URL+"/api/session", nil)
		req.Host = host
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	if c := get(""); c != 200 { // Host берётся из URL: 127.0.0.1:порт
		t.Fatalf("обращение по IP: %d", c)
	}
	if c := get("router.lan"); c != 200 {
		t.Fatalf("локальное имя: %d", c)
	}
	if c := get("rebind.attacker.example"); c != 403 {
		t.Fatalf("чужой домен при выключенном входе должен отклоняться: %d", c)
	}
	// Тело ответа объясняет, что делать.
	req, _ := http.NewRequest("GET", ts.URL+"/", nil)
	req.Host = "rebind.attacker.example"
	resp, _ := http.DefaultClient.Do(req)
	b := make([]byte, 512)
	n, _ := resp.Body.Read(b)
	resp.Body.Close()
	if resp.StatusCode != 403 || !strings.Contains(string(b[:n]), "IP-адресу") {
		t.Fatalf("страница тоже должна закрываться с пояснением: %d %s", resp.StatusCode, b[:n])
	}
}

func TestForeignHostAllowedWhenLoginEnabled(t *testing.T) {
	shadowWithTest(t)
	ts, _ := newTest(t)
	jar, _ := cookiejarNew()
	c := &http.Client{Jar: jar}
	if r, _ := do(t, c, "POST", ts.URL+"/api/auth", `{"enabled":true,"password":"test"}`); r.StatusCode != 200 {
		t.Fatalf("включение входа: %d", r.StatusCode)
	}
	// Со входом по паролю панель можно открывать и по своему домену (DDNS, обратный прокси).
	req, _ := http.NewRequest("GET", ts.URL+"/api/session", nil)
	req.Host = "router.example.org"
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("при включённом входе домен допустим: %d", resp.StatusCode)
	}
}

func TestPasswordGuessingIsThrottled(t *testing.T) {
	shadowWithTest(t)
	ts, _ := newTest(t)
	c := &http.Client{}
	// Включение входа с неверным паролем — тот же ограничитель, что и у /api/login.
	codes := map[int]int{}
	var wg sync.WaitGroup
	var mu sync.Mutex
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			r, _ := do(t, c, "POST", ts.URL+"/api/auth", fmt.Sprintf(`{"enabled":true,"password":"bad%d"}`, i))
			mu.Lock()
			codes[r.StatusCode]++
			mu.Unlock()
		}(i)
	}
	wg.Wait()
	if codes[400] != guardFree || codes[429] != 12-guardFree {
		t.Fatalf("ожидалось %d×400 и %d×429, получили %v", guardFree, 12-guardFree, codes)
	}
	// Блокировка общая для входа и включения входа, верный пароль в это время тоже не принимается.
	if r, _ := do(t, c, "POST", ts.URL+"/api/login", `{"username":"root","password":"test"}`); r.StatusCode != 429 {
		t.Fatalf("после блокировки вход должен отвечать 429: %d", r.StatusCode)
	}
	r, _ := do(t, c, "POST", ts.URL+"/api/auth", `{"enabled":true,"password":"test"}`)
	if r.StatusCode != 429 || r.Header.Get("Retry-After") == "" {
		t.Fatalf("429 с Retry-After: %d %q", r.StatusCode, r.Header.Get("Retry-After"))
	}
}

func setShadow(t *testing.T, line string) {
	t.Helper()
	f := t.TempDir() + "/shadow"
	old := sysauth.ShadowFiles
	sysauth.ShadowFiles = []string{f}
	t.Cleanup(func() { sysauth.ShadowFiles = old })
	if err := os.WriteFile(f, []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}
}

const (
	shadowBlank  = "root::19000:0:99999:7:::\n"
	shadowLocked = "root:*:19000:0:99999:7:::\n"
	shadowSet    = "root:$1$abcdefgh$irWbblnpmw.5z7wgBnprh0:19000:0:99999:7:::\n"
)

// post шлёт запрос напрямую обработчику, чтобы задать адрес клиента и Host.
func post(t *testing.T, h http.Handler, remote, host, path, body string) (int, string, []*http.Cookie) {
	t.Helper()
	req := httptest.NewRequest("POST", path, strings.NewReader(body))
	req.RemoteAddr, req.Host = remote, host
	req.Header.Set("X-Requested-With", "corepanel")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	return w.Code, w.Body.String(), w.Result().Cookies()
}

func newTestHandler(t *testing.T) http.Handler {
	t.Helper()
	dir := t.TempDir()
	info := platform.Info{OS: "linux", DataDir: dir, BinDir: dir + "/bin"}
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	st.Panel(":0")
	inst := installer.New(info)
	return New("test", info, st, supervisor.New(info, inst, st.Get), inst).Handler()
}

// У root в системе нет пароля: как и на самом роутере, подходит пустое поле, но только из локальной сети
// и только по IP-адресу или локальному имени. Любой непустой ввод и чужой адрес отклоняются.
func TestBlankRootPasswordLogin(t *testing.T) {
	setShadow(t, shadowBlank)
	h := newTestHandler(t)
	const lan, wan = "192.168.1.20:5555", "8.8.8.8:5555"

	if code, body, _ := post(t, h, lan, "192.168.1.1:8088", "/api/auth", `{"enabled":true,"password":"x"}`); code != 400 || !strings.Contains(body, "оставьте поле пароля пустым") {
		t.Fatalf("непустой пароль при пустом в системе: %d %s", code, body)
	}
	if code, body, _ := post(t, h, wan, "192.168.1.1", "/api/auth", `{"enabled":true,"password":""}`); code != 403 {
		t.Fatalf("включение входа с чужого адреса: %d %s", code, body)
	}
	if code, body, _ := post(t, h, lan, "rebind.attacker.example", "/api/auth", `{"enabled":true,"password":""}`); code != 403 {
		t.Fatalf("включение входа по чужому домену: %d %s", code, body)
	}
	if code, body, _ := post(t, h, lan, "192.168.1.1:8088", "/api/auth", `{"enabled":true,"password":""}`); code != 200 {
		t.Fatalf("включение входа с пустым полем должно работать: %d %s", code, body)
	}

	// Дальше вход включён и проверяется пустым полем.
	if code, body, ck := post(t, h, lan, "192.168.1.1", "/api/login", `{"username":"root","password":"x"}`); code != 401 || len(ck) != 0 || !strings.Contains(body, "оставьте поле пароля пустым") {
		t.Fatalf("непустой пароль: %d %s", code, body)
	}
	for name, c := range map[string][2]string{"чужой адрес": {wan, "192.168.1.1"}, "чужой домен": {lan, "rebind.attacker.example"}} {
		if code, _, ck := post(t, h, c[0], c[1], "/api/login", `{"username":"root","password":""}`); code != 403 || len(ck) != 0 {
			t.Fatalf("%s: код %d, cookie %d", name, code, len(ck))
		}
	}
	if code, _, ck := post(t, h, lan, "192.168.1.1", "/api/login", `{"username":"root","password":""}`); code != 200 || len(ck) != 1 {
		t.Fatalf("вход с пустым полем из локальной сети: %d, cookie %d", code, len(ck))
	}
	if code, _, ck := post(t, h, lan, "router", "/api/login", `{"password":""}`); code != 200 || len(ck) != 1 {
		t.Fatalf("вход по локальному имени без имени пользователя: %d, cookie %d", code, len(ck))
	}

	// Страница входа узнаёт о пустом пароле только из локальной сети.
	get := func(remote, host string) string {
		req := httptest.NewRequest("GET", "/api/session", nil)
		req.RemoteAddr, req.Host = remote, host
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		return w.Body.String()
	}
	if b := get(lan, "192.168.1.1"); !strings.Contains(b, `"no_password":true`) {
		t.Fatalf("session из локальной сети: %s", b)
	}
	if b := get(wan, "192.168.1.1"); !strings.Contains(b, `"no_password":false`) {
		t.Fatalf("session снаружи не должна выдавать, что пароля нет: %s", b)
	}
}

// Закрытая запись (`*`, `!`) — это не «пароля нет»: вход по пустому полю невозможен ни при каких условиях.
func TestLockedRootNeverLogsIn(t *testing.T) {
	setShadow(t, shadowLocked)
	ts, _ := newTest(t)
	c := &http.Client{}
	for i := 0; i < 2*guardFree; i++ { // это не угадывание, ограничитель срабатывать не должен
		for _, body := range []string{`{"username":"root","password":""}`, `{"password":""}`, `{"username":"root","password":"x"}`} {
			r, msg := do(t, c, "POST", ts.URL+"/api/login", body)
			if r.StatusCode != 400 || !strings.Contains(msg, "passwd") || len(r.Cookies()) != 0 {
				t.Fatalf("закрытая запись (%s): %d %s", body, r.StatusCode, msg)
			}
		}
	}
	if r, msg := do(t, c, "POST", ts.URL+"/api/auth", `{"enabled":true,"password":""}`); r.StatusCode != 400 || !strings.Contains(msg, "passwd") {
		t.Fatalf("включение входа при закрытой записи: %d %s", r.StatusCode, msg)
	}
	if _, msg := do(t, c, "GET", ts.URL+"/api/session", ""); !strings.Contains(msg, `"auth_enabled":false`) {
		t.Fatalf("вход не должен включиться: %s", msg)
	}
}

// Пароль в системе есть: пустое поле — просто неверный пароль.
func TestEmptyFieldWhenPasswordIsSet(t *testing.T) {
	setShadow(t, shadowSet)
	h := newTestHandler(t)
	if code, body, ck := post(t, h, "192.168.1.20:1", "192.168.1.1", "/api/login", `{"username":"root","password":""}`); code != 401 || len(ck) != 0 || !strings.Contains(body, "неверный пароль") {
		t.Fatalf("пустое поле при заданном пароле: %d %s", code, body)
	}
	if code, _, _ := post(t, h, "192.168.1.20:1", "192.168.1.1", "/api/auth", `{"enabled":true,"password":""}`); code != 400 {
		t.Fatalf("включение входа с пустым полем при заданном пароле: %d", code)
	}
}
