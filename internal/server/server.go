// Package server — HTTP API и раздача веб-интерфейса.
package server

import (
	"context"
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"corepanel/internal/dlnet"
	"corepanel/internal/dnstest"
	"corepanel/internal/firewall"
	"corepanel/internal/importer"
	"corepanel/internal/installer"
	"corepanel/internal/kmods"
	"corepanel/internal/mirror"
	"corepanel/internal/model"
	"corepanel/internal/platform"
	"corepanel/internal/store"
	"corepanel/internal/subs"
	"corepanel/internal/supervisor"
	"corepanel/internal/sysauth"
	"corepanel/internal/updater"
	"corepanel/web"
)

const cookieName = "cp_session"

type Server struct {
	Version string
	Info    platform.Info
	St      *store.Store
	Sup     *supervisor.Supervisor
	Inst    *installer.Installer
	Kmods   *kmods.Manager
	Updater *updater.Updater
	Subs    *subs.Manager // подписки в ОЗУ; nil — режим не используется (тесты)

	restarting atomic.Bool // перезапуск панели уже запрошен

	key   []byte // ключ подписи сессий (хранится на диске — вход переживает перезапуск панели)
	guard *guard // ограничитель подбора пароля root (вход и включение входа)
}

func New(version string, info platform.Info, st *store.Store, sup *supervisor.Supervisor, inst *installer.Installer) *Server {
	if info.OS == platform.OpenWrt {
		sup.SetInterfaceRestarter(func(ctx context.Context, iface string) error {
			_, err := restartNetifdInterface(ctx, iface)
			return err
		})
	}
	// После установки или обновления работающее ядро перезапускаем: иначе процесс остаётся на старой версии,
	// а заменённый файл держит место на диске до перезапуска.
	inst.OnInstalled = func(core string) string {
		cur := sup.Status()
		if cur.Core != core || (cur.State != "running" && cur.State != "starting" && cur.State != "waiting") {
			return ""
		}
		if err := sup.Restart(st.Get()); err != nil {
			return ". Ядро перезапустить не удалось: " + err.Error() + " — перезапустите его вручную"
		}
		return ". Ядро перезапущено"
	}
	return &Server{Version: version, Info: info, St: st, Sup: sup, Inst: inst, Kmods: kmods.New(info),
		Updater: updater.New(version, info, st.Get, nil),
		key:     loadKey(st.Dir()), guard: newGuard()}
}

func loadKey(dir string) []byte {
	path := filepath.Join(dir, "session.key")
	if b, err := os.ReadFile(path); err == nil && len(b) >= 32 {
		return b
	}
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	_ = os.WriteFile(path, b, 0o600)
	return b
}

const sessionTTL = 30 * 24 * time.Hour

// makeToken подписывает срок действия; подпись привязана к хешу пароля,
// поэтому смена пароля завершает все сессии.
func (s *Server) makeToken() string {
	exp := strconv.FormatInt(time.Now().Add(sessionTTL).Unix(), 10)
	return exp + "." + s.sign(exp)
}

func (s *Server) sign(exp string) string {
	m := hmac.New(sha256.New, append(append([]byte{}, s.key...), s.St.PanelInfo().Epoch...))
	m.Write([]byte(exp))
	return fmt.Sprintf("%x", m.Sum(nil))
}

func (s *Server) validToken(tok string) bool {
	exp, sig, found := strings.Cut(tok, ".")
	if !found || !hmac.Equal([]byte(sig), []byte(s.sign(exp))) {
		return false
	}
	e, err := strconv.ParseInt(exp, 10, 64)
	if err != nil {
		return false
	}
	// На роутерах без RTC время до синхронизации NTP неверно — срок не проверяем.
	if time.Now().Year() < 2024 {
		return true
	}
	return time.Now().Unix() < e
}

// Handler собирает маршруты.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	api := func(method, path string, h http.HandlerFunc, auth bool) {
		mux.HandleFunc(method+" /api/"+path, func(w http.ResponseWriter, r *http.Request) {
			if method != "GET" && r.Header.Get("X-Requested-With") != "corepanel" {
				fail(w, 403, "нет заголовка X-Requested-With")
				return
			}
			if auth && !s.authed(r) {
				fail(w, 401, "требуется вход")
				return
			}
			r.Body = http.MaxBytesReader(w, r.Body, 4<<20)
			h(w, r)
		})
	}
	api("GET", "session", s.session, false)
	api("POST", "login", s.login, false)
	api("POST", "logout", s.logout, false)
	api("POST", "auth", s.setAuth, true)
	api("POST", "panel", s.panel, true)
	api("POST", "panel/restart", s.panelRestart, true)
	api("GET", "system", s.system, true)
	api("GET", "settings", func(w http.ResponseWriter, r *http.Request) { ok(w, s.St.Get()) }, true)
	api("PUT", "settings", s.putSettings, true)
	api("POST", "validate", s.validate, true)
	api("POST", "render", s.render, true)
	api("POST", "rulesets/refresh", s.refreshRuleSets, true)
	api("GET", "status", func(w http.ResponseWriter, r *http.Request) { ok(w, s.Sup.Status()) }, true)
	api("POST", "service/start", s.svc("start"), true)
	api("POST", "service/stop", s.svc("stop"), true)
	api("POST", "service/restart", s.svc("restart"), true)
	api("POST", "core/install", s.coreInstall, true)
	api("POST", "core/remove", s.coreRemove, true)
	api("GET", "core/latest", s.coreLatest, true)
	api("GET", "core/job", func(w http.ResponseWriter, r *http.Request) { ok(w, s.Inst.Job.Snapshot()) }, true)
	api("POST", "import", s.importText, true)
	api("POST", "import/url", s.importURL, true)
	api("POST", "import/info", s.subInfo, true)
	api("GET", "subs/state", s.subsState, true)
	api("POST", "subs/refresh", s.subsRefresh, true)
	api("GET", "stats", s.statsReport, false) // вход или ключ только для чтения: проверяется внутри
	api("GET", "widget", s.widget, false)
	api("POST", "stats/reset", s.statsReset, true)
	api("POST", "stats/scan", s.statsScan, true)
	api("POST", "apikey", s.apiKey, true)
	api("POST", "keygen", s.keygen, true)
	api("GET", "interfaces", s.interfaces, true)
	api("POST", "interface/restart", s.restartInterface, true)
	api("GET", "iface-check", s.ifaceCheck, true)
	api("GET", "dns/system", s.dnsSystem, true)
	api("POST", "dns/test", s.dnsTest, true)
	api("POST", "mirrors/test", s.mirrorsTest, true)
	api("GET", "firewall/preview", s.fwPreview, true)
	api("GET", "notifications", func(w http.ResponseWriter, r *http.Request) { ok(w, map[string]any{"items": s.Sup.Alerts.List()}) }, true)
	api("POST", "notifications/clear", func(w http.ResponseWriter, r *http.Request) {
		s.Sup.Alerts.Clear()
		ok(w, map[string]any{"cleared": true})
	}, true)
	api("GET", "conn-errors", func(w http.ResponseWriter, r *http.Request) {
		items := s.Sup.ConnErrs.List()
		for i := range items {
			items[i].Domain, items[i].Client = s.Sup.DNS.LookupIP(items[i].IP)
			if items[i].Domain == "" || items[i].Client == "" {
				d, c := s.Sup.Hosts.Lookup(items[i].IP)
				if items[i].Domain == "" {
					items[i].Domain = d
				}
				if items[i].Client == "" {
					items[i].Client = c
				}
			}
		}
		ok(w, map[string]any{"items": items, "core": s.Sup.Status().State})
	}, true)
	api("GET", "logs", s.logs, true)
	api("GET", "logs/stream", s.logStream, true)
	api("GET", "dns/queries", s.dnsQueries, true)
	api("POST", "dns/queries/clear", s.dnsQueriesClear, true)
	api("GET", "update", func(w http.ResponseWriter, r *http.Request) { ok(w, s.Updater.State()) }, true)
	api("POST", "update/check", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
		defer cancel()
		info := s.Updater.Check(ctx)
		state := s.Updater.State()
		state.Info = info
		ok(w, state)
	}, true)
	api("POST", "update/channel", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Channel string `json:"channel"`
		}
		if !decode(w, r, &in) {
			return
		}
		if in.Channel != updater.ChannelRelease && in.Channel != updater.ChannelDev {
			fail(w, 400, "неизвестный канал обновлений")
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
		defer cancel()
		info := s.Updater.CheckChannel(ctx, in.Channel)
		state := s.Updater.State()
		state.Info = info
		ok(w, state)
	}, true)
	api("POST", "update/apply", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			TargetChannel string `json:"target_channel"`
			Latest        string `json:"latest"`
		}
		if !decode(w, r, &in) {
			return
		}
		if err := s.Updater.ApplyChecked(in.TargetChannel, in.Latest); err != nil {
			fail(w, 409, err.Error())
			return
		}
		ok(w, s.Updater.State())
	}, true)
	api("GET", "kmods", func(w http.ResponseWriter, r *http.Request) { ok(w, s.Kmods.Check()) }, true)
	api("POST", "kmods/remove", func(w http.ResponseWriter, r *http.Request) {
		if started, why := s.Kmods.Remove(); !started {
			fail(w, 409, why)
			return
		}
		ok(w, map[string]any{"started": true})
	}, true)
	api("POST", "kmods/install", func(w http.ResponseWriter, r *http.Request) {
		if started, why := s.Kmods.Install(); !started {
			fail(w, 409, why)
			return
		}
		ok(w, s.Kmods.Check())
	}, true)

	// Прокси к Clash API ядра (любой метод, поэтому вне api()).
	mux.HandleFunc("/api/clash/", func(w http.ResponseWriter, r *http.Request) {
		if !s.authed(r) {
			fail(w, 401, "требуется вход")
			return
		}
		if r.Method != "GET" && r.Header.Get("X-Requested-With") != "corepanel" {
			fail(w, 403, "нет заголовка X-Requested-With")
			return
		}
		s.clash(w, r)
	})

	mux.Handle("/", newStatic(web.FS()))
	return secure(s.localOnly(mux))
}

func secure(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'")
		if o := r.Header.Get("Origin"); o != "" && r.Method != "GET" {
			if u, err := url.Parse(o); err != nil || u.Host != r.Host {
				fail(w, 403, "чужой Origin")
				return
			}
		}
		h.ServeHTTP(w, r)
	})
}

// ---------- ответы ----------

func ok(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(v)
}

func fail(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

// dnsTest проверяет DNS-сервер тестовым запросом с самого роутера.
func (s *Server) dnsTest(w http.ResponseWriter, r *http.Request) {
	var in struct{ Addr, Bootstrap string }
	if !decode(w, r, &in) {
		return
	}
	if in.Bootstrap == "" {
		in.Bootstrap = s.St.Get().DNS.Bootstrap
	}
	ok(w, dnstest.Test(r.Context(), in.Addr, in.Bootstrap))
}

// mirrorsTest проверяет прямой доступ к GitHub и каждое переданное зеркало (список ещё может быть не сохранён).
func (s *Server) mirrorsTest(w http.ResponseWriter, r *http.Request) {
	var in struct{ Mirrors []string }
	if !decode(w, r, &in) {
		return
	}
	var list []string
	for _, m := range in.Mirrors {
		if mirror.Valid(m) {
			list = append(list, mirror.Normalize(m))
		}
	}
	if len(list) > 12 {
		list = list[:12]
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	ok(w, map[string]any{"results": mirror.Check(ctx, s.St.Get().Download, list), "popular": mirror.Popular})
}

func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	if err := json.NewDecoder(r.Body).Decode(v); err != nil {
		fail(w, 400, "неверный JSON: "+err.Error())
		return false
	}
	return true
}

// ---------- сессии ----------

func (s *Server) authed(r *http.Request) bool {
	if !s.St.PanelInfo().AuthEnabled {
		return true // вход выключен (доступ ограничен локальной сетью, см. localOnly)
	}
	c, err := r.Cookie(cookieName)
	return err == nil && s.validToken(c.Value)
}

func (s *Server) session(w http.ResponseWriter, r *http.Request) {
	p := s.St.PanelInfo()
	// «Пароля нет» сообщаем только тем, кому всё равно можно войти без него (локальная сеть, свой адрес).
	blank := isLocalAddr(clientIP(r)) && hostAllowed(r.Host) && sysauth.Blank("root")
	ok(w, map[string]any{"authenticated": s.authed(r), "auth_enabled": p.AuthEnabled, "user": "root", "no_password": blank})
}

func clientIP(r *http.Request) string {
	h, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return h
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	var in struct{ Username, Password string }
	if !decode(w, r, &in) {
		return
	}
	ip := clientIP(r)
	if !s.allowTry(w, ip) {
		return
	}
	good, blank := false, false
	if in.Username == "" || in.Username == "root" {
		var handled bool
		if good, blank, handled = s.checkRoot(w, r, ip, in.Password, "Не удаётся проверить пароль root: ", 400); handled {
			return
		}
	}
	if !good {
		time.Sleep(500 * time.Millisecond)
		if blank {
			fail(w, 401, "у root в системе нет пароля: оставьте поле пароля пустым")
			return
		}
		fail(w, 401, "неверный пароль root")
		return
	}
	s.guard.success(ip)
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: s.makeToken(), Path: "/", HttpOnly: true,
		SameSite: http.SameSiteStrictMode, MaxAge: int(sessionTTL.Seconds())})
	p := s.St.PanelInfo()
	ok(w, map[string]any{"authenticated": true, "auth_enabled": p.AuthEnabled, "user": "root"})
}

// checkRoot проверяет введённый пароль root. Если у root в системе пароля нет (как у только что поставленного
// OpenWrt), подходит пустое поле, как и при входе на сам роутер, но только из локальной сети и только когда
// панель открыта по IP или локальному имени: иначе страница в чужом домене с подменённым DNS входила бы за пользователя.
// handled=true — ответ уже отправлен (ошибка проверки или отказ).
func (s *Server) checkRoot(w http.ResponseWriter, r *http.Request, ip, pw, errPrefix string, errCode int) (good, blank, handled bool) {
	if sysauth.Blank("root") {
		if !isLocalAddr(ip) || !hostAllowed(r.Host) {
			s.guard.refund(ip)
			fail(w, 403, "у root в системе нет пароля, поэтому вход без пароля разрешён только из локальной сети и только по IP-адресу роутера; задайте пароль по SSH командой passwd")
			return false, true, true
		}
		return pw == "", true, false
	}
	good, err := sysauth.Verify("root", pw)
	if err != nil && !good {
		s.guard.refund(ip)
		fail(w, errCode, errPrefix+err.Error())
		return false, false, true
	}
	return good, false, false
}

// allowTry занимает попытку проверки пароля root; при превышении лимита отвечает 429.
func (s *Server) allowTry(w http.ResponseWriter, ip string) bool {
	wait, ok := s.guard.begin(ip)
	if !ok {
		w.Header().Set("Retry-After", strconv.Itoa(int(wait/time.Second)+1))
		fail(w, 429, "слишком много попыток, подождите немного")
	}
	return ok
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: "", Path: "/", MaxAge: -1})
	ok(w, map[string]bool{"ok": true})
}

// setAuth включает или выключает вход. Включить можно, только подтвердив пароль root:
// так нельзя случайно запереть себя с паролем, которого не существует.
func (s *Server) setAuth(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Enabled  bool
		Password string
	}
	if !decode(w, r, &in) {
		return
	}
	if in.Enabled {
		ip := clientIP(r)
		if !s.allowTry(w, ip) {
			return
		}
		okp, blank, handled := s.checkRoot(w, r, ip, in.Password, "Вход не включён: ", 400)
		if handled {
			return
		}
		if !okp {
			time.Sleep(500 * time.Millisecond)
			if blank {
				fail(w, 400, "у root в системе нет пароля: оставьте поле пароля пустым")
				return
			}
			fail(w, 400, "неверный пароль root")
			return
		}
		s.guard.success(ip)
	}
	if err := s.St.SetAuth(in.Enabled); err != nil {
		fail(w, 500, err.Error())
		return
	}
	if in.Enabled { // текущему браузеру выдаём новую сессию
		http.SetCookie(w, &http.Cookie{Name: cookieName, Value: s.makeToken(), Path: "/", HttpOnly: true,
			SameSite: http.SameSiteStrictMode, MaxAge: int(sessionTTL.Seconds())})
	}
	ok(w, map[string]any{"auth_enabled": in.Enabled})
}

// localOnly: пока вход выключен, панель отвечает только устройствам локальной сети
// (иначе открытая на WAN панель была бы доступна всему интернету без пароля).
func (s *Server) localOnly(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.St.PanelInfo().AuthEnabled {
			if !isLocalAddr(clientIP(r)) {
				fail(w, 403, "вход в панель выключен, поэтому она доступна только из локальной сети; включите вход по паролю root в разделе «Система»")
				return
			}
			// Защита от DNS-rebinding: чужая страница в браузере может заставить свой домен указывать
			// на роутер и управлять панелью без пароля. Её выдаёт имя в заголовке Host.
			if !hostAllowed(r.Host) {
				fail(w, 403, "пока вход по паролю выключен, панель открывается только по IP-адресу роутера или его локальному имени; откройте её по адресу вида http://192.168.1.1 или включите вход по паролю root в разделе «Система»")
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// hostAllowed: можно ли обращаться к панели без пароля по такому имени в Host. Подходят IP-адрес,
// localhost, короткое имя без точек (router) и локальные зоны; чужой домен — признак подмены DNS.
func hostAllowed(hostport string) bool {
	h := hostport
	if hh, _, err := net.SplitHostPort(hostport); err == nil {
		h = hh
	}
	h = strings.ToLower(strings.TrimSuffix(strings.Trim(h, "[]"), "."))
	if h == "" {
		return false
	}
	if _, err := netip.ParseAddr(strings.Split(h, "%")[0]); err == nil {
		return true
	}
	if !strings.Contains(h, ".") {
		return true
	}
	for _, z := range []string{".lan", ".local", ".localdomain", ".localhost", ".home.arpa", ".internal", ".intranet", ".home"} {
		if strings.HasSuffix(h, z) {
			return true
		}
	}
	return false
}

func isLocalAddr(ip string) bool {
	a, err := netip.ParseAddr(strings.Split(ip, "%")[0])
	if err != nil {
		return false
	}
	a = a.Unmap()
	return a.IsLoopback() || a.IsPrivate() || a.IsLinkLocalUnicast()
}

// bootID меняется при каждом запуске процесса: по нему интерфейс понимает, что панель перезапустилась.
var bootID = strconv.FormatInt(time.Now().UnixNano(), 36)

// restartDelay даёт ответу дойти до браузера до замены процесса.
var restartDelay = 500 * time.Millisecond

// panelRestart перезапускает саму панель. Работающее ядро не останавливается: новая панель подхватывает его.
func (s *Server) panelRestart(w http.ResponseWriter, _ *http.Request) {
	restart := s.Updater.Restart
	switch {
	case restart == nil || runtime.GOOS != "linux":
		fail(w, 400, "перезапуск панели на этой системе не поддерживается")
		return
	case s.Updater.State().Job.Running:
		fail(w, 409, "идёт обновление панели — дождитесь окончания")
		return
	case s.Inst.Job.Snapshot().Running:
		fail(w, 409, "идёт установка ядра — дождитесь окончания")
		return
	case !s.restarting.CompareAndSwap(false, true):
		fail(w, 409, "перезапуск уже выполняется")
		return
	}
	s.Sup.Logs.Add("[panel] перезапуск панели по запросу из интерфейса")
	ok(w, map[string]any{"boot": bootID})
	time.AfterFunc(restartDelay, func() {
		if err := restart(); err != nil {
			s.restarting.Store(false)
			s.Sup.Logs.Add("[panel] перезапустить панель не удалось: " + err.Error())
		}
	})
}

func (s *Server) panel(w http.ResponseWriter, r *http.Request) {
	var in struct{ Listen string }
	if !decode(w, r, &in) {
		return
	}
	if _, port, err := net.SplitHostPort(in.Listen); err != nil {
		fail(w, 400, "адрес в формате host:port, например 0.0.0.0:8088 или :8088")
		return
	} else if p, err := strconv.Atoi(port); err != nil || p < 1 || p > 65535 {
		fail(w, 400, "неверный порт")
		return
	}
	if err := s.St.SetListen(in.Listen); err != nil {
		fail(w, 500, err.Error())
		return
	}
	ok(w, map[string]any{"ok": true, "restart_required": true})
}

// ---------- система ----------

type coreInfo struct {
	Installed bool   `json:"installed"`
	Path      string `json:"path"`
	Version   string `json:"version"`
}

func (s *Server) system(w http.ResponseWriter, r *http.Request) {
	set := s.St.Get()
	cores := map[string]coreInfo{}
	for _, c := range []string{model.CoreAmnezia} {
		ci := coreInfo{}
		if p := s.Inst.Locate(c, set.Download); p != "" {
			ci.Installed, ci.Path = true, p
			if v, err := installer.Version(r.Context(), c, p); err == nil {
				ci.Version = v
			}
		}
		cores[c] = ci
	}
	binDir := s.Inst.BinDir(set.Download)
	installed := map[string]int{}
	for _, c := range []string{model.CoreAmnezia} {
		installed[c] = s.Inst.InstalledMB(c, set.Download)
	}
	ok(w, map[string]any{"panel_version": s.Version, "boot": bootID, "platform": s.Info, "cores": cores,
		"listen":  s.St.PanelInfo().Listen,
		"storage": map[string]any{"dir": binDir, "free_mb": platform.FreeMB(binDir), "total_mb": platform.TotalMB(binDir), "need_mb": map[string]int{model.CoreAmnezia: installer.NeedMB[model.CoreAmnezia]}, "installed_mb": installed}})
}

func (s *Server) interfaces(w http.ResponseWriter, r *http.Request) {
	type ifc struct {
		Name  string   `json:"name"`
		Up    bool     `json:"up"`
		Addrs []string `json:"addrs"`
	}
	out := []ifc{}
	ifs, _ := net.Interfaces()
	for _, i := range ifs {
		if i.Flags&net.FlagLoopback != 0 {
			continue
		}
		x := ifc{Name: i.Name, Up: i.Flags&net.FlagUp != 0, Addrs: []string{}}
		if as, err := i.Addrs(); err == nil {
			for _, a := range as {
				x.Addrs = append(x.Addrs, a.String())
			}
		}
		out = append(out, x)
	}
	ok(w, out)
}

// ifaceCheck показывает фактические правила и маршруты узлов-интерфейсов: диагностика должна отличать
// «панель не поставила правило» от «туннель не отвечает», не заставляя пользователя лезть в ip rule вручную.
func (s *Server) ifaceCheck(w http.ResponseWriter, r *http.Request) {
	ok(w, firewall.CheckNodeIfaceRoutes(s.St.Get()))
}

// ---------- настройки ----------

func (s *Server) putSettings(w http.ResponseWriter, r *http.Request) {
	set := model.Default()
	if !decode(w, r, set) {
		return
	}
	set.Normalize()
	if err := s.St.Set(set); err != nil {
		fail(w, 500, err.Error())
		return
	}
	if s.Subs != nil {
		s.Subs.Sync() // подписки в ОЗУ: убрать лишние снимки, пересобрать узлы под новый фильтр, скачать новые
	}
	ok(w, map[string]any{"ok": true, "issues": nonNil(s.St.Get().Validate())})
}

func nonNil(i []model.Issue) []model.Issue {
	if i == nil {
		return []model.Issue{}
	}
	return i
}

func (s *Server) readSettings(w http.ResponseWriter, r *http.Request) *model.Settings {
	set := model.Default()
	if !decode(w, r, set) {
		return nil
	}
	set.Normalize()
	return set
}

func (s *Server) validate(w http.ResponseWriter, r *http.Request) {
	if set := s.readSettings(w, r); set != nil {
		ok(w, map[string]any{"issues": nonNil(set.Validate())})
	}
}

func (s *Server) render(w http.ResponseWriter, r *http.Request) {
	set := s.readSettings(w, r)
	if set == nil {
		return
	}
	res, err := supervisor.Render(set)
	if err != nil {
		fail(w, 400, err.Error())
		return
	}
	if res.Warnings == nil {
		res.Warnings = []string{}
	}
	ok(w, res)
}

func (s *Server) refreshRuleSets(w http.ResponseWriter, r *http.Request) {
	set := s.readSettings(w, r)
	if set == nil {
		return
	}
	checked, managedByCore, warnings := s.Sup.RefreshRuleSets(set)
	ok(w, map[string]any{"checked": checked, "managed_by_core": managedByCore, "warnings": nonNilStrings(warnings)})
}

func nonNilStrings(values []string) []string {
	if values == nil {
		return []string{}
	}
	return values
}

func (s *Server) fwPreview(w http.ResponseWriter, r *http.Request) {
	set := s.St.Get()
	sp, err := firewall.FromSettings(set, s.Info.FirewallBE)
	if err != nil {
		fail(w, 400, err.Error())
		return
	}
	if sp == nil {
		ok(w, map[string]string{"up": "", "down": ""})
		return
	}
	sc, err := firewall.Generate(sp)
	if err != nil {
		fail(w, 400, err.Error())
		return
	}
	ok(w, sc)
}

// ---------- сервис и ядро ----------

func (s *Server) svc(action string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		set := s.St.Get()
		var err error
		switch action {
		case "start":
			err = s.Sup.Start(set)
		case "stop":
			err = s.Sup.Stop()
		case "restart":
			err = s.Sup.Restart(set)
		}
		if err != nil {
			fail(w, 400, err.Error())
			return
		}
		ok(w, s.Sup.Status())
	}
}

func (s *Server) coreInstall(w http.ResponseWriter, r *http.Request) {
	var in struct{ Core, Version, Source string }
	if !decode(w, r, &in) {
		return
	}
	if in.Core != model.CoreAmnezia {
		fail(w, 400, "core: поддерживается только amnezia")
		return
	}
	var err error
	if in.Source != "package" {
		dl := s.St.Get().Download
		dir := s.Inst.BinDir(dl)
		if free := platform.FreeMB(dir); free > 0 && free+s.Inst.InstalledMB(in.Core, dl) < installer.NeedMB[in.Core] {
			fail(w, 400, fmt.Sprintf("Не хватает места в %s: свободно %d МБ, нужно около %d МБ. Подключите накопитель и укажите каталог установки либо установите из пакетов системы.",
				dir, free, installer.NeedMB[in.Core]))
			return
		}
	}
	if in.Source == "package" {
		err = s.Inst.StartPackage(in.Core)
	} else {
		err = s.Inst.Start(in.Core, strings.TrimSpace(in.Version), s.St.Get().Download)
	}
	if err != nil {
		fail(w, 409, err.Error())
		return
	}
	ok(w, s.Inst.Job.Snapshot())
}

// coreLatest сравнивает установленную панелью версию ядра с последним релизом на GitHub.
func (s *Server) coreLatest(w http.ResponseWriter, r *http.Request) {
	core := r.URL.Query().Get("core")
	if core != model.CoreAmnezia {
		fail(w, 400, "core: поддерживается только amnezia")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	dl := s.St.Get().Download
	latest, err := s.Inst.Latest(ctx, core, dl)
	if err != nil {
		fail(w, 502, "не удалось узнать последнюю версию: "+err.Error())
		return
	}
	have := s.Inst.InstalledTag(core, dl)
	ok(w, map[string]any{"latest": latest, "installed": have, "known": have != "", "update": have == "" || have != latest,
		"size": s.Inst.AssetSize(ctx, core, latest, dl)})
}

func (s *Server) coreRemove(w http.ResponseWriter, r *http.Request) {
	var in struct{ Core string }
	if !decode(w, r, &in) {
		return
	}
	if st := s.Sup.Status(); (st.State == "running" || st.State == "starting") && st.Core == in.Core {
		fail(w, 409, "Ядро сейчас работает — сначала остановите его.")
		return
	}
	what, err := s.Inst.Remove(r.Context(), in.Core, s.St.Get().Download)
	if err != nil {
		fail(w, 400, err.Error())
		return
	}
	ok(w, map[string]string{"removed": what})
}

// ---------- импорт и ключи ----------

func (s *Server) importText(w http.ResponseWriter, r *http.Request) {
	var in struct{ Text string }
	if !decode(w, r, &in) {
		return
	}
	ok(w, normImport(importer.Parse(in.Text)))
}

func normImport(r importer.Result) importer.Result {
	if r.Nodes == nil {
		r.Nodes = []model.Node{}
	}
	if r.Errors == nil {
		r.Errors = []string{}
	}
	return r
}

var autoSubAgents = subs.AutoAgents

type urlImport = subs.Fetched

// subscriptionRequest разбирает запрос «скачать подписку» и скачивает её; при ошибке ответ уже отправлен.
func (s *Server) subscriptionRequest(w http.ResponseWriter, r *http.Request) (urlImport, bool) {
	var in struct {
		URL       string
		UserAgent string `json:"user_agent"`
	}
	if !decode(w, r, &in) {
		return urlImport{}, false
	}
	address, err := subs.CheckURL(in.URL)
	if err != nil {
		fail(w, 400, err.Error())
		return urlImport{}, false
	}
	tr, err := dlnet.Transport(s.St.Get().Download)
	if err != nil {
		fail(w, 400, err.Error())
		return urlImport{}, false
	}
	ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
	defer cancel()
	best, err := subs.Fetch(ctx, &http.Client{Transport: tr}, address, subs.Agents(in.UserAgent))
	if err != nil {
		fail(w, 502, err.Error())
		return urlImport{}, false
	}
	return best, true
}

func (s *Server) importURL(w http.ResponseWriter, r *http.Request) {
	if best, good := s.subscriptionRequest(w, r); good {
		ok(w, best)
	}
}

// subInfo отдаёт только сведения о подписке (название, трафик, срок) и число узлов. Ничего не сохраняет:
// ни настройки, ни узлы не меняются, на флеш-память не пишется.
func (s *Server) subInfo(w http.ResponseWriter, r *http.Request) {
	best, good := s.subscriptionRequest(w, r)
	if !good {
		return
	}
	info := best.Info
	if info == nil {
		info = &importer.SubInfo{}
	}
	ok(w, map[string]any{"info": info, "nodes": len(best.Nodes), "skipped": len(best.Errors), "user_agent": best.UserAgent})
}

func fetchSubscription(ctx context.Context, c *http.Client, address string, agents []string) (urlImport, error) {
	return subs.Fetch(ctx, c, address, agents)
}

// subsState — состояние подписок в ОЗУ: скачаны ли, когда, сколько узлов, что сообщил провайдер.
func (s *Server) subsState(w http.ResponseWriter, r *http.Request) {
	dir := ""
	var states []subs.State
	if s.Subs != nil {
		dir, states = s.Subs.Dir, s.Subs.States()
	}
	if states == nil {
		states = []subs.State{}
	}
	ok(w, map[string]any{"subs": states, "dir": dir, "in_ram": dir != "" && subs.InRAM(dir), "hours": s.St.Get().Update.SubsHours})
}

// subsRefresh скачивает подписку в ОЗУ (или все) прямо сейчас. Результат — только в памяти.
func (s *Server) subsRefresh(w http.ResponseWriter, r *http.Request) {
	var in struct{ URL string }
	if !decode(w, r, &in) {
		return
	}
	if s.Subs == nil {
		fail(w, 400, "подписки в ОЗУ не используются")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 90*time.Second)
	defer cancel()
	if err := s.Subs.Refresh(ctx, in.URL); err != nil {
		fail(w, 502, err.Error())
		return
	}
	ok(w, map[string]any{"subs": s.Subs.States()})
}

func (s *Server) keygen(w http.ResponseWriter, r *http.Request) {
	var in struct{ Kind string }
	if !decode(w, r, &in) {
		return
	}
	switch in.Kind {
	case "wireguard", "reality":
		k, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			fail(w, 500, err.Error())
			return
		}
		enc := base64.StdEncoding
		if in.Kind == "reality" {
			enc = base64.RawURLEncoding
		}
		ok(w, map[string]string{"private": enc.EncodeToString(k.Bytes()), "public": enc.EncodeToString(k.PublicKey().Bytes())})
	case "uuid":
		b := make([]byte, 16)
		_, _ = rand.Read(b)
		b[6] = b[6]&0x0f | 0x40
		b[8] = b[8]&0x3f | 0x80
		ok(w, map[string]string{"uuid": fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:])})
	default:
		fail(w, 400, "kind: wireguard, reality или uuid")
	}
}

// ---------- логи ----------

func (s *Server) logs(w http.ResponseWriter, r *http.Request) {
	n, _ := strconv.Atoi(r.URL.Query().Get("n"))
	if n <= 0 {
		n = 300
	}
	ok(w, map[string]any{"lines": s.Sup.Logs.Tail(n)})
}

// sseBatchMax — сколько строк журнала уходит в браузер за один сброс; остальное при шквале отбрасывается
// (в буфере панели строки остаются, на странице видна пометка о пропуске).
const sseBatchMax = 2000

// sseLogEvent собирает одно SSE-событие из нескольких строк журнала (каждая — своя строка data:;
// браузер склеивает их через «\n», страница разбирает обратно). dropped > 0 добавляет пометку о пропуске.
func sseLogEvent(lines []string, dropped int) string {
	var b strings.Builder
	for _, l := range lines {
		b.WriteString("data: ")
		b.WriteString(strings.NewReplacer("\r", " ", "\n", " ").Replace(l))
		b.WriteByte('\n')
	}
	if dropped > 0 {
		fmt.Fprintf(&b, "data: [panel] поток слишком быстрый, пропущено строк: %d (журнал ядра включён на уровне debug?)\n", dropped)
	}
	b.WriteByte('\n')
	return b.String()
}

func (s *Server) logStream(w http.ResponseWriter, r *http.Request) {
	fl, okf := w.(http.Flusher)
	if !okf {
		fail(w, 500, "потоковая передача недоступна")
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("X-Accel-Buffering", "no")
	ch, cancel := s.Sup.Logs.Subscribe()
	defer cancel()
	fmt.Fprint(w, ": ok\n\n")
	fl.Flush()
	// строки копятся и уходят пачкой раз в 250 мс: при уровне debug ядро пишет сотни строк в секунду,
	// а отдельный Flush на каждую строку забивает процессор роутера и канал до браузера
	tick := time.NewTicker(250 * time.Millisecond)
	defer tick.Stop()
	var batch []string
	dropped, idle := 0, 0
	for {
		select {
		case <-r.Context().Done():
			return
		case line := <-ch:
			if len(batch) < sseBatchMax {
				batch = append(batch, line)
			} else {
				dropped++
			}
		case <-tick.C:
			if len(batch) > 0 {
				fmt.Fprint(w, sseLogEvent(batch, dropped))
				fl.Flush()
				batch, dropped, idle = batch[:0], 0, 0
			} else if idle++; idle >= 80 { // ~20 с без строк
				fmt.Fprint(w, ": ping\n\n")
				fl.Flush()
				idle = 0
			}
		}
	}
}

// ---------- Clash API ----------

// clashTransport общий для всех запросов к ядру: раньше на каждый запрос создавался новый транспорт,
// и на обзоре (опрос каждые несколько секунд) каждый раз открывалось новое соединение.
var clashTransport = &http.Transport{
	DialContext:           (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
	MaxIdleConns:          8,
	MaxIdleConnsPerHost:   4,
	IdleConnTimeout:       60 * time.Second,
	ResponseHeaderTimeout: 70 * time.Second, // проверка задержки может идти до model.DelayTimeoutMax
}

func (s *Server) clash(w http.ResponseWriter, r *http.Request) {
	set := s.St.Get()
	host, port, err := net.SplitHostPort(set.General.Controller)
	if err != nil {
		fail(w, 502, "неверный адрес controller")
		return
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "127.0.0.1"
	}
	target := &url.URL{Scheme: "http", Host: net.JoinHostPort(host, port)}
	secret := set.General.Secret
	// Таймаут на весь запрос к ядру (включая проверку задержки узла)
	limit := 30 * time.Second
	if strings.HasSuffix(r.URL.Path, "/delay") {
		limit = 75 * time.Second // таймаут проверки задаётся в запросе (до model.DelayTimeoutMax)
		clampDelayTimeout(r.URL)
	}
	ctx, cancel := context.WithTimeout(r.Context(), limit)
	defer cancel()
	r = r.WithContext(ctx)
	rp := &httputil.ReverseProxy{
		FlushInterval: -1,
		Transport:     clashTransport,
		Director: func(req *http.Request) {
			req.URL.Scheme, req.URL.Host = target.Scheme, target.Host
			req.URL.Path = strings.TrimPrefix(req.URL.Path, "/api/clash")
			req.URL.RawPath = ""
			req.Host = target.Host
			req.Header.Del("Cookie")
			req.Header.Del("Origin")
			req.Header.Del("X-Requested-With")
			if secret != "" {
				req.Header.Set("Authorization", "Bearer "+secret)
			}
		},
		ModifyResponse: func(resp *http.Response) error {
			s.noteManualDelay(resp)
			if resp.StatusCode == http.StatusUnauthorized {
				resp.StatusCode = http.StatusBadGateway
				resp.Status = "502 Bad Gateway"
				body := `{"error":"ядро отклонило запрос (проверьте secret в настройках или не занят ли порт controller другой программой)"}`
				resp.Body = io.NopCloser(strings.NewReader(body))
				resp.ContentLength = int64(len(body))
				resp.Header.Set("Content-Type", "application/json; charset=utf-8")
				resp.Header.Del("Content-Length")
			}
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			fail(w, 502, "ядро не отвечает (запущено ли оно?)")
		},
	}
	rp.ServeHTTP(w, r)
}

// clampDelayTimeout приводит timeout запроса проверки задержки к тому, что принимает clash-API ядра:
// больше 32767 мс оно отвечает «400 Bad Request», и узел показывается как «сбой» без проверки.
// Страховка на случай запроса от старой страницы из кеша браузера: нынешний интерфейс всегда
// посылает значение в пределах model.DelayTimeoutMax.
func clampDelayTimeout(u *url.URL) {
	q := u.Query()
	n, err := strconv.Atoi(q.Get("timeout"))
	if err != nil {
		return
	}
	switch {
	case n < model.DelayTimeoutMin:
		n = model.DelayTimeoutMin
	case n > model.DelayTimeoutMax:
		n = model.DelayTimeoutMax
	default:
		return
	}
	q.Set("timeout", strconv.Itoa(n))
	u.RawQuery = q.Encode()
}
