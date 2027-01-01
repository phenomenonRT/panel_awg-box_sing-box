// corepanel — веб-панель настройки amnezia-box для роутеров OpenWrt и Keenetic.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"runtime/debug"
	"strings"
	"syscall"
	"time"

	"corepanel/internal/installer"
	"corepanel/internal/platform"
	"corepanel/internal/server"
	"corepanel/internal/store"
	"corepanel/internal/subs"
	"corepanel/internal/supervisor"
	"corepanel/internal/updater"
)

var version = "dev"

// releaseTag — номер релиза в том виде, в каком его ставит Go из тега коммита.
var releaseTag = regexp.MustCompile(`^v\d+(\.\d+)+(-dev\.\d+)?$`)

// Сборка без -X main.version берёт номер из тега: Go 1.24 сам записывает его в программу, когда коммит
// помечен тегом и в папке нет изменений. Иначе остаётся «dev».
func init() {
	if bi, ok := debug.ReadBuildInfo(); ok {
		version = versionFrom(version, bi.Main.Version)
	}
}

func versionFrom(set, tag string) string {
	if set == "dev" && releaseTag.MatchString(tag) {
		return strings.TrimPrefix(tag, "v")
	}
	return set
}

const usage = `corepanel %s — панель amnezia-box для OpenWrt и Keenetic

Использование:
  corepanel [run] [-listen host:port]   запустить панель (по умолчанию)
  corepanel auth off                    выключить вход (если забыли пароль root)
  corepanel version

Переменные окружения: COREPANEL_DIR, COREPANEL_BIN_DIR, COREPANEL_PLATFORM (openwrt|keenetic|linux)
`

func main() {
	cmd := "run"
	args := os.Args[1:]
	if len(args) > 0 && len(args[0]) > 0 && args[0][0] != '-' {
		cmd, args = args[0], args[1:]
	}
	switch cmd {
	case "run":
		run(args)
	case "auth":
		if len(args) != 1 || args[0] != "off" {
			fatal(errors.New("использование: corepanel auth off"))
		}
		st, err := store.Open(platform.Detect().DataDir)
		if err != nil {
			fatal(err)
		}
		if _, err := st.Panel(":8088"); err != nil {
			fatal(err)
		}
		if err := st.SetAuth(false); err != nil {
			fatal(err)
		}
		fmt.Println("Вход в панель выключен (перезапуск не нужен).")
	case "version", "-v", "--version":
		fmt.Println(version)
	default:
		fmt.Printf(usage, version)
		os.Exit(2)
	}
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "ошибка:", err)
	os.Exit(1)
}

func run(args []string) {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	listen := fs.String("listen", "", "адрес панели (по умолчанию из настроек, затем :8088)")
	_ = fs.Parse(args)

	info := platform.Detect()
	st, err := store.Open(info.DataDir)
	if err != nil {
		fatal(err)
	}
	pnl, err := st.Panel(":8088")
	if err != nil {
		fatal(err)
	}
	if *listen != "" {
		pnl.Listen = *listen
	}

	// первая установка: DNS слушает в локальной сети роутера (интерфейсы потом меняются в разделе «DNS»)
	if st.Fresh() && (info.OS == platform.OpenWrt || info.OS == platform.Keenetic) {
		set := st.Get()
		set.DNS.ListenIfaces = []string{info.LANIface}
		if err := st.Set(set); err != nil {
			fatal(err)
		}
	}

	// уже установленная панель: один раз подбираем интерфейс по адресу, вписанному вручную
	if !st.PanelInfo().DNSIfacesDone && (info.OS == platform.OpenWrt || info.OS == platform.Keenetic) {
		set := st.Get()
		changed, done := supervisor.PickDNSIfaces(set, info.LANIface)
		var err error
		if changed {
			err = st.Set(set)
		}
		if err == nil && done {
			err = st.SetDNSIfacesDone()
		}
		if err != nil { // не повод не запускать панель
			fmt.Fprintln(os.Stderr, "не удалось подобрать интерфейсы DNS:", err)
		}
	}

	inst := installer.New(info)
	sup := supervisor.New(info, inst, st.Get)
	srv := server.New(version, info, st, sup, inst)
	for _, m := range st.Recovered() { // файл повреждён обрывом записи: сообщаем в журнал и в колокольчик
		fmt.Fprintln(os.Stderr, m)
		sup.Logs.Add("[panel] " + m)
	}
	for _, m := range st.Notes() {
		sup.Logs.Add("[panel] " + m)
	}

	flushStats := func() {} // задаётся ниже: статистика сохраняется перед перезапуском панели
	srv.Updater.Restart = func() error {
		exe, err := os.Executable()
		if err != nil {
			return err
		}
		if r, e := filepath.EvalSymlinks(exe); e == nil {
			exe = r
		}
		// Ядро не трогаем: пока оно работает, правила TUN/auto_redirect действуют, и трафик не идёт мимо
		// туннеля. Новая панель подхватит его по файлу состояния (supervisor.Adopt).
		// Если передать не удалось — по-старому: остановить и запустить заново после перезапуска.
		if !sup.HandOver() {
			if sup.Status().State == "running" {
				_ = os.WriteFile(filepath.Join(info.DataDir, updater.ResumeMarker), []byte("1"), 0o600)
			}
			_ = sup.Stop()
		}
		flushStats()
		return updater.Reexec(exe)
	}
	go srv.Updater.AutoLoop(context.Background())

	resume := false
	if _, err := os.Stat(filepath.Join(info.DataDir, updater.ResumeMarker)); err == nil {
		resume = true
		_ = os.Remove(filepath.Join(info.DataDir, updater.ResumeMarker))
	}
	// Подписки в ОЗУ: узлы на флеш-памяти не хранятся. После перезапуска панели они берутся из снимка во временном
	// каталоге, после перезагрузки роутера скачиваются заново (сеть поднимается не сразу — попытки повторяются).
	subsMgr := subs.New(st, filepath.Join(os.TempDir(), "corepanel", "subs"))
	subsMgr.Log = func(m string) { sup.Logs.Add("[panel] " + m) }
	subsMgr.Changed = func(reason string) {
		go func() {
			for i := 0; i < 90 && sup.Status().State == "starting"; i++ { // ядро ещё запускается — ждём
				time.Sleep(time.Second)
			}
			if sup.Status().State != "running" {
				return
			}
			set := st.Get()
			if _, err := supervisor.Render(set); err != nil { // не останавливаем рабочее ядро ради конфигурации, которую оно не примет
				sup.Logs.Add("[panel] не удалось применить обновлённую подписку: " + err.Error())
				return
			}
			sup.Logs.Add("[panel] ядро запускается заново с новыми узлами: " + reason)
			if err := sup.Restart(set); err != nil {
				sup.Logs.Add("[panel] не удалось запустить ядро с новыми узлами подписки: " + err.Error())
			}
		}()
	}
	srv.Subs = subsMgr

	// Статистика узлов живёт в памяти; чтобы пережить перезапуск панели, её снимок лежит в каталоге в ОЗУ.
	// Если /tmp не в оперативной памяти, снимок не пишется: частая запись изнашивала бы флеш.
	statsDir := filepath.Join(os.TempDir(), "corepanel")
	statsFile := filepath.Join(statsDir, "stats.json")
	saveStats := func() {}
	if subs.InRAM(os.TempDir()) {
		_ = sup.Stats.Load(statsFile)
		saveStats = func() { _ = sup.Stats.Save(statsFile) }
		flushStats = saveStats
		go func() {
			for range time.Tick(5 * time.Minute) {
				saveStats()
			}
		}()
	}
	subsMgr.Restore()

	// ядро, пережившее перезапуск панели, подхватываем; второе запускать не нужно
	if !sup.Adopt(st.Get()) && (st.Get().Autostart || resume) {
		go func() {
			// даём подпискам в ОЗУ шанс скачаться до запуска: ядро сразу стартует с узлами и не перезапускается
			subsMgr.Prime(context.Background(), 60*time.Second)
			if err := sup.Start(st.Get()); err != nil {
				sup.Logs.Add("[panel] автозапуск не удался: " + err.Error())
			}
			subsMgr.Run(context.Background())
		}()
	} else {
		go subsMgr.Run(context.Background())
	}

	hs := &http.Server{Addr: pnl.Listen, Handler: srv.Handler(), ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout: 2 * time.Minute} // брошенные keep-alive-соединения не копятся (потоки журнала это не касается)
	go func() {
		fmt.Printf("corepanel %s (%s/%s) слушает %s, данные: %s\n", version, info.OSName, info.Arch, pnl.Listen, info.DataDir)
		if err := hs.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			fatal(err)
		}
	}()

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	<-sig
	saveStats()
	_ = sup.Stop()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_ = hs.Shutdown(ctx)
}
