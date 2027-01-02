// Package installer скачивает и устанавливает ядро (amnezia-box, а также sing-box) с GitHub Releases.
package installer

import (
	"archive/tar"
	"bufio"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"debug/elf"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"

	"corepanel/internal/dlnet"
	"corepanel/internal/mirror"
	"corepanel/internal/model"
	"corepanel/internal/platform"
)

// Repo — репозиторий релизов ядра.
var Repo = map[string]string{
	model.CoreSingbox: "SagerNet/sing-box",
	model.CoreAmnezia: "phenomenonRT/amnezia-box",
}

// NeedMB — сколько места занимает распакованное ядро (оценка, МБ). Панель блокирует
// установку с GitHub, если свободного места меньше.
var NeedMB = map[string]int{model.CoreSingbox: 50, model.CoreAmnezia: 15}

// InstalledMB — размер уже скачанной панелью копии ядра в каталоге установки (МБ): при обновлении это место освободится.
func (in *Installer) InstalledMB(core string, d model.Download) int {
	if st, err := os.Stat(filepath.Join(in.BinDir(d), BinName(core))); err == nil {
		return int(st.Size() >> 20)
	}
	return 0
}

// BinName — имя исполняемого файла.
func BinName(core string) string {
	switch core {
	case model.CoreAmnezia:
		return "amnezia-box"
	}
	return "sing-box"
}

// variants — допустимые обозначения архитектуры в именах релизных файлов (по приоритету).
var variants = map[string]map[string][]string{
	model.CoreSingbox: {
		"amd64":    {"amd64", "amd64-musl", "amd64-glibc"},
		"arm64":    {"arm64", "arm64-musl", "arm64-glibc"},
		"armv7":    {"armv7", "armv7-musl", "armv7-glibc"},
		"armv6":    {"armv6", "armv6-musl", "armv6-glibc"},
		"386":      {"386", "386-musl", "386-glibc"},
		"mips64le": {"mips64le", "mips64le-musl"},
		"mipsle":   {"mipsle", "mipsle-softfloat", "mipsle-musl"},
		"mips":     {"mips", "mips-softfloat"},
		"riscv64":  {"riscv64", "riscv64-musl"},
	},
	// amnezia-box: готовые бинарники без архива; основная сборка сжата UPX (мала), «-plain» — запасная без сжатия
	model.CoreAmnezia: {
		"arm64":  {"arm64", "arm64-plain"},
		"armv7":  {"armv7", "armv7-plain"},
		"armv6":  {"armv5", "armv5-plain"},
		"armv5":  {"armv5", "armv5-plain"},
		"mipsle": {"mipsel", "mipsel-plain"},
		"mips":   {"mips", "mips-plain"},
	},
}

var (
	reSingbox = regexp.MustCompile(`^sing-box-[0-9][^/]*?-linux-(.+)\.tar\.gz$`)
	reAmnezia = regexp.MustCompile(`^amnezia-box-linux-([a-z0-9]+(?:-plain)?)$`)
)

func assetVariant(core, name string) (string, bool) {
	var m []string
	if core == model.CoreAmnezia {
		m = reAmnezia.FindStringSubmatch(name)
	} else if core == model.CoreSingbox {
		m = reSingbox.FindStringSubmatch(name)
	}
	if m == nil {
		return "", false
	}
	return m[1], true
}

// PickAssets возвращает подходящие архитектуре релизные файлы по убыванию приоритета
// (сначала статическая сборка, затем musl и glibc): если первая не запустится, пробуем следующую.
func PickAssets(core, arch string, names []string) ([]string, error) {
	want, ok := variants[core][arch]
	if !ok {
		return nil, fmt.Errorf("архитектура «%s» не поддерживается установщиком", arch)
	}
	have := map[string]string{}
	for _, n := range names {
		if v, ok := assetVariant(core, n); ok {
			if _, dup := have[v]; !dup {
				have[v] = n
			}
		}
	}
	var out []string
	for _, w := range want {
		if n, ok := have[w]; ok {
			out = append(out, n)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("в релизе нет сборки %s для архитектуры «%s»", BinName(core), arch)
	}
	return out, nil
}

// PickAsset выбирает самый предпочтительный файл.
func PickAsset(core, arch string, names []string) (string, error) {
	all, err := PickAssets(core, arch, names)
	if err != nil {
		return "", err
	}
	return all[0], nil
}

// NoBuildHint — подсказка, если готовой сборки нет.
func NoBuildHint(core string, osName string) string {
	switch osName {
	case platform.OpenWrt:
		return fmt.Sprintf("Установите пакет из репозитория: opkg update && opkg install %s — затем укажите путь к бинарнику в разделе «Компоненты».", BinName(core))
	case platform.Keenetic:
		return fmt.Sprintf("Попробуйте пакет Entware: opkg update && opkg install %s — затем укажите путь к бинарнику в разделе «Компоненты».", BinName(core))
	}
	return "Соберите ядро самостоятельно или укажите путь к своему бинарнику в разделе «Компоненты»."
}

// ---------- задача установки ----------

// Job — состояние установки (опрашивается из UI).
type Job struct {
	mu       sync.Mutex
	Core     string  `json:"core"`
	Stage    string  `json:"stage"` // idle | resolve | download | extract | verify | done | error
	Message  string  `json:"message"`
	Percent  float64 `json:"percent"`
	Version  string  `json:"version"`
	Error    string  `json:"error"`
	Warning  string  `json:"warning,omitempty"` // установка прошла, но есть важное замечание
	Running  bool    `json:"running"`
	Finished bool    `json:"finished"`
}

func (j *Job) set(f func(j *Job)) { j.mu.Lock(); f(j); j.mu.Unlock() }

// Snapshot — копия состояния без мьютекса.
func (j *Job) Snapshot() Job {
	j.mu.Lock()
	defer j.mu.Unlock()
	return Job{Core: j.Core, Stage: j.Stage, Message: j.Message, Percent: j.Percent, Version: j.Version,
		Error: j.Error, Warning: j.Warning, Running: j.Running, Finished: j.Finished}
}

// Installer выполняет установку ядер.
type Installer struct {
	Info platform.Info
	Job  Job
	// OnInstalled вызывается после успешной установки. Возвращает пояснение для пользователя
	// (например, что ядро перезапущено, чтобы начать работать с новой версией).
	OnInstalled func(core string) string
	mu          sync.Mutex
}

func New(info platform.Info) *Installer { return &Installer{Info: info} }

// BinDir — каталог установки с учётом настроек.
func (in *Installer) BinDir(d model.Download) string {
	if d.BinDir != "" {
		return d.BinDir
	}
	return in.Info.BinDir
}

// Locate ищет бинарник ядра: свой путь → каталог установки → PATH.
func (in *Installer) Locate(core string, d model.Download) string {
	custom := d.SingboxPath
	if core == model.CoreAmnezia {
		custom = d.AmneziaPath
	}
	if custom != "" && isExec(custom) {
		return custom
	}
	if p := filepath.Join(in.BinDir(d), BinName(core)); isExec(p) {
		return p
	}
	if p, err := exec.LookPath(BinName(core)); err == nil {
		return p
	}
	return ""
}

func isExec(p string) bool {
	st, err := os.Stat(p)
	return err == nil && !st.IsDir() && st.Mode()&0o111 != 0
}

var reVer = regexp.MustCompile(`v?([0-9]+\.[0-9]+\.[0-9]+[0-9A-Za-z.\-+]*)`)

type verKey struct {
	bin  string
	size int64
	mod  int64
}

var (
	verMu    sync.Mutex
	verCache = map[verKey]string{}
)

// Version возвращает версию бинарника. Запуск ядра на роутере небыстрый, поэтому ответ
// запоминается, пока файл не изменился (путь, размер, время изменения).
func Version(ctx context.Context, core, bin string) (string, error) {
	st, err := os.Stat(bin)
	if err != nil {
		return queryVersion(ctx, core, bin)
	}
	k := verKey{bin, st.Size(), st.ModTime().UnixNano()}
	verMu.Lock()
	v, hit := verCache[k]
	verMu.Unlock()
	if hit {
		return v, nil
	}
	v, err = queryVersion(ctx, core, bin)
	if err != nil {
		return "", err
	}
	verMu.Lock()
	verCache[k] = v
	verMu.Unlock()
	return v, nil
}

// queryVersion запрашивает версию у бинарника.
func queryVersion(ctx context.Context, core, bin string) (string, error) {
	arg := "version"
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, bin, arg).CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("%s не запускается: %v (%s)", filepath.Base(bin), err, strings.TrimSpace(firstLine(string(out))))
	}
	line := firstLine(string(out))
	if m := reVer.FindStringSubmatch(line); m != nil {
		return m[1], nil
	}
	return strings.TrimSpace(line), nil
}

func firstLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}

// ---------- сеть ----------

func httpClient(d model.Download) (*http.Client, error) {
	tr, err := dlnet.Transport(d)
	if err != nil {
		return nil, err
	}
	return &http.Client{Transport: tr, Timeout: 0}, nil
}

type release struct {
	Tag    string `json:"tag_name"`
	Assets []struct {
		Name   string `json:"name"`
		URL    string `json:"browser_download_url"`
		Size   int64  `json:"size"`
		Digest string `json:"digest"` // «sha256:<hex>»: сумма от GitHub, по ней проверяем файл, скачанный в том числе с зеркала
	} `json:"assets"`
}

func getJSON(ctx context.Context, c *http.Client, u string, v any) error {
	req, _ := http.NewRequestWithContext(ctx, "GET", u, nil)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "corepanel")
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(v)
}

// ResolveLatestTag узнаёт последнюю версию без API: по редиректу /releases/latest.
// Зеркала перебираются по порядку, затем прямой адрес GitHub.
func resolveLatestTag(ctx context.Context, c *http.Client, d model.Download, repo string) (string, error) {
	cc := *c
	cc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	var errs []string
	for _, u := range mirror.Variants(mirror.List(d), "https://github.com/"+repo+"/releases/latest") {
		req, _ := http.NewRequestWithContext(ctx, "HEAD", u, nil)
		req.Header.Set("User-Agent", "corepanel")
		resp, err := cc.Do(req)
		if err != nil {
			errs = append(errs, mirror.Host(u)+": "+err.Error())
			continue
		}
		resp.Body.Close()
		loc := resp.Header.Get("Location")
		if i := strings.LastIndex(loc, "/tag/"); i >= 0 {
			return path.Base(loc[i+5:]), nil
		}
		errs = append(errs, fmt.Sprintf("%s: HTTP %d", mirror.Host(u), resp.StatusCode))
	}
	return "", fmt.Errorf("не удалось определить последнюю версию (%s)", strings.Join(errs, "; "))
}

// target — файл релиза. URLs — адреса одного и того же файла по порядку: зеркала, затем GitHub напрямую.
type target struct {
	URLs    []string
	Name    string
	Size    int64
	Version string
	Digest  string // ожидаемая sha256 файла (строчный hex) из ответа GitHub API; пусто — суммы нет
	Note    string // почему часть адресов отброшена (для сообщения об ошибке)
}

// noDigestNote объясняет, почему зеркала не использовались.
const noDigestNote = "зеркала не использовались: GitHub не сообщил контрольную сумму файла, а файл со стороннего зеркала без проверки ставить небезопасно (его запускает root). " +
	"Задайте прокси или способ загрузки «через ядро/интерфейс» либо разрешите установку без проверки в разделе «Компоненты»"

// trusted решает, откуда можно качать файл. Есть сумма от GitHub — годятся все адреса, подмену зеркалом
// поймает сверка. Суммы нет — только прямые адреса GitHub, если пользователь не разрешил иное.
func trusted(urls []string, digest string, d model.Download) (out []string, note string) {
	if digest != "" || d.AllowUnverified {
		return urls, ""
	}
	out = mirror.DirectOnly(urls)
	if len(out) < len(urls) {
		note = noDigestNote
	}
	return out, note
}

// resolve находит файл для загрузки: сначала через GitHub API, затем по шаблону имени.
func (in *Installer) resolve(ctx context.Context, c *http.Client, d model.Download, core, version string) ([]target, error) {
	repo := Repo[core]
	api := "https://api.github.com/repos/" + repo + "/releases/latest"
	if version != "" {
		tag := version
		if core == model.CoreSingbox && !strings.HasPrefix(tag, "v") {
			tag = "v" + tag
		}
		api = "https://api.github.com/repos/" + repo + "/releases/tags/" + tag
	}
	var rel release
	apiErr := getJSON(ctx, c, api, &rel)
	if apiErr == nil && len(rel.Assets) > 0 {
		var names []string
		for _, a := range rel.Assets {
			names = append(names, a.Name)
		}
		picked, err := PickAssets(core, in.Info.Arch, names)
		if err != nil {
			return nil, fmt.Errorf("%v. %s", err, NoBuildHint(core, in.Info.OS))
		}
		var out []target
		for _, name := range picked {
			for _, a := range rel.Assets {
				if a.Name == name {
					digest := mirror.ParseDigest(a.Digest)
					urls, note := trusted(mirror.Variants(mirror.List(d), a.URL), digest, d)
					out = append(out, target{URLs: urls, Name: name, Size: a.Size, Version: strings.TrimPrefix(rel.Tag, "v"), Digest: digest, Note: note})
				}
			}
		}
		if len(out) > 0 {
			return out, nil
		}
	}

	// запасной путь: GitHub API недоступен — собираем ссылку по шаблону
	tag := version
	if tag == "" {
		t, err := resolveLatestTag(ctx, c, d, repo)
		if err != nil {
			return nil, fmt.Errorf("GitHub недоступен (API: %v; редирект: %v). Задайте зеркало или прокси в разделе «Компоненты»", apiErr, err)
		}
		tag = t
	}
	if core != model.CoreAmnezia && !strings.HasPrefix(tag, "v") {
		tag = "v" + tag
	}
	ver := strings.TrimPrefix(tag, "v")
	var out []target
	for _, v := range variants[core][in.Info.Arch] {
		var name string
		if core == model.CoreAmnezia {
			name = "amnezia-box-linux-" + v
		} else {
			name = fmt.Sprintf("sing-box-%s-linux-%s.tar.gz", ver, v)
		}
		// API недоступен, суммы нет: зеркала допускаются только по явному разрешению пользователя
		all, note := trusted(mirror.Variants(mirror.List(d), fmt.Sprintf("https://github.com/%s/releases/download/%s/%s", repo, tag, name)), "", d)
		for i, u := range all {
			req, _ := http.NewRequestWithContext(ctx, "HEAD", u, nil)
			req.Header.Set("User-Agent", "corepanel")
			resp, err := c.Do(req)
			if err != nil {
				continue
			}
			resp.Body.Close()
			if resp.StatusCode == 200 {
				// рабочий адрес первым, остальные — запасные на случай обрыва
				urls := append([]string{u}, append(append([]string{}, all[:i]...), all[i+1:]...)...)
				out = append(out, target{URLs: urls, Name: name, Size: resp.ContentLength, Version: ver, Note: note})
				break
			}
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("не найден файл релиза %s для архитектуры «%s». %s", BinName(core), in.Info.Arch, NoBuildHint(core, in.Info.OS))
	}
	return out, nil
}

// AssetSize — размер файла ядра в релизе (байты); 0 — узнать не удалось. Файл amnezia-box — готовый
// бинарник, поэтому столько он и займёт после установки.
func (in *Installer) AssetSize(ctx context.Context, core, version string, d model.Download) int64 {
	c, err := httpClient(d)
	if err != nil || core != model.CoreAmnezia {
		return 0
	}
	t, err := in.resolve(ctx, c, d, core, version)
	if err != nil || len(t) == 0 {
		return 0
	}
	return max(t[0].Size, 0)
}

// ---------- установка ----------

// Start запускает установку с GitHub в фоне. Возвращает ошибку, если установка уже идёт.
func (in *Installer) Start(core, version string, d model.Download) error {
	return in.run(core, func(ctx context.Context) (string, error) { return in.install(ctx, core, version, d) })
}

// StartPackage устанавливает ядро из репозитория пакетов системы (opkg/apk).
// Пакеты OpenWrt и Entware собраны компактнее релизов GitHub — это выход, когда мало флеш-памяти.
func (in *Installer) StartPackage(core string) error {
	if core == model.CoreAmnezia {
		return errors.New("amnezia-box нет в репозиториях пакетов — установите его с GitHub (сборка сжата и занимает около 15 МБ)")
	}
	return in.run(core, func(ctx context.Context) (string, error) { return in.installPackage(ctx, core) })
}

func (in *Installer) run(core string, f func(ctx context.Context) (string, error)) error {
	if core != model.CoreSingbox && core != model.CoreAmnezia {
		return fmt.Errorf("неизвестное ядро «%s»", core)
	}
	in.mu.Lock()
	defer in.mu.Unlock()
	if in.Job.Snapshot().Running {
		return errors.New("установка уже выполняется")
	}
	in.Job.set(func(j *Job) {
		// поля задаём по одному: присваивание всей структуры затёрло бы захваченный мьютекс
		j.Core, j.Stage, j.Message, j.Percent = core, "resolve", "Определяю версию…", 0
		j.Version, j.Error, j.Warning, j.Running, j.Finished = "", "", "", true, false
	})
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
		defer cancel()
		ver, err := f(ctx)
		extra := ""
		if err == nil && in.OnInstalled != nil {
			extra = in.OnInstalled(core)
		}
		in.Job.set(func(j *Job) {
			j.Running, j.Finished = false, true
			if err != nil {
				j.Stage, j.Error, j.Message = "error", err.Error(), "Ошибка установки"
			} else {
				j.Stage, j.Percent, j.Version, j.Message = "done", 100, ver, "Установлено: "+ver+extra
			}
		})
	}()
	return nil
}

func isNoSpace(err error) bool { return errors.Is(err, syscall.ENOSPC) }

// notRunnable — скачанный файл не запускается (не тот загрузчик/архитектура): можно пробовать другую сборку.
type notRunnable struct{ error }

// install скачивает релиз и распаковывает его прямо из потока: архив на диск не пишется,
// поэтому во время установки занято место только под сам бинарник.
// Если сборка не запускается (например, glibc на musl-системе), пробуется следующая.
func (in *Installer) install(ctx context.Context, core, version string, d model.Download) (string, error) {
	c, err := httpClient(d)
	if err != nil {
		return "", err
	}
	tgs, err := in.resolve(ctx, c, d, core, version)
	if err != nil {
		return "", err
	}
	binDir := in.BinDir(d)
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		return "", fmt.Errorf("не удалось создать каталог %s: %v", binDir, err)
	}
	return in.installTargets(ctx, c, core, tgs, binDir, d)
}

// installTargets пробует сборки по очереди, пока одна не запустится.
func (in *Installer) installTargets(ctx context.Context, c *http.Client, core string, tgs []target, binDir string, d model.Download) (string, error) {
	var fails []string
	for _, tg := range tgs {
		ver, err := in.installOne(ctx, c, core, tg, binDir)
		if err == nil {
			// ядро запускается из другого места (свой путь или копия в PATH) — новая версия не заработает
			final := filepath.Join(binDir, BinName(core))
			if loc := in.Locate(core, d); loc != "" && loc != final {
				in.Job.set(func(j *Job) {
					j.Warning = fmt.Sprintf("Новая версия записана в %s, но панель запускает ядро из %s (свой путь или другая копия в PATH), поэтому обновление не вступит в силу. Уберите свой путь в настройках ниже или удалите ту копию.", final, loc)
				})
			}
			return ver, nil
		}
		var nr notRunnable
		if !errors.As(err, &nr) {
			if len(fails) > 0 {
				// без этого видна только последняя ошибка (например «мало места» для запасной сборки),
				// а настоящая причина — почему не запустилась основная — теряется
				err = fmt.Errorf("%v. Перед этим: %s", err, strings.Join(fails, "; "))
			}
			return "", err
		}
		fails = append(fails, tg.Name+": "+err.Error())
		in.Job.set(func(j *Job) {
			j.Message, j.Percent = "Сборка не запускается, пробую другую…", 0
		})
	}
	return "", fmt.Errorf("ни одна из сборок не запустилась на этой системе (архитектура «%s»). %s. "+
		"Попробуйте «Из пакетов системы» или укажите свой бинарник в разделе «Компоненты»", in.Info.Arch, strings.Join(fails, "; "))
}

func (in *Installer) installOne(ctx context.Context, c *http.Client, core string, tg target, binDir string) (string, error) {
	final := filepath.Join(binDir, BinName(core))
	newBin := final + ".new"
	// остатки прошлых попыток и старые копии занимают место зря
	_ = os.Remove(newBin)
	_ = os.Remove(final + ".bak")
	if m, _ := filepath.Glob(filepath.Join(binDir, ".dl-*")); len(m) > 0 {
		for _, f := range m {
			_ = os.Remove(f)
		}
	}
	// после распаковки ядро занимает примерно 2,5 размера архива; жёсткий минимум — 1,5
	need := uint64(tg.Size) * 3 / 2
	if core == model.CoreAmnezia {
		need = uint64(tg.Size) * 11 / 10 // бинарник качается как есть, без распаковки
	}
	if free := platform.FreeBytes(binDir); free > 0 && tg.Size > 0 && free < need {
		return "", fmt.Errorf("%s: %s", tg.Name, noSpaceText(core, binDir, free, tg.Size))
	}

	in.Job.set(func(j *Job) { j.Stage, j.Message = "download", "Скачиваю и распаковываю "+tg.Name })
	err := in.fetchExtract(ctx, c, tg, core, newBin)
	if isNoSpace(err) {
		if _, serr := os.Stat(final); serr == nil {
			// старая и новая версии вместе не помещаются — освобождаем место старой и пробуем ещё раз
			in.Job.set(func(j *Job) {
				j.Message, j.Percent = "Места мало — удаляю старую версию и повторяю загрузку", 0
			})
			_ = os.Remove(newBin)
			_ = os.Remove(final)
			err = in.fetchExtract(ctx, c, tg, core, newBin)
		}
	}
	if err != nil {
		_ = os.Remove(newBin)
		if isNoSpace(err) {
			return "", fmt.Errorf("в %s не хватило места для ядра. Подключите накопитель и задайте каталог в разделе «Компоненты» либо установите ядро из пакетов системы", binDir)
		}
		return "", err
	}
	if err := os.Chmod(newBin, 0o755); err != nil {
		return "", err
	}

	in.Job.set(func(j *Job) { j.Stage, j.Message, j.Percent = "verify", "Проверяю запуск…", 95 })
	ver, err := Version(ctx, core, newBin)
	if err != nil {
		why := notRunReason(err, DiagnoseBinary(newBin))
		_ = os.Remove(newBin)
		return "", notRunnable{fmt.Errorf("файл не запускается: %s", why)}
	}
	if err := os.Rename(newBin, final); err != nil {
		return "", err
	}
	// запоминаем тег релиза: по нему панель узнаёт, есть ли новее (сам бинарник может печатать версию иначе, чем тег)
	_ = os.WriteFile(final+".ver", []byte(tg.Version+"\n"), 0o644)
	return ver, nil
}

// noSpaceText — почему не хватает места. У amnezia-box файл качается как есть, без распаковки.
func noSpaceText(core, binDir string, free uint64, size int64) string {
	const hint = "Подключите накопитель и задайте каталог в разделе «Компоненты» либо установите ядро из пакетов системы"
	if core == model.CoreAmnezia {
		return fmt.Sprintf("в %s свободно %d МБ — слишком мало: файл весит %d МБ и записывается как есть. %s",
			binDir, free>>20, size>>20, hint)
	}
	return fmt.Sprintf("в %s свободно %d МБ — слишком мало (размер загрузки %d МБ, после распаковки ядро занимает около %d МБ). %s",
		binDir, free>>20, size>>20, (size*5/2)>>20, hint)
}

// notRunReason объясняет, почему скачанный файл не запустился: «signal: killed» — это не «не та
// архитектура», а убитый процесс (медленная распаковка UPX дольше 10 секунд или нехватка ОЗУ).
func notRunReason(runErr error, diag string) string {
	msg := runErr.Error()
	if strings.Contains(msg, "killed") || strings.Contains(msg, "deadline") {
		return msg + " — процесс убит: сжатая UPX-сборка при запуске целиком распаковывается в оперативную память " +
			"(≈ размер несжатого файла), и системе не хватило ОЗУ либо процессор не успел за 10 секунд. " +
			"Остановите ядро и повторите, либо возьмите сборку «-plain» и положите её на накопитель"
	}
	return msg + ". " + diag
}

// InstalledTag — тег релиза, установленного панелью («» — неизвестно: ядро поставлено не ею).
func (in *Installer) InstalledTag(core string, d model.Download) string {
	b, err := os.ReadFile(filepath.Join(in.BinDir(d), BinName(core)) + ".ver")
	if err != nil {
		return ""
	}
	return strings.TrimPrefix(strings.TrimSpace(string(b)), "v")
}

// Latest узнаёт тег последнего релиза ядра на GitHub (без «v»).
func (in *Installer) Latest(ctx context.Context, core string, d model.Download) (string, error) {
	c, err := httpClient(d)
	if err != nil {
		return "", err
	}
	var rel release
	if err := getJSON(ctx, c, "https://api.github.com/repos/"+Repo[core]+"/releases/latest", &rel); err == nil && rel.Tag != "" {
		return strings.TrimPrefix(rel.Tag, "v"), nil
	}
	t, err := resolveLatestTag(ctx, c, d, Repo[core])
	if err != nil {
		return "", err
	}
	return strings.TrimPrefix(t, "v"), nil
}

// DiagnoseBinary объясняет, почему ELF-файл не запускается: чужая архитектура или нет загрузчика.
func DiagnoseBinary(path string) string {
	f, err := elf.Open(path)
	if err != nil {
		return "это не исполняемый ELF-файл (" + err.Error() + ")"
	}
	defer f.Close()
	arch := f.Machine.String()
	bits := "32-бит"
	if f.Class == elf.ELFCLASS64 {
		bits = "64-бит"
	}
	if s := f.Section(".interp"); s != nil {
		if b, err := s.Data(); err == nil {
			interp := strings.TrimRight(string(b), "\x00")
			if _, err := os.Stat(interp); err != nil {
				return fmt.Sprintf("сборка %s %s динамическая и требует загрузчик %s, которого нет в системе (glibc-сборка на musl/uClibc?)", arch, bits, interp)
			}
			return fmt.Sprintf("сборка %s %s не запустилась, хотя загрузчик %s есть — вероятно, не хватает библиотек", arch, bits, interp)
		}
	}
	return fmt.Sprintf("статическая сборка %s %s не запустилась — вероятно, она не подходит процессору или ядру системы (проверьте `uname -m`)", arch, bits)
}

type progressWriter struct {
	in    *Installer
	total int64
	done  int64
	last  time.Time
}

func (p *progressWriter) Write(b []byte) (int, error) {
	p.done += int64(len(b))
	if time.Since(p.last) > 300*time.Millisecond {
		p.last = time.Now()
		pct := 0.0
		if p.total > 0 {
			pct = float64(p.done) / float64(p.total) * 90
		}
		p.in.Job.set(func(j *Job) {
			j.Percent = pct
			j.Message = fmt.Sprintf("Скачано %.1f МБ", float64(p.done)/(1<<20))
			if p.total > 0 {
				j.Message = fmt.Sprintf("Скачано %.1f из %.1f МБ", float64(p.done)/(1<<20), float64(p.total)/(1<<20))
			}
		})
	}
	return len(b), nil
}

// fetchExtract качает архив и пишет распакованный бинарник в dst (sing-box: tar.gz, amnezia-box: готовый бинарник).
// fetchExtract скачивает файл релиза: адреса перебираются по порядку, пока какой-нибудь не ответит.
// Если загрузка уже началась и оборвалась, ошибка возвращается как есть (файл частично записан).
func (in *Installer) fetchExtract(ctx context.Context, c *http.Client, tg target, core, dst string) error {
	var errs []string
	for i, u := range tg.URLs {
		req, _ := http.NewRequestWithContext(ctx, "GET", u, nil)
		req.Header.Set("User-Agent", "corepanel")
		resp, err := c.Do(req)
		if err == nil && resp.StatusCode != 200 {
			resp.Body.Close()
			err = fmt.Errorf("HTTP %d", resp.StatusCode)
		}
		if err != nil {
			errs = append(errs, mirror.Host(u)+": "+err.Error())
			if i+1 < len(tg.URLs) {
				in.Job.set(func(j *Job) {
					j.Message = "Не вышло через " + mirror.Host(u) + ", пробую следующий адрес…"
				})
			}
			continue
		}
		if len(tg.URLs) > 1 {
			in.Job.set(func(j *Job) {
				j.Message = "Скачиваю и распаковываю " + tg.Name + " (" + mirror.Host(u) + ")"
			})
		}
		err = in.extractBody(resp, tg, core, dst)
		var de digestError
		if errors.As(err, &de) {
			// файл с этого адреса подменён или испорчен — пробуем следующий (зеркало не должно ломать установку)
			errs = append(errs, mirror.Host(u)+": "+err.Error())
			if i+1 < len(tg.URLs) {
				in.Job.set(func(j *Job) {
					j.Message = "Файл с зеркала " + mirror.Host(u) + " не прошёл проверку, пробую следующий адрес…"
				})
			}
			continue
		}
		return err
	}
	msg := "загрузка не удалась: " + strings.Join(errs, "; ")
	if tg.Note != "" {
		msg += " (" + tg.Note + ")"
	}
	return errors.New(msg)
}

// digestError — скачанный файл не совпал с суммой GitHub.
type digestError struct{ want, got string }

func (e digestError) Error() string {
	return "контрольная сумма не совпала: файл подменён или повреждён (ожидалась " + e.want[:12] + "…, получена " + e.got[:12] + "…)"
}

func (in *Installer) extractBody(resp *http.Response, tg target, core, dst string) error {
	defer resp.Body.Close()
	total := resp.ContentLength
	if total <= 0 {
		total = tg.Size
	}
	var src io.Reader = resp.Body
	var sum hash.Hash
	if tg.Digest != "" {
		sum = sha256.New()
		src = io.TeeReader(src, sum)
	}
	body := io.TeeReader(src, &progressWriter{in: in, total: total})
	if err := in.extractStream(body, core, dst); err != nil {
		return err
	}
	if sum == nil {
		return nil
	}
	// сумма считается по всему файлу: дочитываем то, что распаковщик не тронул (хвост архива)
	if _, err := io.Copy(io.Discard, body); err != nil {
		_ = os.Remove(dst)
		return fmt.Errorf("обрыв загрузки: %v", err)
	}
	if got := hex.EncodeToString(sum.Sum(nil)); got != tg.Digest {
		_ = os.Remove(dst) // до проверки файл не запускается, поэтому подмена не успевает выполниться
		return digestError{want: tg.Digest, got: got}
	}
	return nil
}

// extractStream пишет в dst бинарник из потока (amnezia-box: готовый файл, sing-box: tar.gz).
func (in *Installer) extractStream(body io.Reader, core, dst string) error {
	if core == model.CoreAmnezia {
		return writeRaw(body, dst)
	}
	gz, err := gzip.NewReader(body)
	if err != nil {
		return fmt.Errorf("архив повреждён: %v", err)
	}
	defer gz.Close()

	var src io.Reader = gz
	if core == model.CoreSingbox {
		tr := tar.NewReader(gz)
		for {
			h, err := tr.Next()
			if err == io.EOF {
				return errors.New("в архиве нет файла sing-box")
			}
			if err != nil {
				return fmt.Errorf("обрыв загрузки или архив повреждён: %v", err)
			}
			if h.Typeflag == tar.TypeReg && path.Base(h.Name) == "sing-box" {
				src = tr
				break
			}
		}
	}
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, src); err != nil {
		out.Close()
		if isNoSpace(err) {
			return err
		}
		return fmt.Errorf("обрыв загрузки: %v", err)
	}
	if err := out.Sync(); err != nil { // после обрыва питания файл ядра не должен оказаться пустым
		out.Close()
		return err
	}
	return out.Close()
}

// writeRaw сохраняет бинарник, скачанный без архива (amnezia-box), проверив ELF-заголовок:
// страница ошибки или зеркало с HTML не должны превратиться в «ядро».
func writeRaw(src io.Reader, dst string) error {
	br := bufio.NewReader(src)
	if magic, err := br.Peek(4); err != nil || string(magic) != "\x7fELF" {
		return errors.New("скачан не исполняемый файл (ожидался ELF): проверьте зеркало и прокси")
	}
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, br); err != nil {
		out.Close()
		if isNoSpace(err) {
			return err
		}
		return fmt.Errorf("обрыв загрузки: %v", err)
	}
	if err := out.Sync(); err != nil { // после обрыва питания файл ядра не должен оказаться пустым
		out.Close()
		return err
	}
	return out.Close()
}

// ---------- установка из пакетов системы ----------

// PackageNames — имена пакетов ядер в репозиториях OpenWrt и Entware (пробуются по порядку).
var PackageNames = map[string][]string{
	model.CoreSingbox: {"sing-box", "sing-box-go"},
}

func pkgCommands() (update, install []string, err error) {
	for _, dir := range []string{"/opt/bin", "/opt/sbin"} { // Entware
		if cur := os.Getenv("PATH"); !strings.Contains(cur, dir) {
			_ = os.Setenv("PATH", cur+":"+dir)
		}
	}
	if _, e := exec.LookPath("opkg"); e == nil {
		return []string{"opkg", "update"}, []string{"opkg", "install"}, nil
	}
	if _, e := exec.LookPath("apk"); e == nil {
		return []string{"apk", "update"}, []string{"apk", "add"}, nil
	}
	return nil, nil, errors.New("в системе нет opkg или apk — установка из пакетов недоступна")
}

func lastLines(s string, n int) string {
	ls := strings.Split(strings.TrimSpace(s), "\n")
	if len(ls) > n {
		ls = ls[len(ls)-n:]
	}
	return strings.Join(ls, " | ")
}

func (in *Installer) installPackage(ctx context.Context, core string) (string, error) {
	upd, ins, err := pkgCommands()
	if err != nil {
		return "", err
	}
	in.Job.set(func(j *Job) {
		j.Stage, j.Message, j.Percent = "download", "Обновляю список пакетов…", 10
	})
	if out, err := exec.CommandContext(ctx, upd[0], upd[1:]...).CombinedOutput(); err != nil {
		return "", fmt.Errorf("%s не смог обновить список пакетов (нет интернета или DNS?): %s", upd[0], lastLines(string(out), 3))
	}
	var lastErr string
	for i, name := range PackageNames[core] {
		in.Job.set(func(j *Job) {
			j.Message, j.Percent = "Устанавливаю пакет "+name+"…", float64(40+i*20)
		})
		out, err := exec.CommandContext(ctx, ins[0], append(append([]string{}, ins[1:]...), name)...).CombinedOutput()
		if err != nil {
			lastErr = fmt.Sprintf("%s: %s", name, lastLines(string(out), 3))
			continue
		}
		bin, lerr := exec.LookPath(BinName(core))
		if lerr != nil {
			lastErr = name + ": пакет установлен, но файл " + BinName(core) + " не найден в PATH"
			continue
		}
		in.Job.set(func(j *Job) { j.Stage, j.Message, j.Percent = "verify", "Проверяю запуск…", 95 })
		ver, verr := Version(ctx, core, bin)
		if verr != nil {
			return "", verr
		}
		return ver + " (из пакета " + name + ")", nil
	}
	return "", fmt.Errorf("пакет ядра не установлен. %s. В репозитории этой системы может не быть такого пакета — тогда используйте установку с GitHub на накопитель", lastLines(lastErr, 1))
}

// Remove удаляет ядро, установленное панелью (каталог установки) и, если оно поставлено
// пакетом системы, сам пакет. Свой бинарник из настроек не трогается.
func (in *Installer) Remove(ctx context.Context, core string, d model.Download) (string, error) {
	if core != model.CoreSingbox && core != model.CoreAmnezia {
		return "", fmt.Errorf("неизвестное ядро «%s»", core)
	}
	if in.Job.Snapshot().Running {
		return "", errors.New("сейчас идёт установка — дождитесь её окончания")
	}
	var done []string
	final := filepath.Join(in.BinDir(d), BinName(core))
	for _, f := range []string{final, final + ".new", final + ".bak", final + ".ver"} {
		if err := os.Remove(f); err == nil {
			done = append(done, f)
		} else if !os.IsNotExist(err) {
			return "", fmt.Errorf("не удалось удалить %s: %v", f, err)
		}
	}
	// ядро из пакета системы (лежит в /usr/bin или /opt/sbin, найдётся через PATH)
	if _, err := exec.LookPath(BinName(core)); err == nil {
		var rm []string
		if _, _, perr := pkgCommands(); perr == nil {
			if _, e := exec.LookPath("opkg"); e == nil {
				rm = []string{"opkg", "remove"}
			} else {
				rm = []string{"apk", "del"}
			}
		}
		if rm != nil {
			for _, name := range PackageNames[core] {
				if err := exec.CommandContext(ctx, rm[0], append(append([]string{}, rm[1:]...), name)...).Run(); err == nil {
					done = append(done, "пакет "+name)
					break
				}
			}
		}
	}
	if len(done) == 0 {
		if core == model.CoreAmnezia {
			if custom := d.AmneziaPath; custom != "" && isExec(custom) {
				return "", fmt.Errorf("используется свой бинарник %s — панель его не удаляет; уберите путь в настройках ниже", custom)
			}
		} else {
			if custom := d.SingboxPath; custom != "" && isExec(custom) {
				return "", fmt.Errorf("используется свой бинарник %s — панель его не удаляет; уберите путь в настройках ниже", custom)
			}
		}
		return "", errors.New("нечего удалять: ядро не установлено")
	}
	return strings.Join(done, ", "), nil
}
