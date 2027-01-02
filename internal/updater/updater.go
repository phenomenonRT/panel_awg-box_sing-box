// Package updater — проверка и установка новых версий самой панели с GitHub Releases
// (https://github.com/phenomenonRT/panel_awg-box_sing-box/releases). Берётся готовый бинарник
// corepanel-linux-<arch>, проверяется по SHA256SUMS.txt и подменяет текущий файл; затем
// панель перезапускает сама себя (exec); работающее ядро не трогается и подхватывается новым процессом.
package updater

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"corepanel/internal/dlnet"
	"corepanel/internal/mirror"
	"corepanel/internal/model"
	"corepanel/internal/platform"
)

// releasesURL — список релизов, новые сверху (переопределяется в тестах).
var releasesURL = "https://api.github.com/repos/phenomenonRT/panel_awg-box_sing-box/releases?per_page=30"

// Каналы обновления. Канал определяется самой сборкой: версия вида «0.1.82-dev.3» — это dev-сборка
// (предварительные релизы), любая другая — обычная. Каждая ставит обновления только своего канала,
// поэтому стабильная панель никогда не получит предварительную версию и наоборот.
const (
	ChannelRelease = "release"
	ChannelDev     = "dev"
)

// ChannelOf возвращает канал по строке версии или тегу.
func ChannelOf(v string) string {
	if strings.Contains(v, "-dev") {
		return ChannelDev
	}
	return ChannelRelease
}

// ResumeMarker — файл в каталоге данных: запасной путь, когда передать работающее ядро не удалось
// и оно было остановлено — после обновления его нужно запустить снова.
const ResumeMarker = "resume-core"

// Info — результат проверки.
type Info struct {
	Current       string `json:"current"`
	Channel       string `json:"channel"`                  // release | dev
	TargetChannel string `json:"target_channel,omitempty"` // канал, выбранный для последней проверки
	Latest        string `json:"latest,omitempty"`
	Available     bool   `json:"available"`
	PageURL       string `json:"page_url,omitempty"`
	CheckedAt     int64  `json:"checked_at,omitempty"`
	CanApply      bool   `json:"can_apply"`
	Reason        string `json:"reason,omitempty"` // почему обновить нельзя / проверка не удалась
}

// Job — состояние установки.
type Job struct {
	Running  bool     `json:"running"`
	Finished bool     `json:"finished"`
	Error    string   `json:"error,omitempty"`
	Output   []string `json:"output"`
	Done     int64    `json:"done,omitempty"`  // скачано байт файла панели
	Total    int64    `json:"total,omitempty"` // размер файла; 0 — сервер не сообщил
}

// State — то, что видит интерфейс.
type State struct {
	Info
	Job Job `json:"job"`
}

type Updater struct {
	Version  string
	Info     platform.Info
	Settings func() *model.Settings
	// Restart перезапускает процесс панели (ядро передаётся новому процессу); при успехе не возвращается.
	Restart func() error
	// ExePath — путь к исполняемому файлу панели (в тестах подменяется).
	ExePath func() (string, error)

	mu      sync.Mutex
	checkMu sync.Mutex
	last    Info
	job     Job
	checks  map[string]checkResult
}

type checkResult struct {
	info                Info
	asset, sums, digest string
}

func New(version string, info platform.Info, settings func() *model.Settings, restart func() error) *Updater {
	return &Updater{Version: version, Info: info, Settings: settings, Restart: restart, ExePath: os.Executable, checks: make(map[string]checkResult)}
}

// parseVersion разбирает «v0.1.24» → [0 1 24], dev=0 и «0.1.24-dev.3» → [0 1 24], dev=3.
func parseVersion(v string) (nums []int, dev int, ok bool) {
	v = strings.TrimPrefix(strings.TrimSpace(v), "v")
	if v == "" {
		return nil, 0, false
	}
	if i := strings.Index(v, "-dev"); i >= 0 {
		suf := strings.TrimPrefix(strings.TrimPrefix(v[i+4:], "."), "-")
		if suf != "" {
			n, err := strconv.Atoi(suf)
			if err != nil {
				return nil, 0, false
			}
			dev = n
		}
		v = v[:i]
	}
	for _, p := range strings.Split(v, ".") {
		n, err := strconv.Atoi(p)
		if err != nil {
			return nil, 0, false
		}
		nums = append(nums, n)
	}
	return nums, dev, true
}

// Newer сообщает, что latest новее current. При непонятной версии — false.
// Для одинаковых номеров dev-сборка старше обычной (0.1.82-dev.9 < 0.1.82).
func Newer(latest, current string) bool {
	a, da, ok1 := parseVersion(latest)
	b, db, ok2 := parseVersion(current)
	if !ok1 || !ok2 {
		return false
	}
	for i := 0; i < len(a) || i < len(b); i++ {
		var x, y int
		if i < len(a) {
			x = a[i]
		}
		if i < len(b) {
			y = b[i]
		}
		if x != y {
			return x > y
		}
	}
	la, lb := ChannelOf(latest) == ChannelDev, ChannelOf(current) == ChannelDev
	switch {
	case la && lb:
		return da > db
	case lb && !la:
		return true
	}
	return false
}

func (u *Updater) client() (*http.Client, error) {
	tr, err := dlnet.Transport(u.Settings().Download)
	if err != nil {
		return nil, err
	}
	return &http.Client{Transport: tr, Timeout: 5 * time.Minute}, nil
}

// State возвращает последнее известное состояние без обращения к сети.
func (u *Updater) State() State {
	u.mu.Lock()
	defer u.mu.Unlock()
	i := u.last
	i.Current = u.Version
	i.Channel = ChannelOf(u.Version)
	return State{Info: i, Job: Job{Running: u.job.Running, Finished: u.job.Finished, Error: u.job.Error, Output: append([]string{}, u.job.Output...), Done: u.job.Done, Total: u.job.Total}}
}

// Check запрашивает последний релиз.
func (u *Updater) Check(ctx context.Context) Info {
	return u.CheckChannel(ctx, ChannelOf(u.Version))
}

// CheckChannel проверяет последний релиз выбранного канала. Другой канал разрешён только
// для явного переключения пользователем; результат сохраняется отдельно для каждого канала.
func (u *Updater) CheckChannel(ctx context.Context, target string) Info {
	// Сериализуем сетевые проверки: более старая проверка не должна завершиться позже
	// и затереть состояние более нового выбора пользователя.
	u.checkMu.Lock()
	defer u.checkMu.Unlock()

	info := Info{Current: u.Version, Channel: ChannelOf(u.Version), TargetChannel: target, CheckedAt: time.Now().Unix()}
	fail := func(f string, a ...any) Info {
		info.Reason = fmt.Sprintf(f, a...)
		u.mu.Lock()
		u.last = info
		delete(u.checks, target)
		u.mu.Unlock()
		return info
	}
	if target != ChannelRelease && target != ChannelDev {
		return fail("неизвестный канал обновлений")
	}
	cl, err := u.client()
	if err != nil {
		return fail("%v", err)
	}
	req, _ := http.NewRequestWithContext(ctx, "GET", releasesURL, nil)
	req.Header.Set("Accept", "application/vnd.github+json")
	resp, err := cl.Do(req)
	if err != nil {
		return fail("GitHub недоступен: %v. Укажите зеркало или прокси в «Компонентах»", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fail("GitHub вернул HTTP %d", resp.StatusCode)
	}
	type relT struct {
		Tag        string `json:"tag_name"`
		URL        string `json:"html_url"`
		Draft      bool   `json:"draft"`
		Prerelease bool   `json:"prerelease"`
		Assets     []struct {
			Name   string `json:"name"`
			URL    string `json:"browser_download_url"`
			Digest string `json:"digest"` // «sha256:<hex>»: сумма от GitHub API, получена напрямую, а не через зеркало
		} `json:"assets"`
	}
	var list []relT
	if err := json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(&list); err != nil {
		return fail("не удалось разобрать ответ GitHub")
	}
	// Берём самый новый релиз своего канала: dev-сборка — только предварительные (тег с «-dev»),
	// обычная — только не предварительные и без «-dev» в теге.
	ch := target
	var rel *relT
	for i := range list {
		r := &list[i]
		if r.Draft || ChannelOf(r.Tag) != ch || r.Prerelease != (ch == ChannelDev) {
			continue
		}
		if _, _, ok := parseVersion(r.Tag); !ok {
			continue
		}
		if rel == nil || Newer(r.Tag, rel.Tag) {
			rel = r
		}
	}
	if rel == nil {
		if ch == ChannelDev {
			return fail("предварительных релизов (dev) на GitHub пока нет")
		}
		return fail("стабильных релизов на GitHub пока нет")
	}
	info.Latest = strings.TrimPrefix(rel.Tag, "v")
	info.PageURL = rel.URL
	if target == info.Channel {
		info.Available = Newer(rel.Tag, u.Version)
	} else {
		// При явном переключении на другой канал допускается и более старая версия.
		info.Available = strings.TrimPrefix(rel.Tag, "v") != strings.TrimPrefix(u.Version, "v")
	}
	var asset, sums, digest string
	want := "corepanel-linux-" + u.Info.Arch
	for _, a := range rel.Assets {
		switch a.Name {
		case want:
			asset, digest = a.URL, mirror.ParseDigest(a.Digest)
		case "SHA256SUMS.txt":
			sums = a.URL
		}
	}
	switch {
	case asset == "" || (sums == "" && digest == ""):
		if info.Available {
			info.Reason = "в релизе нет файла " + want + " или его контрольной суммы"
		}
	case u.Info.OS == "" || u.Info.Arch == "":
		info.Reason = "не удалось определить платформу"
	default:
		info.CanApply = true
	}
	if _, _, ok := parseVersion(u.Version); !ok && info.Reason == "" {
		info.Reason = "версия этой сборки (" + u.Version + ") не числовая — сравнить нельзя"
	}
	u.mu.Lock()
	u.last = info
	u.checks[target] = checkResult{info: info, asset: asset, sums: sums, digest: digest}
	u.mu.Unlock()
	return info
}

func (u *Updater) add(l string) {
	u.mu.Lock()
	u.job.Output = append(u.job.Output, l)
	u.mu.Unlock()
}

// downloadCounter учитывает скачанные байты, чтобы интерфейс показывал ход загрузки.
type downloadCounter struct{ u *Updater }

func (c downloadCounter) Write(b []byte) (int, error) {
	c.u.mu.Lock()
	c.u.job.Done += int64(len(b))
	c.u.mu.Unlock()
	return len(b), nil
}

func (u *Updater) finish(err error) {
	u.mu.Lock()
	u.job.Running, u.job.Finished = false, true
	if err != nil {
		u.job.Error = err.Error()
	}
	u.mu.Unlock()
}

// Apply скачивает и ставит последнюю проверенную версию (асинхронно).
// Оставлен для внутренних вызовов, которым не нужно закреплять конкретный результат проверки.
func (u *Updater) Apply() error {
	return u.ApplyChecked("", "")
}

// ApplyChecked ставит конкретный результат проверки. target и latest передаются интерфейсом,
// чтобы проверка другого канала не подменила выбранную для установки версию.
func (u *Updater) ApplyChecked(target, latest string) error {
	u.mu.Lock()
	if u.job.Running {
		u.mu.Unlock()
		return errors.New("обновление уже идёт")
	}
	if target == "" {
		target = u.last.TargetChannel
	}
	check, ok := u.checks[target]
	if latest == "" {
		latest = check.info.Latest
	}
	if !ok || check.info.Latest != latest || !check.info.Available || !check.info.CanApply || check.asset == "" {
		u.mu.Unlock()
		return errors.New("результат проверки устарел или обновление недоступно: проверьте выбранный канал ещё раз")
	}
	asset, sums, digest, ver := check.asset, check.sums, check.digest, check.info.Latest
	if target != ChannelRelease && target != ChannelDev || ChannelOf(ver) != target {
		u.mu.Unlock()
		return errors.New("результат проверки канала обновлений недействителен")
	}
	u.job = Job{Running: true}
	u.mu.Unlock()
	go func() { u.finish(u.run(asset, sums, digest, ver)) }()
	return nil
}

func parseSums(body, name string) string {
	sc := bufio.NewScanner(strings.NewReader(body))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) == 2 && strings.TrimPrefix(f[1], "*") == name {
			return strings.ToLower(f[0])
		}
	}
	return ""
}

func (u *Updater) run(assetURL, sumsURL, digest, ver string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	cl, err := u.client()
	if err != nil {
		return err
	}
	exe, err := u.ExePath()
	if err != nil {
		return fmt.Errorf("не удалось определить путь панели: %v", err)
	}
	if r, e := filepath.EvalSymlinks(exe); e == nil {
		exe = r
	}
	dl := u.Settings().Download
	mirrors := mirror.List(dl)

	// Ожидаемую сумму берём только у GitHub напрямую: файл панели запускается от root, и зеркало,
	// которое отдаёт и файл, и «сумму» к нему, могло бы подсунуть что угодно.
	want := digest
	if want == "" {
		links := []string{sumsURL}
		if dl.AllowUnverified {
			links = mirror.Variants(mirrors, sumsURL)
		}
		u.add("версия " + ver + ": проверяю контрольную сумму")
		var errs []string
		for _, v := range links {
			req, _ := http.NewRequestWithContext(ctx, "GET", v, nil)
			resp, err := cl.Do(req)
			if err == nil && resp.StatusCode != 200 {
				resp.Body.Close()
				err = fmt.Errorf("HTTP %d", resp.StatusCode)
			}
			if err != nil {
				errs = append(errs, mirror.Host(v)+": "+err.Error())
				continue
			}
			b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
			resp.Body.Close()
			if want = parseSums(string(b), "corepanel-linux-"+u.Info.Arch); want == "" {
				return errors.New("в SHA256SUMS.txt нет суммы для " + u.Info.Arch)
			}
			break
		}
		if want == "" {
			msg := "SHA256SUMS.txt: " + strings.Join(errs, "; ")
			if !dl.AllowUnverified && len(mirrors) > 0 {
				msg += ". Сумму нельзя брать через зеркало (его можно подменить): задайте прокси или способ загрузки «через ядро/интерфейс» либо разрешите установку без проверки в разделе «Компоненты»"
			}
			return errors.New(msg)
		}
	} else {
		u.add("версия " + ver + ": контрольная сумма получена от GitHub")
	}

	tmp := exe + ".new"
	u.add("скачиваю corepanel-linux-" + u.Info.Arch)
	// download качает один адрес в tmp и сверяет сумму; чужой или повреждённый файл не оставляем
	download := func(link string) error {
		req, _ := http.NewRequestWithContext(ctx, "GET", link, nil)
		resp, err := cl.Do(req)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		if resp.StatusCode != 200 {
			return fmt.Errorf("HTTP %d", resp.StatusCode)
		}
		if resp.ContentLength > 0 {
			if free := platform.FreeMB(filepath.Dir(exe)); free > 0 && int64(free) < resp.ContentLength>>20+1 {
				return fmt.Errorf("не хватает места рядом с панелью: свободно %d МБ, нужно около %d МБ", free, resp.ContentLength>>20+1)
			}
		}
		f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
		if err != nil {
			return fmt.Errorf("нельзя записать %s: %v", tmp, err)
		}
		h := sha256.New()
		u.mu.Lock()
		u.job.Done, u.job.Total = 0, max(resp.ContentLength, 0) // при переходе на другое зеркало счёт заново
		u.mu.Unlock()
		_, err = io.Copy(io.MultiWriter(f, h, downloadCounter{u}), resp.Body)
		if err == nil {
			err = f.Sync() // иначе после обрыва питания на месте панели может остаться пустой файл
		}
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			os.Remove(tmp)
			return fmt.Errorf("обрыв загрузки или не хватает места: %v", err)
		}
		if got := hex.EncodeToString(h.Sum(nil)); got != want {
			os.Remove(tmp)
			return errors.New("контрольная сумма не совпала: файл подменён или повреждён")
		}
		return nil
	}
	var errs []string
	downloaded := false
	for _, v := range mirror.Variants(mirrors, assetURL) {
		if err := download(v); err != nil {
			errs = append(errs, mirror.Host(v)+": "+err.Error())
			continue
		}
		downloaded = true
		break
	}
	if !downloaded {
		return fmt.Errorf("загрузка: %s", strings.Join(errs, "; "))
	}
	u.add("контрольная сумма верна, проверяю запуск")
	out, err := exec.CommandContext(ctx, tmp, "version").Output()
	if err != nil || strings.TrimPrefix(strings.TrimSpace(string(out)), "v") != ver {
		os.Remove(tmp)
		return fmt.Errorf("новая версия не запускается или сообщила другую версию (%q)", strings.TrimSpace(string(out)))
	}
	if err := os.Rename(tmp, exe); err != nil {
		os.Remove(tmp)
		return fmt.Errorf("не удалось заменить %s: %v", exe, err)
	}
	if d, err := os.Open(filepath.Dir(exe)); err == nil { // запись о переименовании тоже должна дойти до носителя
		_ = d.Sync()
		d.Close()
	}
	u.add("файл заменён, перезапускаю панель")
	time.Sleep(1500 * time.Millisecond) // дать интерфейсу прочитать состояние
	if u.Restart == nil {
		return nil
	}
	if err := u.Restart(); err != nil {
		return fmt.Errorf("файл заменён, но перезапуск не удался (%v): перезапустите панель вручную", err)
	}
	return nil
}

// AutoLoop раз в несколько часов проверяет релизы и, если включено автообновление, ставит новую версию.
func (u *Updater) AutoLoop(ctx context.Context) {
	t := time.NewTimer(3 * time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		if u.Settings().Update.Auto {
			cctx, cancel := context.WithTimeout(ctx, time.Minute)
			info := u.Check(cctx)
			cancel()
			if info.Available && info.CanApply {
				_ = u.Apply()
			}
		}
		t.Reset(6 * time.Hour)
	}
}
