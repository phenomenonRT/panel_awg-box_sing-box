// Package store хранит настройки панели и учётные данные на диске.
package store

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"corepanel/internal/model"
)

// Store — хранилище настроек (settings.json) и параметров панели (panel.json).
type Store struct {
	dir string
	mu  sync.RWMutex
	set *model.Settings
	pnl *Panel
	// fresh — файла настроек ещё нет (первая установка).
	fresh bool
	// recovered — что пришлось восстановить из копии после обрыва записи (например, отключения питания).
	recovered []string
	// notes — что панель сама поменяла в настройках при обновлении.
	notes []string
}

// Notes возвращает описания изменений, внесённых в настройки при загрузке.
func (st *Store) Notes() []string {
	st.mu.RLock()
	defer st.mu.RUnlock()
	return append([]string(nil), st.notes...)
}

// Recovered возвращает описания файлов, которые были повреждены и восстановлены из копии.
func (st *Store) Recovered() []string {
	st.mu.RLock()
	defer st.mu.RUnlock()
	return append([]string(nil), st.recovered...)
}

// Fresh сообщает, что это первая установка: настройки ещё не сохранялись.
func (st *Store) Fresh() bool {
	st.mu.RLock()
	defer st.mu.RUnlock()
	return st.fresh
}

// Panel — параметры самой панели (не ядра).
// Вход по умолчанию выключен; если включён, проверяется пароль root (как для SSH).
type Panel struct {
	Listen      string `json:"listen"`
	AuthEnabled bool   `json:"auth_enabled"`
	Epoch       string `json:"epoch"` // меняется при включении/выключении входа и обнуляет все сессии
	// DNSIfacesDone — интерфейсы DNS уже подобраны; повторно не подбираем, чтобы не отменять выбор пользователя.
	DNSIfacesDone bool `json:"dns_ifaces_done,omitempty"`
	// APIKeyHash — SHA-256 ключа только для чтения (виджеты, приложения). Сам ключ не хранится: его видно один раз при создании.
	APIKeyHash string `json:"api_key_hash,omitempty"`
}

// Open читает настройки из каталога dir (создаёт при отсутствии).
func Open(dir string) (*Store, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	st := &Store{dir: dir}
	set := model.Default()
	spath := filepath.Join(dir, "settings.json")
	if b, err := os.ReadFile(spath); err == nil {
		if err := json.Unmarshal(b, set); err != nil {
			// Обрыв записи (отключение питания) оставляет пустой или неполный файл. Раньше панель после этого
			// не запускалась вовсе; теперь берём копию предыдущей версии, а испорченный файл сохраняем рядом.
			prev := model.Default()
			bb, berr := os.ReadFile(spath + ".bak")
			if berr != nil || json.Unmarshal(bb, prev) != nil {
				return nil, errors.New("settings.json повреждён: " + err.Error() + " (копия settings.json.bak недоступна или тоже повреждена)")
			}
			_ = os.Rename(spath, spath+".corrupt")
			_ = writeFile(spath, bb)
			set = prev
			st.recovered = append(st.recovered, "не удалось прочитать settings.json ("+err.Error()+"): восстановлена копия предыдущей версии, испорченный файл сохранён как settings.json.corrupt")
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	} else {
		st.fresh = true
	}
	if groups := set.Migrate(); len(groups) > 0 {
		st.notes = append(st.notes, fmt.Sprintf("интервал проверки изменён с 3 мин на 30 с у групп: %s. Вернуть можно в «Группы» → «Параметры проверки»", strings.Join(groups, ", ")))
	}
	set.Normalize()
	// Узлов подписок в ОЗУ на диске нет (там остались только их имена): ставим заглушки, пока подписка не скачана.
	set.AddPlaceholders()
	st.set = set

	ppath := filepath.Join(dir, "panel.json")
	if b, err := os.ReadFile(ppath); err == nil {
		var p Panel
		if err := json.Unmarshal(b, &p); err != nil {
			var prev Panel
			bb, berr := os.ReadFile(ppath + ".bak")
			if berr == nil && json.Unmarshal(bb, &prev) == nil {
				_ = os.Rename(ppath, ppath+".corrupt")
				_ = writeFile(ppath, bb)
				p = prev
				st.recovered = append(st.recovered, "не удалось прочитать panel.json ("+err.Error()+"): восстановлена копия предыдущей версии")
			} else {
				// копии нет: панель должна запуститься, иначе роутером нельзя управлять. Параметры панели сбрасываются
				// к начальным (вход выключен, доступ только из локальной сети) — включите вход заново в «Системе».
				_ = os.Rename(ppath, ppath+".corrupt")
				p = Panel{}
				st.recovered = append(st.recovered, "не удалось прочитать panel.json ("+err.Error()+"), копии нет: параметры панели сброшены, вход по паролю выключен — включите его снова в разделе «Система»")
			}
		}
		st.pnl = &p
	}
	return st, nil
}

// Dir — каталог данных.
func (st *Store) Dir() string { return st.dir }

// Get возвращает копию текущих настроек.
func (st *Store) Get() *model.Settings {
	st.mu.RLock()
	defer st.mu.RUnlock()
	return clone(st.set)
}

func clone(s *model.Settings) *model.Settings {
	b, _ := json.Marshal(s)
	var c model.Settings
	_ = json.Unmarshal(b, &c)
	c.Normalize()
	return &c
}

// Set сохраняет настройки (предыдущая версия остаётся в settings.json.bak).
//
// Узлы подписок в ОЗУ (Subscription.RAM) на диск не попадают: в файл идёт урезанная копия (Persistable), а в памяти
// узлы остаются. Эти узлы ведёт сервер, поэтому присланные страницей версии заменяются хранящимися в памяти
// (иначе страница, открытая до загрузки подписки, затёрла бы свежие узлы заглушками).
func (st *Store) Set(s *model.Settings) error {
	s = clone(s)
	st.mu.Lock()
	defer st.mu.Unlock()
	return st.saveLocked(s)
}

// Change меняет настройки и сохраняет их на диск, если fn вернула nil (так панель сама перезаписывает узлы обычных
// подписок). Правка делается над текущей копией под замком, поэтому не затирает то, что страница сохранила тем временем.
// Ошибка fn отменяет изменение.
func (st *Store) Change(fn func(*model.Settings) error) error {
	st.mu.Lock()
	defer st.mu.Unlock()
	c := clone(st.set)
	if err := fn(c); err != nil {
		return err
	}
	return st.saveLocked(c)
}

func (st *Store) saveLocked(s *model.Settings) error {
	s.ReplaceRAMNodes(st.set)
	b, err := json.MarshalIndent(s.Persistable(), "", "  ")
	if err != nil {
		return err
	}
	path := filepath.Join(st.dir, "settings.json")
	// копию делаем только из целого файла: иначе испорченный файл затёр бы последнюю хорошую копию
	if old, err := os.ReadFile(path); err == nil && json.Valid(old) {
		if bak, ok := scrubBackup(old, s); ok {
			_ = writeFile(path+".bak", bak)
		}
	}
	if err := writeFile(path, b); err != nil {
		return err
	}
	st.set, st.fresh = s, false
	return nil
}

// scrubBackup готовит содержимое settings.json.bak. Если подписку только что перевели в ОЗУ, в прежнем файле её узлы ещё
// лежат на диске — их нужно убрать и из копии, иначе «только в ОЗУ» было бы неправдой до следующего сохранения.
func scrubBackup(old []byte, next *model.Settings) ([]byte, bool) {
	var ramURLs []string
	for _, sub := range next.Subscriptions {
		if sub.RAM {
			ramURLs = append(ramURLs, sub.URL)
		}
	}
	if len(ramURLs) == 0 && !bytes.Contains(old, []byte(`"ram"`)) {
		return old, true
	}
	prev := model.Default()
	if err := json.Unmarshal(old, prev); err != nil {
		return nil, false // не разобрать — лучше остаться без копии, чем оставить на диске узлы
	}
	b, err := json.MarshalIndent(prev.Persistable(ramURLs...), "", "  ")
	if err != nil {
		return nil, false
	}
	return b, true
}

// Update меняет настройки только в памяти и на диск ничего не пишет: так панель подставляет узлы подписок в ОЗУ,
// скачанные при запуске или по расписанию. Изменение не переживёт перезапуск, и это то, что нужно.
func (st *Store) Update(fn func(*model.Settings) error) error {
	st.mu.Lock()
	defer st.mu.Unlock()
	c := clone(st.set)
	if err := fn(c); err != nil {
		return err
	}
	st.set = c
	return nil
}

// writeFile записывает файл так, чтобы он пережил внезапное отключение питания: данные сбрасываются на
// носитель до переименования, а после него сбрасывается и каталог. Без этого на флеш-памяти роутера после
// обрыва питания на месте файла нередко оказывался пустой.
func writeFile(path string, b []byte) error {
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return err
	}
	if d, err := os.Open(filepath.Dir(path)); err == nil { // не везде поддерживается: ошибку не считаем сбоем
		_ = d.Sync()
		d.Close()
	}
	return nil
}

// ---------- учётные данные панели ----------

// Panel возвращает параметры панели; при первом запуске создаёт их (вход выключен).
func (st *Store) Panel(defaultListen string) (Panel, error) {
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.pnl != nil && st.pnl.Epoch != "" {
		return *st.pnl, nil
	}
	np := Panel{Listen: defaultListen, Epoch: RandomToken(8)}
	if st.pnl != nil && st.pnl.Listen != "" { // panel.json от старой версии: сохраняем адрес, вход выключен
		np.Listen = st.pnl.Listen
	}
	if err := st.savePanelLocked(&np); err != nil {
		return Panel{}, err
	}
	st.pnl = &np
	return np, nil
}

func (st *Store) savePanelLocked(p *Panel) error {
	b, _ := json.MarshalIndent(p, "", "  ")
	path := filepath.Join(st.dir, "panel.json")
	if old, err := os.ReadFile(path); err == nil && json.Valid(old) {
		_ = writeFile(path+".bak", old)
	}
	return writeFile(path, b)
}

// SetAuth включает или выключает вход по паролю root. Смена состояния завершает все сессии.
func (st *Store) SetAuth(enabled bool) error {
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.pnl == nil {
		return errors.New("панель не инициализирована")
	}
	np := *st.pnl
	np.AuthEnabled = enabled
	np.Epoch = RandomToken(8)
	if err := st.savePanelLocked(&np); err != nil {
		return err
	}
	st.pnl = &np
	return nil
}

// SetListen меняет адрес прослушивания (вступит в силу после перезапуска).
func (st *Store) SetListen(addr string) error {
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.pnl == nil {
		return errors.New("панель не инициализирована")
	}
	np := *st.pnl
	np.Listen = addr
	if err := st.savePanelLocked(&np); err != nil {
		return err
	}
	st.pnl = &np
	return nil
}

// SetDNSIfacesDone отмечает, что интерфейсы DNS подобраны.
func (st *Store) SetDNSIfacesDone() error {
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.pnl == nil {
		return errors.New("панель не инициализирована")
	}
	np := *st.pnl
	np.DNSIfacesDone = true
	if err := st.savePanelLocked(&np); err != nil {
		return err
	}
	st.pnl = &np
	return nil
}

// SetAPIKey сохраняет хэш ключа только для чтения; пустая строка отзывает ключ.
func (st *Store) SetAPIKey(hash string) error {
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.pnl == nil {
		return errors.New("панель не инициализирована")
	}
	np := *st.pnl
	np.APIKeyHash = hash
	if err := st.savePanelLocked(&np); err != nil {
		return err
	}
	st.pnl = &np
	return nil
}

// HashAPIKey — хэш ключа для хранения и сравнения.
func HashAPIKey(key string) string {
	h := sha256.Sum256([]byte(key))
	return hex.EncodeToString(h[:])
}

// PanelInfo — текущие параметры без пароля.
func (st *Store) PanelInfo() Panel {
	st.mu.RLock()
	defer st.mu.RUnlock()
	if st.pnl == nil {
		return Panel{}
	}
	return *st.pnl
}

// RandomToken возвращает случайную строку из n байт (hex-кодирование).
func RandomToken(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
