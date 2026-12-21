package subs

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"time"

	"corepanel/internal/dlnet"
	"corepanel/internal/importer"
	"corepanel/internal/model"
	"corepanel/internal/store"
)

// Manager ведёт подписки в ОЗУ: при запуске панели восстанавливает их из временной копии или скачивает, повторяет
// попытки, пока не получится, обновляет по расписанию и сообщает, когда узлы изменились. На флеш-память он не пишет
// ничего: узлы подставляются в настройки только в памяти (store.Update), а снимки лежат во временном каталоге.
type Manager struct {
	St  *store.Store
	Dir string // временный каталог снимков (ОЗУ)

	// Fetch скачивает подписку. По умолчанию — через транспорт «Загрузок» (напрямую, через прокси, ядро или интерфейс).
	Fetch func(ctx context.Context, address string, agents []string) (Fetched, error)
	// Changed вызывается, когда набор узлов изменился: работающее ядро нужно перезапустить с новыми узлами.
	Changed func(reason string)
	// Log — сообщение в журнал панели (ошибки попадают и в колокольчик).
	Log func(msg string)

	Now func() time.Time

	// StaleAfter — копия во временном каталоге, которая моложе, при запуске заново не скачивается (панель могли просто
	// перезапустить при обновлении, а провайдера не стоит дёргать при каждом перезапуске).
	StaleAfter time.Duration
	// PrimeEvery — пауза между попытками при запуске.
	PrimeEvery time.Duration
	// Backoff — паузы между повторами после неудачи; последняя повторяется до успеха.
	Backoff []time.Duration

	mu      sync.Mutex
	state   map[string]*entry
	kick    chan struct{}
	refresh sync.Mutex           // одна загрузка за раз
	auto    map[string]time.Time // обычные подписки: когда проверены в последний раз
}

type entry struct {
	raw       *snapshot
	fromCache bool // узлы взяты из снимка, свежие с сервера ещё не скачивали
	err       string
	retryAt   time.Time
	fails     int
	busy      bool
	sig       string // с какими настройками подписки (фильтр, заголовок) собраны узлы
	count     int
}

// State — состояние подписки в ОЗУ для интерфейса.
type State struct {
	URL       string            `json:"url"`
	Loaded    bool              `json:"loaded"`
	FromCache bool              `json:"from_cache,omitempty"`
	At        int64             `json:"at,omitempty"`       // когда скачано (Unix, секунды)
	Count     int               `json:"count"`              // узлов в подписке после фильтра
	Error     string            `json:"error,omitempty"`    // последняя ошибка
	RetryAt   int64             `json:"retry_at,omitempty"` // когда следующая попытка
	Busy      bool              `json:"busy,omitempty"`
	Info      *importer.SubInfo `json:"info,omitempty"`
}

func New(st *store.Store, dir string) *Manager {
	m := &Manager{St: st, Dir: dir, Now: time.Now, StaleAfter: 10 * time.Minute,
		PrimeEvery: 5 * time.Second,
		Backoff:    []time.Duration{15 * time.Second, 30 * time.Second, time.Minute, 2 * time.Minute, 5 * time.Minute, 10 * time.Minute},
		state:      map[string]*entry{}, auto: map[string]time.Time{}, kick: make(chan struct{}, 1)}
	m.Fetch = func(ctx context.Context, address string, agents []string) (Fetched, error) {
		tr, err := dlnet.Transport(st.Get().Download)
		if err != nil {
			return Fetched{}, err
		}
		return Fetch(ctx, &http.Client{Transport: tr}, address, agents)
	}
	return m
}

func (m *Manager) log(format string, a ...any) {
	if m.Log != nil {
		m.Log(fmt.Sprintf(format, a...))
	}
}

func (m *Manager) now() time.Time {
	if m.Now != nil {
		return m.Now()
	}
	return time.Now()
}

func (m *Manager) wake() {
	select {
	case m.kick <- struct{}{}:
	default:
	}
}

// signature — от чего зависит набор узлов подписки: фильтр и ядро (что оно умеет).
func signature(set *model.Settings, sub model.Subscription) string {
	b, _ := json.Marshal([]any{sub.Filter, set.Core})
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:6])
}

func (m *Manager) ramSubs() (*model.Settings, []model.Subscription) {
	set := m.St.Get()
	var out []model.Subscription
	for _, s := range set.Subscriptions {
		if s.RAM {
			out = append(out, s)
		}
	}
	return set, out
}

func (m *Manager) entryFor(url string) *entry {
	e := m.state[url]
	if e == nil {
		e = &entry{}
		m.state[url] = e
	}
	return e
}

// Restore подставляет в настройки узлы из снимков во временном каталоге: после перезапуска панели они появляются сразу.
func (m *Manager) Restore() {
	_, subs := m.ramSubs()
	for _, sub := range subs {
		snap, ok := m.loadSnapshot(sub.URL)
		if !ok {
			continue
		}
		if _, err := m.merge(sub.URL, snap.Result); err != nil {
			m.log("подписка в ОЗУ: снимок не подошёл (%v), скачаю заново", err)
			continue
		}
		m.mu.Lock()
		e := m.entryFor(sub.URL)
		s := snap
		e.raw, e.fromCache = &s, true
		m.mu.Unlock()
	}
}

// merge подставляет результат в настройки (только в памяти) и возвращает, изменился ли набор узлов.
func (m *Manager) merge(url string, res importer.Result) (changed bool, err error) {
	var notes []string
	var count int
	var sig string
	err = m.St.Update(func(set *model.Settings) error {
		idx := set.SubIndex(url)
		if idx < 0 || !set.Subscriptions[idx].RAM {
			return errors.New("подписка больше не в ОЗУ")
		}
		before := fingerprint(set, idx)
		r, err := Merge(set, idx, res)
		if err != nil {
			return err
		}
		count = r.Count
		sig = signature(set, set.Subscriptions[idx])
		notes = set.PruneRefs()
		changed = before != fingerprint(set, idx) || len(notes) > 0
		return nil
	})
	if err != nil {
		return false, err
	}
	for _, n := range notes {
		m.log("подписка обновилась, исчезнувшие узлы убраны из настроек: %s", n)
	}
	m.mu.Lock()
	e := m.entryFor(url)
	e.count, e.sig = count, sig
	m.mu.Unlock()
	return changed, nil
}

// fingerprint — отпечаток узлов подписки и состава её группы: по нему видно, что ядру нужен перезапуск.
func fingerprint(set *model.Settings, idx int) string {
	sub := set.Subscriptions[idx]
	names := map[string]bool{}
	for _, r := range sub.Nodes {
		names[r.NodeName] = true
	}
	var nodes []model.Node
	for _, n := range set.Nodes {
		if names[n.Name] {
			nodes = append(nodes, n)
		}
	}
	var members []string
	for _, g := range set.Groups {
		if g.Name == sub.Group {
			members = g.Members
		}
	}
	b, _ := json.Marshal([]any{nodes, sub.Nodes, members})
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:8])
}

// load скачивает подписку и подставляет в настройки. Одновременно выполняется одна загрузка.
func (m *Manager) load(ctx context.Context, url string, quiet bool) error {
	m.refresh.Lock()
	defer m.refresh.Unlock()
	set := m.St.Get()
	idx := set.SubIndex(url)
	if idx < 0 || !set.Subscriptions[idx].RAM {
		return errors.New("подписки нет среди работающих в ОЗУ")
	}
	sub := set.Subscriptions[idx]
	m.mu.Lock()
	m.entryFor(url).busy = true
	m.mu.Unlock()
	defer func() {
		m.mu.Lock()
		m.entryFor(url).busy = false
		m.mu.Unlock()
	}()

	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	got, err := m.Fetch(ctx, url, Agents(sub.UserAgent))
	var changed bool
	if err == nil {
		changed, err = m.merge(url, got.Result)
	}
	m.mu.Lock()
	e := m.entryFor(url)
	if err != nil {
		e.err = err.Error()
		if quiet { // повторы при запуске: пишем один итог в конце, а не по строке на каждую попытку
			m.mu.Unlock()
			return err
		}
		e.fails++
		e.retryAt = m.now().Add(m.backoff(e.fails))
		retry := e.retryAt.Sub(m.now())
		m.mu.Unlock()
		m.log("подписка «%s»: не удалось обновить (%v); повторим через %s", title(sub), err, retry.Round(time.Second))
		return err
	}
	snap := snapshot{URL: url, At: m.now().Unix(), UserAgent: got.UserAgent, Result: got.Result}
	e.raw, e.fromCache, e.err, e.fails, e.retryAt = &snap, false, "", 0, time.Time{}
	m.mu.Unlock()
	m.saveSnapshot(snap)
	if changed {
		m.log("подписка «%s»: загружено узлов — %d (в ОЗУ)", title(sub), m.count(url))
		if m.Changed != nil {
			m.Changed(fmt.Sprintf("подписка «%s» обновилась", title(sub)))
		}
	}
	return nil
}

func (m *Manager) count(url string) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.entryFor(url).count
}

func (m *Manager) backoff(fails int) time.Duration {
	if len(m.Backoff) == 0 {
		return time.Minute
	}
	if fails < 1 {
		fails = 1
	}
	if fails > len(m.Backoff) {
		fails = len(m.Backoff)
	}
	return m.Backoff[fails-1]
}

func title(sub model.Subscription) string {
	if sub.Group != "" {
		return sub.Group
	}
	return sub.URL
}

// Prime перед запуском ядра даёт подпискам, которых нет в снимках, шанс скачаться: так ядро стартует сразу с узлами
// и его не придётся перезапускать. Сеть после загрузки роутера поднимается не сразу, поэтому попытки повторяются до
// исчерпания времени; не успели — ядро стартует как есть (группа подписки временно ведёт в direct), а загрузка продолжится в фоне.
func (m *Manager) Prime(ctx context.Context, budget time.Duration) {
	deadline := m.now().Add(budget)
	for {
		_, subs := m.ramSubs()
		pending := 0
		for _, sub := range subs {
			m.mu.Lock()
			e := m.entryFor(sub.URL)
			have := e.raw != nil
			m.mu.Unlock()
			if have {
				continue
			}
			pending++
			attemptCtx, cancel := context.WithDeadline(ctx, deadline)
			err := m.load(attemptCtx, sub.URL, true)
			cancel()
			if err == nil {
				pending--
			}
		}
		if pending == 0 || ctx.Err() != nil || !m.now().Before(deadline) {
			if pending > 0 {
				m.primeFailed(subs)
			}
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(m.PrimeEvery):
		}
	}
}

// primeFailed пишет в журнал итог запуска: какие подписки не скачались, и назначает повтор.
func (m *Manager) primeFailed(subs []model.Subscription) {
	for _, sub := range subs {
		m.mu.Lock()
		e := m.entryFor(sub.URL)
		if e.raw != nil {
			m.mu.Unlock()
			continue
		}
		e.fails++
		e.retryAt = m.now().Add(m.backoff(e.fails))
		msg := e.err
		m.mu.Unlock()
		m.log("подписка «%s» не скачалась при запуске (%s): группа временно ведёт в direct; продолжу в фоне", title(sub), msg)
	}
}

// due возвращает, когда подписку пора скачивать; нулевое время — не нужно.
func (m *Manager) due(set *model.Settings, sub model.Subscription) time.Time {
	m.mu.Lock()
	defer m.mu.Unlock()
	e := m.entryFor(sub.URL)
	if e.raw == nil {
		if e.retryAt.IsZero() {
			return m.now()
		}
		return e.retryAt
	}
	if e.err != "" && !e.retryAt.IsZero() {
		return e.retryAt
	}
	at := time.Unix(e.raw.At, 0)
	if e.fromCache && m.now().Sub(at) >= m.StaleAfter {
		return m.now()
	}
	if h := set.Update.SubsHours; h > 0 {
		return at.Add(time.Duration(h) * time.Hour)
	}
	return time.Time{}
}

// Run в фоне скачивает подписки в ОЗУ: сразу, если их ещё нет; повторяет после неудач; обновляет по расписанию.
func (m *Manager) Run(ctx context.Context) {
	for {
		set, subs := m.ramSubs()
		var next time.Time
		for _, sub := range subs {
			d := m.due(set, sub)
			if d.IsZero() {
				continue
			}
			if !d.After(m.now()) {
				_ = m.load(ctx, sub.URL, false)
				d = m.due(set, sub)
				if d.IsZero() {
					continue
				}
			}
			if next.IsZero() || d.Before(next) {
				next = d
			}
		}
		if d := m.autoStep(ctx); !d.IsZero() && (next.IsZero() || d.Before(next)) {
			next = d
		}
		wait := time.Hour
		if !next.IsZero() {
			wait = next.Sub(m.now())
			if wait < time.Second {
				wait = time.Second
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-m.kick:
		case <-time.After(wait):
		}
	}
}

// Refresh скачивает подписку (или все подписки в ОЗУ, если адрес пустой) прямо сейчас.
func (m *Manager) Refresh(ctx context.Context, url string) error {
	_, subs := m.ramSubs()
	var errs []error
	found := false
	for _, sub := range subs {
		if url != "" && sub.URL != url {
			continue
		}
		found = true
		if err := m.load(ctx, sub.URL, false); err != nil {
			errs = append(errs, fmt.Errorf("«%s»: %w", title(sub), err))
		}
	}
	if url != "" && !found {
		return errors.New("эта подписка не в ОЗУ или не сохранена: сохраните настройки")
	}
	return errors.Join(errs...)
}

// Sync сверяет состояние с сохранёнными настройками: убирает снимки подписок, которые удалены или вернулись в
// обычный режим, пересобирает узлы, если изменился фильтр, и ставит на загрузку те, которых ещё нет. Вызывается после
// каждого сохранения настроек.
func (m *Manager) Sync() {
	set, subs := m.ramSubs()
	want := map[string]bool{}
	for _, s := range subs {
		want[s.URL] = true
	}
	m.mu.Lock()
	for url := range m.state {
		if !want[url] {
			delete(m.state, url)
			m.dropSnapshot(url)
		}
	}
	m.mu.Unlock()
	need := false
	for _, sub := range subs {
		m.mu.Lock()
		e := m.entryFor(sub.URL)
		raw, sig := e.raw, e.sig
		m.mu.Unlock()
		if raw == nil {
			need = true // только что включили ОЗУ: скачиваем свежую копию
			continue
		}
		if sig != "" && sig != signature(set, sub) {
			// Узлы пересобираются из того, что уже скачано. Перезапуск ядра не нужен: страница после сохранения сама
			// предлагает «Применить».
			if _, err := m.merge(sub.URL, raw.Result); err != nil {
				m.log("подписка «%s»: фильтр не подошёл (%v)", title(sub), err)
			}
		}
	}
	_ = need
	m.wake() // и расписание автообновления обычных подписок могло измениться
}

// States возвращает состояние подписок в ОЗУ в порядке настроек.
func (m *Manager) States() []State {
	_, subs := m.ramSubs()
	out := make([]State, 0, len(subs))
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, sub := range subs {
		e := m.entryFor(sub.URL)
		st := State{URL: sub.URL, Loaded: e.raw != nil, FromCache: e.fromCache, Count: e.count, Error: e.err, Busy: e.busy}
		if e.raw != nil {
			st.At = e.raw.At
			st.Info = e.raw.Result.Info
		}
		if !e.retryAt.IsZero() {
			st.RetryAt = e.retryAt.Unix()
		}
		out = append(out, st)
	}
	return out
}
