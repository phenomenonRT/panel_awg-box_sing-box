package supervisor

// Группа «Быстрый до сбоя» (тип failover). Готового режима в ядре нет: urltest либо всё время гонится
// за самым быстрым узлом, либо после сбоя берёт первый живой по порядку. Поэтому в конфиге это
// selector, а выбирает панель через Clash API: после запуска — узел с наименьшей задержкой, держит его,
// пока он отвечает, при сбое переходит на самый быстрый из отвечающих.
//
// «Быстрый без возврата» (failover_reserve) вдобавок откладывает упавшие узлы в резерв: даже поднявшись,
// они выбираются, только когда не отвечает ни один из остальных. Резерв живёт до перезапуска ядра.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"corepanel/internal/model"
)

// failoverRetry — повтор, пока ядро не отвечает или ни один узел не прошёл проверку.
const failoverRetry = 5 * time.Second

// failoverParallel — сколько узлов проверять одновременно (роутеры слабые).
const failoverParallel = 4

type failoverState struct {
	picked  bool            // первый выбор после запуска ядра сделан
	allDown bool            // о недоступности всех узлов уже написано в журнал
	reserve map[string]bool // упавшие во время работы (только failover_reserve)
	next    time.Time
}

func (s *Supervisor) watchFailover(done <-chan struct{}) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		select {
		case <-done:
			cancel()
		case <-ctx.Done():
		}
	}()
	states := map[string]*failoverState{}
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		select {
		case <-done:
			return
		case <-t.C:
		}
		set := s.getSet()
		if set == nil {
			continue
		}
		for _, g := range set.Groups {
			if g.Type != "failover" && g.Type != "failover_reserve" {
				continue
			}
			st := states[g.Name]
			if st == nil {
				st = &failoverState{}
				states[g.Name] = st
			}
			if time.Now().Before(st.next) {
				continue
			}
			wait := s.failoverStep(ctx, set, g, st)
			st.next = time.Now().Add(wait)
		}
	}
}

// failoverStep проверяет одну группу и возвращает паузу до следующей проверки.
func (s *Supervisor) failoverStep(ctx context.Context, set *model.Settings, g model.Group, st *failoverState) time.Duration {
	interval := time.Duration(g.Interval) * time.Second
	if interval < 10*time.Second {
		interval = 30 * time.Second
	}
	var group struct {
		Type string   `json:"type"`
		Now  string   `json:"now"`
		All  []string `json:"all"`
	}
	// ядро ещё не поднялось или работает со старым конфигом, где эта группа другого типа
	if err := clashCall(ctx, set, http.MethodGet, g.Name, "", nil, nil, &group); err != nil || !strings.EqualFold(group.Type, "selector") {
		return failoverRetry
	}
	testURL := g.URL
	if testURL == "" {
		testURL = interfaceRecoveryProbeURL
	}
	timeout := g.Timeout
	if timeout < model.DelayTimeoutMin || timeout > model.DelayTimeoutMax {
		timeout = model.DelayTimeoutDefault
	}

	// на «direct» не задерживаемся: он отвечает всегда, а нужен только пока лежат все узлы
	if st.picked && group.Now != "" && group.Now != "direct" {
		// одна потерянная проверка — ещё не сбой
		for range 2 {
			if _, err := clashDelay(ctx, set, group.Now, testURL, timeout); err == nil {
				delete(st.reserve, group.Now)
				st.allDown = false
				return interval
			}
		}
		if g.Type == "failover_reserve" && ctx.Err() == nil {
			if st.reserve == nil {
				st.reserve = map[string]bool{}
			}
			st.reserve[group.Now] = true
		}
	}

	best, delay, fromReserve := pickMember(ctx, set, group.All, group.Now, st.reserve, testURL, timeout)
	if ctx.Err() != nil {
		return interval
	}
	if best == "" {
		if !st.allDown {
			s.Logs.Add(fmt.Sprintf("[panel] группа %s: ни один узел не отвечает, повторяю проверку", g.Name))
			st.allDown = true
		}
		return failoverRetry
	}
	if best != group.Now {
		if err := clashCall(ctx, set, http.MethodPut, g.Name, "", nil, map[string]string{"name": best}, nil); err != nil {
			s.Logs.Add(fmt.Sprintf("[panel] группа %s: не удалось переключить на %s: %v", g.Name, best, err))
			return failoverRetry
		}
		why := "самый быстрый после запуска"
		switch {
		case fromReserve:
			why = "других рабочих нет, взят из резерва"
		case st.picked && group.Now == "direct":
			why = "узел снова отвечает"
		case st.picked:
			why = "узел " + group.Now + " не отвечает"
		}
		s.Logs.Add(fmt.Sprintf("[panel] группа %s: выбран узел %s (%d мс) — %s", g.Name, best, delay, why))
	}
	delete(st.reserve, best)
	st.picked, st.allDown = true, false
	return interval
}

// pickMember выбирает узел по очереди: сначала из не падавших, затем из резерва, затем текущий
// (вдруг поднялся) и только потом «direct» — он всегда быстрее VPN и годится лишь как запасной.
func pickMember(ctx context.Context, set *model.Settings, members []string, now string, reserve map[string]bool, testURL string, timeout int) (name string, delay int, fromReserve bool) {
	var fresh, held, current []string
	direct := false
	for _, m := range members {
		switch {
		case m == "direct":
			direct = true
		case !reserve[m]:
			fresh = append(fresh, m)
		case m != now:
			held = append(held, m)
		default:
			current = append(current, m)
		}
	}
	for i, tier := range [][]string{fresh, held, current} {
		if best, d := fastestMember(ctx, set, tier, testURL, timeout); best != "" {
			return best, d, i > 0
		}
	}
	if direct {
		if d, err := clashDelay(ctx, set, "direct", testURL, timeout); err == nil {
			return "direct", d, false
		}
	}
	return "", 0, false
}

// fastestMember — отвечающий участник с наименьшей задержкой.
func fastestMember(ctx context.Context, set *model.Settings, members []string, testURL string, timeout int) (string, int) {
	var (
		mu        sync.Mutex
		wg        sync.WaitGroup
		best      string
		bestDelay int
	)
	slots := make(chan struct{}, failoverParallel)
	for _, m := range members {
		wg.Add(1)
		slots <- struct{}{}
		go func() {
			defer func() { <-slots; wg.Done() }()
			d, err := clashDelay(ctx, set, m, testURL, timeout)
			if err != nil {
				return
			}
			mu.Lock()
			defer mu.Unlock()
			if best == "" || d < bestDelay {
				best, bestDelay = m, d
			}
		}()
	}
	wg.Wait()
	return best, bestDelay
}

// clashDelay — задержка выхода name в мс через Clash API ядра.
func clashDelay(ctx context.Context, set *model.Settings, name, testURL string, timeoutMS int) (int, error) {
	q := url.Values{"url": {testURL}, "timeout": {fmt.Sprint(timeoutMS)}}
	var res struct {
		Delay int `json:"delay"`
	}
	ctx, cancel := context.WithTimeout(ctx, time.Duration(timeoutMS+5000)*time.Millisecond)
	defer cancel()
	if err := clashCall(ctx, set, http.MethodGet, name, "/delay", q, nil, &res); err != nil {
		return 0, err
	}
	if res.Delay <= 0 {
		return 0, errors.New("проверка не получила ответ")
	}
	return res.Delay, nil
}

// clashCall обращается к /proxies/<name><suffix> ядра. 404 возвращается как errProbeSkipped.
func clashCall(ctx context.Context, set *model.Settings, method, name, suffix string, q url.Values, body, out any) error {
	host, port, err := net.SplitHostPort(strings.TrimSpace(set.General.Controller))
	if err != nil {
		return fmt.Errorf("неверный адрес контроллера: %w", err)
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "127.0.0.1"
	}
	u := &url.URL{Scheme: "http", Host: net.JoinHostPort(host, port), RawQuery: q.Encode()}
	u.Path = "/proxies/" + name + suffix
	u.RawPath = "/proxies/" + url.PathEscape(name) + suffix
	var payload io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		payload = bytes.NewReader(b)
	}
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
	}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), payload)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if secret := set.General.Secret; secret != "" {
		req.Header.Set("Authorization", "Bearer "+secret)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return errProbeSkipped
	}
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusNoContent {
		return fmt.Errorf("Clash API вернул HTTP %d", resp.StatusCode)
	}
	if out == nil {
		return nil
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(out)
}
