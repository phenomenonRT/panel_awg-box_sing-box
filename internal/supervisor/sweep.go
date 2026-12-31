package supervisor

// Обход узлов по расписанию (включён по умолчанию; выключается в «Наблюдение»). Раз в N минут
// проверяется задержка каждого включённого узла групп (а при включённой проверке передачи данных — и загрузка). Не ответившему ставится отметка на два периода:
// группы «быстрый до сбоя» выбирают такие узлы в последнюю очередь (см. skip в failoverStep), а в интерфейсе
// они показываются в конце списка. Ответившему отметка, поставленная обходом, снимается. Порядок
// участников в настройках не меняется и на флеш-память ничего не пишется.

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"corepanel/internal/model"
	"corepanel/internal/stats"
)

// sweepFirst — когда после запуска ядра делать первый обход: узлам нужно время подняться.
const sweepFirst = 90 * time.Second

func (s *Supervisor) watchSweep(done <-chan struct{}) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		select {
		case <-done:
			cancel()
		case <-ctx.Done():
		}
	}()
	next := time.Now().Add(sweepFirst)
	t := time.NewTicker(10 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-done:
			return
		case <-t.C:
		}
		set := s.getSet()
		if set == nil || set.Monitor.SweepOff {
			next = time.Now().Add(sweepFirst)
			continue
		}
		if time.Now().Before(next) {
			continue
		}
		next = time.Now().Add(set.Monitor.SweepEvery())
		s.sweepOnce(ctx, set)
	}
}

// sweepOnce обходит узлы один раз и возвращает число не ответивших; -1, если обход не состоялся.
func (s *Supervisor) sweepOnce(ctx context.Context, set *model.Settings) int {
	targets := set.ScheduledTargets()
	if len(targets) == 0 {
		return -1
	}
	// ядро не отвечает — узлы тут ни при чём
	if err := clashGetJSON(ctx, set, "/version", 4096, &struct{}{}); err != nil {
		return -1
	}
	timeout := model.DelayTimeoutDefault
	type res struct {
		name  string
		ok    bool
		delay int
	}
	results := make([]res, len(targets))
	var wg sync.WaitGroup
	var gone atomic.Bool
	sem := make(chan struct{}, set.ConnLimit.ParallelChecks())
	for i, name := range targets {
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			r := res{name: name}
			for range 2 { // одна потерянная проверка — ещё не сбой
				d, err := clashDelay(ctx, set, name, interfaceRecoveryProbeURL, timeout)
				if err == nil {
					r.ok, r.delay = true, d
					break
				}
				if coreGone(err) {
					gone.Store(true)
				}
				if ctx.Err() != nil {
					return
				}
			}
			results[i] = r
		}()
	}
	wg.Wait()
	if ctx.Err() != nil {
		return -1
	}
	// ядро останавливали или перезапускали во время обхода: неудачи тут не от узлов
	if gone.Load() {
		s.Logs.Add("[panel] обход узлов: ядро переставало отвечать во время проверки — итоги не учитываю")
		return -1
	}
	var dead []string
	passed := 0
	for _, r := range results {
		if r.ok {
			passed++
		} else {
			dead = append(dead, r.name)
		}
	}
	// ни один не ответил: вернее всего, нет интернета на самом роутере, а не все узлы умерли разом
	if passed == 0 && len(results) > 1 {
		s.Logs.Add("[panel] обход узлов: не ответил ни один — похоже, нет связи у самого роутера; отметки не ставлю")
		return -1
	}
	ttl := 2 * set.Monitor.SweepEvery()
	for _, r := range results {
		s.Stats.Check(r.name, r.ok, r.delay)
		if r.ok {
			s.Stats.ClearSuspectIf(r.name, stats.WhyDown)
		} else {
			s.Stats.SetSuspect(r.name, ttl, stats.WhyDown)
		}
	}
	if len(dead) > 0 {
		sort.Strings(dead)
		shown := dead
		if len(shown) > 5 {
			shown = append(append([]string(nil), shown[:5]...), fmt.Sprintf("и ещё %d", len(dead)-5))
		}
		s.Logs.Add(fmt.Sprintf("[panel] обход узлов: не отвечают %d из %d (%s) — в группах они в последнюю очередь", len(dead), len(results), strings.Join(shown, ", ")))
	}
	if set.Monitor.DataCheck {
		var alive []string
		for _, r := range results {
			if r.ok {
				alive = append(alive, r.name)
			}
		}
		s.sweepData(ctx, set, alive)
	}
	s.protoHint(set, targets)
	return len(dead)
}

// sweepData скачивает файл только через те узлы, про которые это нужно выяснить (см. health.go): отмеченные
// как плохие и те, о которых давно ничего не известно. Узлы с настоящим трафиком не проверяются. По очереди,
// чтобы замеры не мешали друг другу.
func (s *Supervisor) sweepData(ctx context.Context, set *model.Settings, nodes []string) {
	var items []ScanItem
	var bad []string
	wasSuspect := map[string]bool{}
	for _, name := range nodes {
		suspect := s.Stats.IsSuspect(name)
		if set.ProbePort(name) == 0 || !s.health.needsProbe(name, suspect) {
			continue
		}
		r := s.probe(ctx, set, name)
		if ctx.Err() != nil {
			return
		}
		wasSuspect[name] = suspect
		items = append(items, ScanItem{Node: name, OK: r.OK, Skipped: r.Skipped, Error: r.Err})
		if !r.Skipped && !r.OK {
			bad = append(bad, name+": "+r.Err)
		}
	}
	if len(items) == 0 {
		return
	}
	note := s.finishScan(set, items)
	if note != "" {
		// не прошёл никто — возможно, недоступен сам адрес проверки; но у кого отметка уже была, тот её сохраняет
		for _, it := range items {
			if !it.Skipped && !it.OK && wasSuspect[it.Node] {
				s.markNoData(set, it.Node, it.Error)
			}
		}
		s.Logs.Add("[panel] обход узлов: " + note)
		return
	}
	if len(bad) > 0 {
		s.Logs.Add("[panel] обход узлов: данные через узел не идут или идут слишком медленно — " + strings.Join(bad, "; "))
	}
}
