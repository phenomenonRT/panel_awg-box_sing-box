package subs

// Автообновление обычных подписок (узлы которых лежат в настройках, а не в ОЗУ). По умолчанию выключено
// (Update.SubsAutoHours = 0). Раз в заданное число часов подписка скачивается и сравнивается с сохранёнными узлами.
// Если изменился хотя бы один ключ: при включённой «перезаписи» (Update.SubsAutoWrite) узлы подставляются в
// настройки и сохраняются на диск, ядро перезапускается; иначе об изменении только пишется в журнал.
// Если ничего не изменилось, не пишется ни в журнал, ни на диск.

import (
	"context"
	"errors"
	"fmt"
	"time"

	"corepanel/internal/model"
)

const autoFirst = 5 * time.Minute // первая проверка после запуска панели: сеть успевает подняться

var errReportOnly = errors.New("только сообщить")

// autoStep проверяет подписки, у которых подошёл срок, и возвращает время следующей проверки (нулевое — проверять нечего).
func (m *Manager) autoStep(ctx context.Context) time.Time {
	set := m.St.Get()
	hours := set.Update.SubsAutoHours
	if hours <= 0 {
		m.mu.Lock()
		clear(m.auto)
		m.mu.Unlock()
		return time.Time{}
	}
	every := time.Duration(hours) * time.Hour
	var next time.Time
	for _, sub := range set.Subscriptions {
		if sub.RAM {
			continue
		}
		m.mu.Lock()
		last, seen := m.auto[sub.URL]
		if !seen {
			last = m.now().Add(autoFirst - every) // первая проверка через autoFirst
			m.auto[sub.URL] = last
		}
		m.mu.Unlock()
		due := last.Add(every)
		if !due.After(m.now()) {
			m.autoLoad(ctx, sub.URL)
			m.mu.Lock()
			m.auto[sub.URL] = m.now()
			m.mu.Unlock()
			due = m.now().Add(every)
		}
		if next.IsZero() || due.Before(next) {
			next = due
		}
	}
	return next
}

// autoLoad скачивает обычную подписку и применяет или только сообщает об изменении.
func (m *Manager) autoLoad(ctx context.Context, url string) {
	m.refresh.Lock()
	defer m.refresh.Unlock()
	set := m.St.Get()
	idx := set.SubIndex(url)
	if idx < 0 || set.Subscriptions[idx].RAM {
		return
	}
	sub := set.Subscriptions[idx]
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	got, err := m.Fetch(ctx, url, Agents(sub.UserAgent))
	if err != nil {
		m.log("подписка «%s»: автообновление не удалось (%v)", title(sub), err)
		return
	}
	var changed, write bool
	var notes []string
	var before, after int
	err = m.St.Change(func(c *model.Settings) error {
		i := c.SubIndex(url)
		if i < 0 || c.Subscriptions[i].RAM {
			return errors.New("подписка исчезла или переведена в ОЗУ")
		}
		before = len(c.Subscriptions[i].Nodes)
		fp := fingerprint(c, i)
		r, err := Merge(c, i, got.Result)
		if err != nil {
			return err
		}
		after = r.Count
		notes = c.PruneRefs()
		changed = fp != fingerprint(c, i) || len(notes) > 0
		write = c.Update.SubsAutoWrite
		if !changed || !write {
			return errReportOnly // на диск не пишем
		}
		return nil
	})
	if err != nil && !errors.Is(err, errReportOnly) {
		m.log("подписка «%s»: автообновление не удалось (%v)", title(sub), err)
		return
	}
	switch {
	case !changed:
	case !write:
		m.log("подписка «%s» изменилась (узлов было %d, стало %d), настройки не перезаписаны: включите «Перезаписывать» или нажмите «Обновить подписки»", title(sub), before, after)
	default:
		for _, n := range notes {
			m.log("подписка обновилась, исчезнувшие узлы убраны из настроек: %s", n)
		}
		m.log("подписка «%s» изменилась и перезаписана в настройках (узлов было %d, стало %d)", title(sub), before, after)
		if m.Changed != nil {
			m.Changed(fmt.Sprintf("подписка «%s» обновилась", title(sub)))
		}
	}
}
