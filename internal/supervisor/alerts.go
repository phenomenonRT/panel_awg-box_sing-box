package supervisor

// Уведомления об ошибках для колокольчика в шапке: последние alertsMax разных ошибок из журнала панели
// и ядра. Только в памяти — на флеш ничего не пишется, после перезапуска панели список пуст.

import (
	"regexp"
	"strings"
	"sync"
	"time"
)

const (
	alertsMax    = 15
	alertTextMax = 500
)

// Alert — одна ошибка; повторы той же ошибки увеличивают Count.
type Alert struct {
	ID     int64  `json:"id"`     // растёт с каждым появлением: по нему интерфейс отличает непрочитанные
	First  int64  `json:"first"`  // номер первого появления: всплывает только новая ошибка, не повтор
	Time   int64  `json:"time"`   // мс Unix, последнее появление
	Source string `json:"source"` // panel | core
	Text   string `json:"text"`
	Count  int    `json:"count"`
	key    string
}

// Alerts — список последних ошибок.
type Alerts struct {
	mu    sync.Mutex
	items []Alert // от старых к новым
	last  int64
}

var (
	coreErrorRe = regexp.MustCompile(`^(?:[+-]\d{4} \d{4}-\d\d-\d\d \d\d:\d\d:\d\d )?(?:ERROR|FATAL|PANIC)(?:\[\d+\])?\s*(?:\[\d+ [\d.]+[a-zµ]+\] )?(.+)`)
	// сообщения панели уровней не имеют: ошибки узнаются по словам
	panelErrorRe = regexp.MustCompile(`не работают все узлы протокола|диагноз узла|не удал|не передаёт данные|не пройдена|не сохранено|не отвечает|не помогли|падает слишком часто|ядро завершилось|перезапускаю|повторим автоматически|^брандмауэр: |^блокировка IPv6: |^набор «`)
	// что меняется от повтора к повтору: адрес назначения, имя в DNS-запросе, числа
	alertVarRe = regexp.MustCompile(`(connection to |for )\S+|\d+`)
)

// Add разбирает строку журнала и запоминает её, если это ошибка.
func (a *Alerts) Add(line string) {
	source, text := "panel", ""
	if rest, ok := strings.CutPrefix(line, "[panel] "); ok {
		if !panelErrorRe.MatchString(rest) {
			return
		}
		text = rest
	} else {
		// быстрый отсев: через эту функцию проходит каждая строка журнала ядра
		if !strings.Contains(line, "ERROR") && !strings.Contains(line, "FATAL") && !strings.Contains(line, "PANIC") {
			return
		}
		m := coreErrorRe.FindStringSubmatch(line)
		if m == nil {
			return
		}
		// ошибки открытия соединений идут сотнями при обрыве интернета: они собираются в «Соединениях»
		if IsConnFailure(m[1]) {
			return
		}
		source, text = "core", m[1]
	}
	if r := []rune(text); len(r) > alertTextMax {
		text = string(r[:alertTextMax]) + "…"
	}
	key := source + " " + alertVarRe.ReplaceAllString(text, "${1}#")

	a.mu.Lock()
	defer a.mu.Unlock()
	now := time.Now().UnixMilli()
	a.last = max(a.last+1, now)
	item := Alert{ID: a.last, First: a.last, Time: now, Source: source, Text: text, Count: 1, key: key}
	for i, old := range a.items {
		if old.key == key {
			item.Count, item.First = old.Count+1, old.First
			a.items = append(a.items[:i], a.items[i+1:]...)
			break
		}
	}
	a.items = append(a.items, item)
	if len(a.items) > alertsMax {
		a.items = a.items[len(a.items)-alertsMax:]
	}
}

// List возвращает ошибки от новых к старым.
func (a *Alerts) List() []Alert {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := make([]Alert, 0, len(a.items))
	for i := len(a.items) - 1; i >= 0; i-- {
		out = append(out, a.items[i])
	}
	return out
}

// Clear очищает список.
func (a *Alerts) Clear() {
	a.mu.Lock()
	a.items = nil
	a.mu.Unlock()
}
