package supervisor

// Оценка узлов по настоящему трафику, чтобы не качать тестовые файлы без нужды.
//
// Узел, через который только что шли данные с нормальной скоростью, проверять нечем: лучшее доказательство уже есть.
// Файл через узел скачивается только по поводу: скорость под нагрузкой резко упала, соединения встали,
// узел отмечен как плохой или про него давно ничего не известно.

import (
	"context"
	"fmt"
	"sync"
	"time"

	"corepanel/internal/model"
)

const (
	healthIdleRecheck = 6 * time.Hour    // простаивающий узел, про который всё в порядке, перепроверяется так редко
	healthFresh       = 30 * time.Minute // сколько настоящий трафик считается доказательством
	healthPeakTTL     = 10 * time.Minute // «недавно было быстро»
	healthSlowRounds  = 3                // столько опросов подряд (около 45 с) медленно — повод проверить
	healthCooldown    = 10 * time.Minute // не чаще одной проверки по подозрению на узел
	healthTrickle     = 0.005            // Мбит/с: меньше — это тишина, а не медленная передача
	healthCollapse    = 4                // «раньше было быстро»: во столько раз выше порога
	healthBigger      = 4                // во столько раз больше файл при проверке по подозрению
)

type nodeHealth struct {
	proven    time.Time // когда настоящий трафик в последний раз шёл быстрее порога
	checked   time.Time // когда узел в последний раз проверяли загрузкой
	peakAt    time.Time // когда скорость была заведомо высокой
	slow      int       // опросов подряд с медленной передачей
	triggered time.Time
}

type health struct {
	mu    sync.Mutex
	nodes map[string]*nodeHealth
}

func (h *health) node(name string) *nodeHealth {
	if h.nodes == nil {
		h.nodes = map[string]*nodeHealth{}
	}
	n := h.nodes[name]
	if n == nil {
		n = &nodeHealth{}
		h.nodes[name] = n
	}
	return n
}

// observe учитывает скорость узла за опрос; true — скорость обвалилась, узел стоит проверить загрузкой.
// Медленно само по себе не подозрительно (чат, музыка): подозрителен обвал после недавней быстрой передачи.
func (h *health) observe(name string, mbit, floor float64, now time.Time) bool {
	if floor <= 0 {
		return false
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	n := h.node(name)
	switch {
	case mbit >= floor:
		n.proven, n.slow = now, 0
		if mbit >= floor*healthCollapse {
			n.peakAt = now
		}
	case mbit < healthTrickle:
		n.slow = 0
	case now.Sub(n.peakAt) < healthPeakTTL:
		n.slow++
		if n.slow >= healthSlowRounds && now.Sub(n.triggered) >= healthCooldown {
			n.slow, n.triggered, n.proven = 0, now, time.Time{}
			return true
		}
	}
	return false
}

func (h *health) provenWithin(name string, d time.Duration) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return time.Since(h.node(name).proven) < d
}

func (h *health) checked(name string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.node(name).checked = time.Now()
}

// needsProbe: нужно ли при обходе качать файл через узел.
func (h *health) needsProbe(name string, suspect bool) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	n := h.node(name)
	switch {
	case suspect:
		return true // чтобы узел вернулся, как только заработает
	case time.Since(n.proven) < healthFresh:
		return false
	}
	return time.Since(n.checked) >= healthIdleRecheck
}

// confirmSlow проверяет узел, у которого обвалилась скорость, файлом покрупнее: ограничение нередко
// включается только после первых сотен килобайт.
func (s *Supervisor) confirmSlow(ctx context.Context, set *model.Settings, name string) {
	big := *set
	big.Monitor.ProbeKB = min(set.Monitor.KB()*healthBigger, model.MaxProbeKB)
	r := s.probe(ctx, &big, name)
	if r.Skipped || ctx.Err() != nil {
		return
	}
	if r.OK {
		s.Stats.ClearSuspect(name)
		return
	}
	s.markNoData(set, name, fmt.Sprintf("скорость под нагрузкой упала, и проверка это подтвердила: %s", r.Err))
}
