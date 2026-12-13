package server

import (
	"net/netip"
	"strings"
	"sync"
	"time"
)

// Ограничитель подбора пароля root. Попытка засчитывается ДО проверки пароля, поэтому пачка
// параллельных запросов не обходит лимит (раньше все они проходили проверку «не заблокирован»).
// Верный пароль или невозможность проверить (нет shadow) попытку возвращают.
const (
	guardFree      = 5                // попыток с одного адреса до первой блокировки
	guardStep      = 10 * time.Second // блокировка растёт на столько за каждую следующую попытку
	guardMax       = 15 * time.Minute
	guardGlobalMax = 30 // попыток в минуту со всех адресов вместе: защита от подбора с множества адресов
	guardIdle      = time.Hour
	guardKeep      = 512 // сколько адресов помнить; лишнее забываем
)

type failure struct {
	n           int
	until, last time.Time
}

type guard struct {
	mu       sync.Mutex
	now      func() time.Time
	ips      map[string]*failure
	winStart time.Time
	winN     int
}

func newGuard() *guard { return &guard{now: time.Now, ips: map[string]*failure{}} }

// guardKey склеивает IPv6-адреса одной сети /64: иначе у клиента их миллиарды и лимит не работает.
func guardKey(ip string) string {
	a, err := netip.ParseAddr(strings.Split(ip, "%")[0])
	if err != nil {
		return ip
	}
	a = a.Unmap()
	if a.Is6() {
		if p, err := a.Prefix(64); err == nil {
			return p.String()
		}
	}
	return a.String()
}

// begin занимает попытку. Если нельзя — возвращает, сколько ждать.
func (g *guard) begin(ip string) (time.Duration, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.now()
	g.purge(now)
	k := guardKey(ip)
	f := g.ips[k]
	if f != nil && now.Before(f.until) {
		return f.until.Sub(now), false
	}
	if now.Sub(g.winStart) >= time.Minute {
		g.winStart, g.winN = now, 0
	}
	if g.winN >= guardGlobalMax {
		return g.winStart.Add(time.Minute).Sub(now), false
	}
	g.winN++
	if f == nil {
		f = &failure{}
		g.ips[k] = f
	}
	f.n++
	f.last = now
	if f.n >= guardFree {
		d := time.Duration(f.n) * guardStep
		if d > guardMax {
			d = guardMax
		}
		f.until = now.Add(d)
	}
	return 0, true
}

// success: пароль верный — адрес снова чист.
func (g *guard) success(ip string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	delete(g.ips, guardKey(ip))
	if g.winN > 0 {
		g.winN--
	}
}

// refund возвращает попытку, которая не была попыткой угадать пароль.
func (g *guard) refund(ip string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.winN > 0 {
		g.winN--
	}
	k := guardKey(ip)
	f := g.ips[k]
	if f == nil {
		return
	}
	if f.n--; f.n <= 0 {
		delete(g.ips, k)
		return
	}
	if f.n < guardFree {
		f.until = time.Time{}
	}
}

// purge забывает давно неактивные адреса, чтобы таблица не росла вечно.
func (g *guard) purge(now time.Time) {
	if len(g.ips) < 64 {
		return
	}
	for k, f := range g.ips {
		if now.After(f.until) && now.Sub(f.last) > guardIdle {
			delete(g.ips, k)
		}
	}
	for k := range g.ips { // всё ещё слишком много (идёт перебор с массы адресов) — оставляем только заблокированные
		if len(g.ips) <= guardKeep {
			break
		}
		if !now.Before(g.ips[k].until) {
			delete(g.ips, k)
		}
	}
}
