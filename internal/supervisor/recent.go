package supervisor

// «Последние соединения»: куда недавно ходил трафик, через что (VPN или напрямую) и чем закончилось.
// Источники: список соединений Clash API ядра (успешные) и ошибки открытия соединений из журнала ядра
// («open connection to … using outbound/direct … no route to host»). Такие ошибки идут сотнями при обрыве
// интернета, поэтому в колокольчик они не попадают, а собираются здесь, по одной строке на адрес.
// Только в памяти: на флеш ничего не пишется.

import (
	"fmt"
	"net"
	"regexp"
	"strings"
	"sync"
	"time"
)

const (
	recentMax     = 60 // всего хранится; интерфейс показывает последние 30 или только ошибки
	recentErrText = 200
)

// Conn — одна строка списка: один адрес назначения с одним исходом.
type Conn struct {
	Dest    string `json:"dest"`           // домен, если ядро его знало, иначе IP
	IP      string `json:"ip,omitempty"`   // адрес назначения
	Port    string `json:"port,omitempty"` //
	Via     string `json:"via"`            // direct | proxy
	Out     string `json:"out,omitempty"`  // имя узла или группы (для proxy) либо direct
	Rule    string `json:"rule,omitempty"` // какое правило сработало, как его назвало ядро
	OK      bool   `json:"ok"`
	Error   string `json:"error,omitempty"` // понятное объяснение
	Raw     string `json:"raw,omitempty"`   // исходная ошибка ядра
	Count   int    `json:"count"`
	Time    int64  `json:"time"`  // мс Unix, последнее появление
	First   int64  `json:"first"` // мс Unix, первое появление
	key     string
	ordinal int64
}

// Recent — список последних соединений.
type Recent struct {
	mu    sync.Mutex
	items []Conn // от старых к новым
	seq   int64
}

// open connection to 95.163.218.220:443 using outbound/direct[direct]: dial tcp …: connect: no route to host
var connFailRe = regexp.MustCompile(`open connection to (\S+) using outbound/([^\[\s]+)\[([^\]]*)\]: (.+)$`)

// IsConnFailure: строка журнала — ошибка открытия соединения (её разберёт Recent, колокольчик её пропускает).
func IsConnFailure(line string) bool {
	return strings.Contains(line, "open connection to ") && connFailRe.MatchString(line)
}

// connErrorText переводит типичные ошибки в понятные слова.
func connErrorText(raw string) string {
	l := strings.ToLower(raw)
	switch {
	case strings.Contains(l, "no route to host"):
		return "нет маршрута до адреса (интернет пропал или адрес недоступен)"
	case strings.Contains(l, "network is unreachable"):
		return "сеть недоступна (нет подключения к интернету)"
	case strings.Contains(l, "i/o timeout"), strings.Contains(l, "deadline exceeded"), strings.Contains(l, "timed out"):
		return "нет ответа за отведённое время"
	case strings.Contains(l, "connection refused"):
		return "адрес отклонил соединение"
	case strings.Contains(l, "connection reset"):
		return "соединение сброшено"
	case strings.Contains(l, "missing default interface"):
		return "у роутера нет основного интерфейса (интернет ещё не поднялся)"
	}
	return ""
}

// AddLog разбирает строку журнала ядра; ошибки открытия соединений запоминает.
func (r *Recent) AddLog(line string) {
	if !strings.Contains(line, "open connection to ") {
		return
	}
	m := connFailRe.FindStringSubmatch(line)
	if m == nil {
		return
	}
	host, port, err := net.SplitHostPort(m[1])
	if err != nil {
		host, port = m[1], ""
	}
	raw := m[4]
	if rs := []rune(raw); len(rs) > recentErrText {
		raw = string(rs[:recentErrText]) + "…"
	}
	via := "proxy"
	if m[2] == "direct" {
		via = "direct"
	}
	c := Conn{Dest: host, IP: host, Port: port, Via: via, Out: m[2], Error: connErrorText(raw), Raw: raw}
	if net.ParseIP(host) == nil {
		c.IP = ""
	}
	r.add(c)
}

func (r *Recent) add(c Conn) {
	now := time.Now().UnixMilli()
	c.key = fmt.Sprintf("%s|%s|%s|%v", c.Dest, c.Port, c.Via, c.OK)
	r.mu.Lock()
	defer r.mu.Unlock()
	r.seq++
	c.ordinal = r.seq
	c.Time, c.First, c.Count = now, now, 1
	for i, old := range r.items {
		if old.key == c.key {
			c.Count, c.First = old.Count+1, old.First
			if c.Rule == "" {
				c.Rule = old.Rule
			}
			r.items = append(r.items[:i], r.items[i+1:]...)
			break
		}
	}
	r.items = append(r.items, c)
	for len(r.items) > recentMax {
		// первыми вытесняются старые успешные: ошибки важнее и держатся дольше
		drop := 0
		for i, it := range r.items {
			if it.OK {
				drop = i
				break
			}
		}
		r.items = append(r.items[:drop], r.items[drop+1:]...)
	}
}

// Seen запоминает успешное соединение из Clash API (повторное увеличивает счётчик только при новом соединении).
func (r *Recent) Seen(dest, ip, port, out, rule string, direct bool) {
	if dest == "" {
		dest = ip
	}
	if dest == "" {
		return
	}
	via := "proxy"
	if direct {
		via = "direct"
	}
	r.add(Conn{Dest: dest, IP: ip, Port: port, Via: via, Out: out, Rule: rule, OK: true})
}

// List возвращает список от новых к старым.
func (r *Recent) List() []Conn {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]Conn, 0, len(r.items))
	for i := len(r.items) - 1; i >= 0; i-- {
		out = append(out, r.items[i])
	}
	return out
}
