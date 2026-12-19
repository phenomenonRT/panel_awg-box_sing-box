package supervisor

// «Ошибки соединений»: что не удалось открыть ядру — адрес, через какой выход (напрямую или узел) и почему.
// Источник — журнал ядра («open connection to … using outbound/direct[direct]: dial tcp …: no route to host»).
// При обрыве интернета таких строк сотни, поэтому в колокольчик они не попадают, а собираются здесь:
// одна строка на адрес и выход со счётчиком повторов. Только в памяти: на флеш ничего не пишется.

import (
	"net"
	"regexp"
	"strings"
	"sync"
	"time"
)

const (
	connErrMax  = 30
	connErrText = 200
)

// Виды ошибок: по ним интерфейс отличает обрыв интернета (адрес тут ни при чём) от проблем с одним адресом.
const (
	ConnKindNet     = "net"     // нет маршрута, сеть недоступна: у роутера нет интернета
	ConnKindTimeout = "timeout" // нет ответа за отведённое время
	ConnKindRefused = "refused" // адрес отклонил соединение
	ConnKindReset   = "reset"   // соединение сброшено
	ConnKindOther   = "other"
)

// ConnError — одна строка списка: адрес, выход и причина.
type ConnError struct {
	Dest  string `json:"dest"`           // адрес, как он записан в ошибке ядра
	IP    string `json:"ip,omitempty"`   // он же, если это IP
	Port  string `json:"port,omitempty"` //
	Via   string `json:"via"`            // direct | proxy
	Out   string `json:"out"`            // direct либо имя узла или группы
	Kind  string `json:"kind"`
	Error string `json:"error,omitempty"` // понятная причина
	Raw   string `json:"raw"`             // исходная ошибка ядра
	Count int    `json:"count"`
	Time  int64  `json:"time"`  // мс Unix, последнее появление
	First int64  `json:"first"` // мс Unix, первое появление
	// ниже — из DNS-журнала панели, если он включён и запрос помнится
	Domain string `json:"domain,omitempty"` // какое имя разрешилось в этот адрес
	Client string `json:"client,omitempty"` // какое устройство его спрашивало
	key    string
}

// ConnErrors — список последних ошибок соединений.
type ConnErrors struct {
	mu    sync.Mutex
	items []ConnError // от старых к новым
}

// open connection to 95.163.218.220:443 using outbound/direct[direct]: dial tcp …: connect: no route to host
var connFailRe = regexp.MustCompile(`open connection to (\S+) using outbound/([^\[\s]+)\[([^\]]*)\]: (.+)$`)

// listen packet connection using  using outbound/direct[direct]: listen udp4 :0: no route to internet
// (UDP-сокет не открылся: адреса назначения в такой ошибке нет; ядро само задваивает «using»)
var udpFailRe = regexp.MustCompile(`listen packet connection using\s+(?:using\s+)?outbound/([^\[\s]+)\[([^\]]*)\]: (.+)$`)

// udpDest — как подписана строка без адреса назначения.
const udpDest = "UDP-соединение (адрес не указан)"

// IsConnFailure: строка журнала — ошибка открытия соединения (её разберёт ConnErrors, колокольчик её пропускает).
func IsConnFailure(line string) bool {
	return (strings.Contains(line, "open connection to ") && connFailRe.MatchString(line)) ||
		(strings.Contains(line, "listen packet connection") && udpFailRe.MatchString(line))
}

// connErrorKind переводит типичные ошибки в вид и понятные слова.
func connErrorKind(raw string) (kind, text string) {
	l := strings.ToLower(raw)
	switch {
	case strings.Contains(l, "no route to host"), strings.Contains(l, "no route to internet"):
		return ConnKindNet, "нет маршрута до адреса: у роутера пропал интернет либо адрес недоступен"
	case strings.Contains(l, "network is unreachable"):
		return ConnKindNet, "сеть недоступна: у роутера нет подключения к интернету"
	case strings.Contains(l, "missing default interface"):
		return ConnKindNet, "у роутера нет основного интерфейса: интернет ещё не поднялся"
	case strings.Contains(l, "i/o timeout"), strings.Contains(l, "deadline exceeded"), strings.Contains(l, "timed out"):
		return ConnKindTimeout, "нет ответа за отведённое время: адрес не отвечает или блокируется"
	case strings.Contains(l, "connection refused"):
		return ConnKindRefused, "адрес отклонил соединение"
	case strings.Contains(l, "connection reset"):
		return ConnKindReset, "соединение сброшено"
	}
	return ConnKindOther, ""
}

// AddLog разбирает строку журнала ядра; ошибки открытия соединений запоминает.
func (e *ConnErrors) AddLog(line string) {
	var host, port, out, raw string
	switch {
	case strings.Contains(line, "open connection to "):
		m := connFailRe.FindStringSubmatch(line)
		if m == nil {
			return
		}
		var err error
		if host, port, err = net.SplitHostPort(m[1]); err != nil {
			host, port = m[1], ""
		}
		out, raw = m[2], m[4]
	case strings.Contains(line, "listen packet connection"):
		m := udpFailRe.FindStringSubmatch(line)
		if m == nil {
			return
		}
		host, out, raw = udpDest, m[1], m[3]
	default:
		return
	}
	if rs := []rune(raw); len(rs) > connErrText {
		raw = string(rs[:connErrText]) + "…"
	}
	c := ConnError{Dest: host, Port: port, Via: "proxy", Out: out, Raw: raw}
	if out == "direct" {
		c.Via = "direct"
	}
	if net.ParseIP(host) != nil {
		c.IP = host
	}
	c.Kind, c.Error = connErrorKind(raw)
	c.key = c.Dest + "|" + c.Port + "|" + c.Out
	now := time.Now().UnixMilli()
	c.Time, c.First, c.Count = now, now, 1

	e.mu.Lock()
	defer e.mu.Unlock()
	for i, old := range e.items {
		if old.key == c.key {
			c.Count, c.First = old.Count+1, old.First
			e.items = append(e.items[:i], e.items[i+1:]...)
			break
		}
	}
	e.items = append(e.items, c)
	if len(e.items) > connErrMax {
		e.items = e.items[len(e.items)-connErrMax:]
	}
}

// List возвращает ошибки от новых к старым.
func (e *ConnErrors) List() []ConnError {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make([]ConnError, 0, len(e.items))
	for i := len(e.items) - 1; i >= 0; i-- {
		out = append(out, e.items[i])
	}
	return out
}
