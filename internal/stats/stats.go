// Package stats собирает статистику работы узлов: кто отвечал плохо, сколько раз группа переключалась,
// какая у узлов скорость и у каких «пинг есть, а данные не идут».
//
// Всё хранится только в оперативной памяти; на флеш-память ничего не пишется. Чтобы статистика
// переживала перезапуск панели (но не перезагрузку роутера), её снимок кладут во временный каталог,
// см. Save и Load.
package stats

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"
)

// Виды событий.
const (
	EvSwitch = "switch"  // группа перешла с одного узла на другой
	EvDown   = "down"    // узел перестал отвечать
	EvUp     = "up"      // узел снова отвечает
	EvNoData = "no_data" // пинг есть, а данные через узел не идут
	EvDataOK = "data_ok" // данные через узел снова идут
)

// Причины переключения группы.
const (
	WhyStart     = "start"     // первый выбор после запуска ядра
	WhyDown      = "down"      // узел перестал отвечать
	WhyNoData    = "no_data"   // пинг есть, а данные не идут
	WhyRecovered = "recovered" // вернулись с direct, когда узел снова ответил
	WhyReserve   = "reserve"   // других рабочих нет, взят узел из резерва
	WhyCore      = "core"      // группу переключило само ядро (urltest, fallback)
)

// Статусы узла в отчёте, от худшего к лучшему.
const (
	StatusDown     = "down"
	StatusNoData   = "no_data"
	StatusUnstable = "unstable"
	StatusReserve  = "reserve"
	StatusOK       = "ok"
	StatusUnknown  = "unknown" // проверок ещё не было
	StatusStale    = "stale"   // последняя проверка не прошла, но с тех пор узел давно никто не проверял
)

// Уровень общего состояния для виджета.
const (
	LevelOK   = "ok"
	LevelWarn = "warn"
	LevelBad  = "bad"
)

const (
	hours     = 24  // сколько часов хранится почасовая статистика
	maxEvents = 200 // журнал событий
	maxNodes  = 600 // защита памяти: статистика только по такому числу узлов

	// Узел нестабилен, если за окно он падал не меньше unstableOutages раз
	// либо из достаточного числа проверок (unstableMinChecks) не прошла хотя бы четверть.
	unstableOutages   = 3
	unstableMinChecks = 6
	unstableFailRatio = 0.25

	// staleDown — через сколько после неудачной проверки узел перестаёт считаться «не отвечает»: если его
	// больше никто не проверяет (например, он лишь участник ручной группы), прежний итог устарел.
	staleDown = 15 * time.Minute
)

type bucket struct {
	Hour    int64 `json:"h"`
	Checks  int   `json:"c,omitempty"`
	Fails   int   `json:"f,omitempty"`
	Outages int   `json:"o,omitempty"`
	Away    int   `json:"a,omitempty"`
	NoData  int   `json:"n,omitempty"`
}

type nodeRec struct {
	Checks    int           `json:"checks"`
	Fails     int           `json:"fails"`
	Outages   int           `json:"outages"`
	Away      int           `json:"away"`    // сколько раз группа ушла с этого узла из-за сбоя
	To        int           `json:"to"`      // сколько раз группа выбрала этот узел
	NoData    int           `json:"no_data"` // сколько раз ловили «пинг есть, данных нет»
	Down      bool          `json:"down,omitempty"`
	DownSince time.Time     `json:"down_since,omitempty"`
	DownTotal time.Duration `json:"down_total,omitempty"`
	LastOK    time.Time     `json:"last_ok,omitempty"`
	LastFail  time.Time     `json:"last_fail,omitempty"`
	Delay     int           `json:"delay,omitempty"`
	DelayAvg  float64       `json:"delay_avg,omitempty"`

	SuspectUntil time.Time `json:"suspect_until,omitempty"`
	SuspectWhy   string    `json:"suspect_why,omitempty"`
	NoDataAt     time.Time `json:"no_data_at,omitempty"`

	Probes     int       `json:"probes,omitempty"`
	ProbeFails int       `json:"probe_fails,omitempty"`
	Speed      float64   `json:"speed,omitempty"` // Мбит/с, последнее измерение загрузкой
	SpeedAt    time.Time `json:"speed_at,omitempty"`
	ProbeErr   string    `json:"probe_err,omitempty"`
	ProbeAt    time.Time `json:"probe_at,omitempty"`
	Obs        float64   `json:"obs,omitempty"`  // Мбит/с по живому трафику, последний замер
	Peak       float64   `json:"peak,omitempty"` // наибольшая наблюдаемая скорость, Мбит/с
	ObsAt      time.Time `json:"obs_at,omitempty"`

	Hours [hours]bucket `json:"hours"`
	// Bad — для каждого часа суток два последних дня (номер дня), когда узел в этот час был плохим.
	Bad [hours][2]int64 `json:"bad,omitempty"`
	// Diag — что выяснила диагностика о неисправном узле; DiagAt — когда.
	Diag   string    `json:"diag,omitempty"`
	DiagAt time.Time `json:"diag_at,omitempty"`
}

type groupRec struct {
	Type     string        `json:"type"`
	Current  string        `json:"current"`
	Switches int           `json:"switches"`
	LastAt   time.Time     `json:"last_at,omitempty"`
	LastFrom string        `json:"last_from,omitempty"`
	LastTo   string        `json:"last_to,omitempty"`
	LastWhy  string        `json:"last_why,omitempty"`
	Reserve  []string      `json:"-"`
	Hours    [hours]bucket `json:"hours"`
}

// Event — запись журнала событий.
type Event struct {
	At     time.Time `json:"at"`
	Kind   string    `json:"kind"`
	Group  string    `json:"group,omitempty"`
	Node   string    `json:"node,omitempty"`
	From   string    `json:"from,omitempty"`
	To     string    `json:"to,omitempty"`
	Why    string    `json:"why,omitempty"`
	Detail string    `json:"detail,omitempty"`
}

// Stats — накопленная статистика. Нулевое значение непригодно, создавайте через New.
type Stats struct {
	// Now — источник времени (в тестах подменяется).
	Now func() time.Time

	mu      sync.Mutex
	since   time.Time
	nodes   map[string]*nodeRec
	groups  map[string]*groupRec
	events  []Event
	traffic Traffic
}

// Traffic — текущая скорость всего трафика через ядро.
type Traffic struct {
	Up   float64   `json:"up"`   // байт/с
	Down float64   `json:"down"` // байт/с
	Peak float64   `json:"peak"` // наибольшая скорость загрузки с запуска панели, байт/с
	At   time.Time `json:"at,omitempty"`
}

// New создаёт пустую статистику.
func New() *Stats {
	s := &Stats{Now: time.Now}
	s.reset(time.Now())
	return s
}

func (s *Stats) reset(now time.Time) {
	s.since = now
	s.nodes = map[string]*nodeRec{}
	s.groups = map[string]*groupRec{}
	s.events = nil
	s.traffic = Traffic{}
}

// Reset стирает всю статистику.
func (s *Stats) Reset() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.reset(s.Now())
}

func hourOf(t time.Time) int64 { return t.Unix() / 3600 }

func (b *bucket) at(now time.Time) *bucket {
	h := hourOf(now)
	if b.Hour != h {
		*b = bucket{Hour: h}
	}
	return b
}

func (n *nodeRec) bucket(now time.Time) *bucket {
	return n.Hours[hourOf(now)%hours].at(now)
}

func (g *groupRec) bucket(now time.Time) *bucket {
	return g.Hours[hourOf(now)%hours].at(now)
}

// window суммирует почасовые счётчики за последние hours часов.
func window(hs *[hours]bucket, now time.Time) bucket {
	var sum bucket
	cur := hourOf(now)
	for _, b := range hs {
		if b.Hour > cur-hours && b.Hour <= cur {
			sum.Checks += b.Checks
			sum.Fails += b.Fails
			sum.Outages += b.Outages
			sum.Away += b.Away
			sum.NoData += b.NoData
		}
	}
	return sum
}

// node возвращает запись узла, создавая её; nil, если узлов уже слишком много.
func (s *Stats) node(name string) *nodeRec {
	if n := s.nodes[name]; n != nil {
		return n
	}
	if name == "" || len(s.nodes) >= maxNodes {
		return nil
	}
	n := &nodeRec{}
	s.nodes[name] = n
	return n
}

func (s *Stats) group(name string) *groupRec {
	g := s.groups[name]
	if g == nil {
		g = &groupRec{}
		s.groups[name] = g
	}
	return g
}

func (s *Stats) event(e Event) {
	e.At = s.Now()
	s.events = append(s.events, e)
	if len(s.events) > maxEvents {
		s.events = append([]Event(nil), s.events[len(s.events)-maxEvents:]...)
	}
}

// Check учитывает одну проверку доступности узла (delay — мс, значимо только при ok).
// Переход «отвечал → не отвечает» считается сбоем, обратный переход закрывает его.
func (s *Stats) Check(name string, ok bool, delay int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := s.node(name)
	if n == nil {
		return
	}
	now := s.Now()
	b := n.bucket(now)
	n.Checks++
	b.Checks++
	if ok {
		n.LastOK = now
		// отметка «не отвечал» от обхода снимается первым же ответом, а не только следующим обходом
		if n.SuspectWhy == WhyDown {
			n.SuspectUntil, n.SuspectWhy = time.Time{}, ""
		}
		if delay > 0 {
			n.Delay = delay
			if n.DelayAvg == 0 {
				n.DelayAvg = float64(delay)
			} else {
				n.DelayAvg = n.DelayAvg*0.8 + float64(delay)*0.2
			}
		}
		if n.Down {
			dur := now.Sub(n.DownSince)
			n.Down = false
			n.DownTotal += dur
			s.event(Event{Kind: EvUp, Node: name, Detail: dur.Round(time.Second).String()})
		}
		return
	}
	n.Fails++
	b.Fails++
	n.LastFail = now
	if !n.Down {
		n.Down = true
		n.DownSince = now
		n.Outages++
		b.Outages++
		s.event(Event{Kind: EvDown, Node: name})
	}
}

// Switch учитывает переключение группы с узла from на узел to.
func (s *Stats) Switch(group, from, to, why string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.Now()
	g := s.group(group)
	g.Current = to
	g.LastAt, g.LastFrom, g.LastTo, g.LastWhy = now, from, to, why
	if why != WhyStart { // выбор после запуска ядра переключением не считается
		g.Switches++
		g.bucket(now).Away++ // для групп Away — число переключений
		if n := s.node(from); n != nil && from != "direct" {
			n.Away++
			n.bucket(now).Away++
		}
	}
	if n := s.node(to); n != nil && to != "direct" {
		n.To++
	}
	s.event(Event{Kind: EvSwitch, Group: group, From: from, To: to, Why: why})
}

// SetGroup запоминает текущий выбор группы и её резерв (для отчёта).
func (s *Stats) SetGroup(name, typ, current string, reserve []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	g := s.group(name)
	g.Type, g.Current = typ, current
	g.Reserve = append(g.Reserve[:0], reserve...)
	sort.Strings(g.Reserve)
}

// NoteSwitch учитывает переключение, сделанное самим ядром (urltest, fallback): первое
// наблюдение только запоминается.
func (s *Stats) NoteSwitch(group, typ, current string) {
	s.mu.Lock()
	g := s.groups[group]
	first := g == nil || g.Current == ""
	prev := ""
	if g != nil {
		prev = g.Current
	}
	s.mu.Unlock()
	if first {
		s.SetGroup(group, typ, current, nil)
		return
	}
	if prev == current {
		return
	}
	s.Switch(group, prev, current, WhyCore)
	s.mu.Lock()
	s.groups[group].Type = typ
	s.mu.Unlock()
}

// SetSuspect ставит узлу отметку на ttl. why == WhyDown — узел не отвечает совсем: это уже учтено в сбоях, и в
// «пинг есть, данных нет» не считается. Возвращает true, если отметки не было (или была только WhyDown,
// а теперь это «нет данных»).
func (s *Stats) SetSuspect(name string, ttl time.Duration, why string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := s.node(name)
	if n == nil {
		return false
	}
	now := s.Now()
	fresh := !now.Before(n.SuspectUntil)
	if fresh {
		n.Diag, n.DiagAt = "", time.Time{}
	}
	if why == WhyDown && !fresh && n.SuspectWhy != WhyDown {
		why = n.SuspectWhy // «нет данных» сильнее: такую отметку обход пингом снимать не должен
	}
	noData := why != WhyDown && (fresh || n.SuspectWhy == WhyDown)
	n.SuspectUntil = now.Add(ttl)
	n.SuspectWhy = why
	if fresh || noData {
		n.markBad(now)
	}
	if noData {
		n.NoData++
		n.NoDataAt = now
		n.bucket(now).NoData++
		s.event(Event{Kind: EvNoData, Node: name, Detail: why})
	}
	return fresh || noData
}

func dayOf(t time.Time) int64 { _, off := t.Zone(); return (t.Unix() + int64(off)) / 86400 }

func (n *nodeRec) markBad(now time.Time) {
	h, d := now.Hour(), dayOf(now)
	if n.Bad[h][0] != d {
		n.Bad[h][0], n.Bad[h][1] = d, n.Bad[h][0]
	}
}

// BadThisHour — узлы, которые в этот час суток подводили не меньше чем в двух разных днях за неделю.
func (s *Stats) BadThisHour() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.Now()
	h, today := now.Hour(), dayOf(now)
	var out []string
	for name, n := range s.nodes {
		if b := n.Bad[h]; b[1] != 0 && today-b[1] <= 7 {
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out
}

// quality — 24 значения по часам суток (0–23) за последние сутки: 0 — нет данных, 1 — хорошо,
// 2 — с перебоями, 3 — плохо.
func (n *nodeRec) quality(now time.Time) []int {
	out := make([]int, hours)
	for _, b := range n.Hours {
		age := hourOf(now) - b.Hour
		if b.Hour == 0 || age < 0 || age >= hours {
			continue
		}
		q := 0
		switch {
		case b.NoData > 0 || b.Checks > 0 && b.Fails*2 >= b.Checks:
			q = 3
		case b.Fails > 0:
			q = 2
		case b.Checks > 0:
			q = 1
		}
		out[time.Unix(b.Hour*3600, 0).In(now.Location()).Hour()] = q
	}
	return out
}

// ClearSuspect снимает отметку; true, если она была.
func (s *Stats) ClearSuspect(name string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := s.nodes[name]
	if n == nil || !s.Now().Before(n.SuspectUntil) {
		return false
	}
	if n.SuspectWhy != WhyDown { // просто не отвечавший узел: про его возвращение уже есть «узел поднялся»
		s.event(Event{Kind: EvDataOK, Node: name})
	}
	n.SuspectUntil = time.Time{}
	n.SuspectWhy = ""
	return true
}

// Current — узел, на котором сейчас стоит группа (пусто, если группа ещё не наблюдалась).
func (s *Stats) Current(group string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if g := s.groups[group]; g != nil {
		return g.Current
	}
	return ""
}

// ClearSuspectIf снимает отметку, только если она поставлена по причине why (обход узлов не должен
// снимать отметку «данные не идут», поставленную проверкой загрузкой).
func (s *Stats) ClearSuspectIf(name, why string) bool {
	s.mu.Lock()
	n := s.nodes[name]
	match := n != nil && s.Now().Before(n.SuspectUntil) && n.SuspectWhy == why
	s.mu.Unlock()
	return match && s.ClearSuspect(name)
}

// IsSuspect: помечен ли узел как «пинг есть, данных нет».
func (s *Stats) IsSuspect(name string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := s.nodes[name]
	return n != nil && s.Now().Before(n.SuspectUntil)
}

// Suspects — имена узлов с действующей отметкой.
func (s *Stats) Suspects() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	now := s.Now()
	for name, n := range s.nodes {
		if now.Before(n.SuspectUntil) {
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out
}

// ProbeResult — итог проверки передачи данных через узел.
type ProbeResult struct {
	OK    bool
	Mbit  float64 // скорость загрузки, Мбит/с (при OK)
	Bytes int
	Err   string
}

// Probe учитывает результат загрузки через узел.
func (s *Stats) Probe(name string, r ProbeResult) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := s.node(name)
	if n == nil {
		return
	}
	now := s.Now()
	n.Probes++
	n.ProbeAt = now
	if r.OK {
		n.Speed, n.SpeedAt, n.ProbeErr = r.Mbit, now, ""
		return
	}
	n.ProbeFails++
	n.ProbeErr = r.Err
}

// Observed учитывает скорость, замеченную по живому трафику узла (Мбит/с).
func (s *Stats) Observed(name string, mbit float64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := s.node(name)
	if n == nil {
		return
	}
	n.Obs, n.ObsAt = mbit, s.Now()
	if mbit > n.Peak {
		n.Peak = mbit
	}
}

// SetTraffic запоминает текущую скорость всего трафика, байт/с.
func (s *Stats) SetTraffic(up, down float64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.traffic.Up, s.traffic.Down, s.traffic.At = up, down, s.Now()
	if down > s.traffic.Peak {
		s.traffic.Peak = down
	}
}

// Prune забывает узлы и группы, которых больше нет в настройках.
func (s *Stats) Prune(nodeOK, groupOK func(string) bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for name := range s.nodes {
		if !nodeOK(name) {
			delete(s.nodes, name)
		}
	}
	for name := range s.groups {
		if !groupOK(name) {
			delete(s.groups, name)
		}
	}
}

// ---------- отчёт ----------

// NodeReport — узел в отчёте.
type NodeReport struct {
	Name     string `json:"name"`
	Diag     string `json:"diag,omitempty"`
	Protocol string `json:"protocol"`
	Status   string `json:"status"`

	Checks     int       `json:"checks"`
	Fails      int       `json:"fails"`
	FailPct    int       `json:"fail_pct"`
	Outages    int       `json:"outages"`
	Away       int       `json:"away"`
	To         int       `json:"to"`
	NoData     int       `json:"no_data"`
	Delay      int       `json:"delay"`
	DelayAvg   int       `json:"delay_avg"`
	DownSince  time.Time `json:"down_since,omitempty"`
	DownTotalS int       `json:"down_total_s"`
	LastOK     time.Time `json:"last_ok,omitempty"`
	LastFail   time.Time `json:"last_fail,omitempty"`

	Suspect      bool      `json:"suspect"`
	SuspectUntil time.Time `json:"suspect_until,omitempty"`
	SuspectWhy   string    `json:"suspect_why,omitempty"`
	InReserve    []string  `json:"in_reserve,omitempty"` // в резерве каких групп

	Speed    float64   `json:"speed"` // Мбит/с по последней проверке загрузкой
	SpeedAt  time.Time `json:"speed_at,omitempty"`
	ProbeErr string    `json:"probe_err,omitempty"`
	ProbeAt  time.Time `json:"probe_at,omitempty"`
	Obs      float64   `json:"obs"`     // Мбит/с по живому трафику
	Peak     float64   `json:"peak"`    // наибольшая из замеченных скоростей
	Quality  []int     `json:"quality"` // по часам суток за последние сутки: 0 нет данных, 1 хорошо, 2 перебои, 3 плохо

	score int
}

// GroupReport — группа в отчёте.
type GroupReport struct {
	Name     string    `json:"name"`
	Type     string    `json:"type"`
	Current  string    `json:"current"`
	Switches int       `json:"switches"`       // за окно
	Total    int       `json:"switches_total"` // с начала сбора
	LastAt   time.Time `json:"last_at,omitempty"`
	LastFrom string    `json:"last_from,omitempty"`
	LastTo   string    `json:"last_to,omitempty"`
	LastWhy  string    `json:"last_why,omitempty"`
	Reserve  []string  `json:"reserve,omitempty"`
}

// ProtoReport — сводка по протоколу.
type ProtoReport struct {
	Protocol string  `json:"protocol"`
	Nodes    int     `json:"nodes"`
	Problem  int     `json:"problem"` // узлов в статусах down, no_data, unstable
	Checks   int     `json:"checks"`
	Fails    int     `json:"fails"`
	FailPct  int     `json:"fail_pct"`
	Outages  int     `json:"outages"`
	NoData   int     `json:"no_data"`
	Speed    float64 `json:"speed"` // средняя из последних замеров, Мбит/с
}

// Summary — короткая сводка для плитки и виджета.
type Summary struct {
	Level    string `json:"level"`
	Nodes    int    `json:"nodes"`
	Down     int    `json:"down"`
	NoData   int    `json:"no_data"`
	Unstable int    `json:"unstable"`
	Reserve  int    `json:"reserve"`
	Switches int    `json:"switches"` // за окно
}

// Report — полный отчёт.
type Report struct {
	Now       time.Time     `json:"now"`
	Since     time.Time     `json:"since"`
	Window    string        `json:"window"` // 24h | all
	Summary   Summary       `json:"summary"`
	Traffic   Traffic       `json:"traffic"`
	Groups    []GroupReport `json:"groups"`
	Nodes     []NodeReport  `json:"nodes"`
	Protocols []ProtoReport `json:"protocols"`
	Events    []Event       `json:"events"`
}

// Report строит отчёт. protocols — протокол каждого узла по имени; узлы, которых там нет, пропускаются.
// window: "24h" — последние сутки, иначе всё накопленное с начала сбора.
func (s *Stats) Report(protocols map[string]string, window string, events int) Report {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.Now()
	rep := Report{Now: now, Since: s.since, Window: window, Traffic: s.traffic,
		Groups: []GroupReport{}, Nodes: []NodeReport{}, Protocols: []ProtoReport{}, Events: []Event{}}
	if window != "24h" {
		rep.Window = "all"
	}

	reserved := map[string][]string{}
	for name, g := range s.groups {
		for _, m := range g.Reserve {
			reserved[m] = append(reserved[m], name)
		}
	}

	protoAgg := map[string]*ProtoReport{}
	speedN := map[string]int{}
	for name, n := range s.nodes {
		proto, known := protocols[name]
		if !known {
			continue
		}
		w := window24(n, now)
		checks, fails, outages, away, nodata := n.Checks, n.Fails, n.Outages, n.Away, n.NoData
		if rep.Window == "24h" {
			checks, fails, outages, away, nodata = w.Checks, w.Fails, w.Outages, w.Away, w.NoData
		}
		nr := NodeReport{
			Name: name, Protocol: proto, Checks: checks, Fails: fails, Outages: outages, Away: away,
			To: n.To, NoData: nodata, Delay: n.Delay, DelayAvg: int(n.DelayAvg + 0.5),
			LastOK: n.LastOK, LastFail: n.LastFail,
			Speed: round1(n.Speed), SpeedAt: n.SpeedAt, ProbeErr: n.ProbeErr, ProbeAt: n.ProbeAt,
			Obs: round1(n.Obs), Peak: round1(n.Peak), InReserve: reserved[name],
			Quality: n.quality(now),
		}
		if checks > 0 {
			nr.FailPct = fails * 100 / checks
		}
		total := n.DownTotal
		if n.Down {
			nr.DownSince = n.DownSince
			total += now.Sub(n.DownSince)
		}
		nr.DownTotalS = int(total.Seconds())
		if now.Before(n.SuspectUntil) {
			nr.Suspect, nr.SuspectUntil, nr.SuspectWhy = true, n.SuspectUntil, n.SuspectWhy
		}
		if nr.Suspect || n.Down {
			nr.Diag = n.Diag
		}
		unstable := w.Outages >= unstableOutages || (w.Checks >= unstableMinChecks && float64(w.Fails) >= unstableFailRatio*float64(w.Checks))
		switch {
		// пока держится отметка (обход ставит её на два своих периода), неотвечающий узел не «давно не проверялся»
		case n.Down && now.Sub(n.LastFail) > staleDown && !nr.Suspect:
			nr.Status, nr.score = StatusStale, 0
		case n.Down:
			nr.Status, nr.score = StatusDown, 5
		case nr.Suspect && nr.SuspectWhy != WhyDown:
			nr.Status, nr.score = StatusNoData, 4
		case unstable:
			nr.Status, nr.score = StatusUnstable, 3
		case len(nr.InReserve) > 0:
			nr.Status, nr.score = StatusReserve, 2
		case n.Checks == 0 && n.Probes == 0:
			nr.Status, nr.score = StatusUnknown, 0
		default:
			nr.Status, nr.score = StatusOK, 1
		}
		rep.Nodes = append(rep.Nodes, nr)

		switch nr.Status {
		case StatusDown:
			rep.Summary.Down++
		case StatusNoData:
			rep.Summary.NoData++
		case StatusUnstable:
			rep.Summary.Unstable++
		case StatusReserve:
			rep.Summary.Reserve++
		}

		p := protoAgg[proto]
		if p == nil {
			p = &ProtoReport{Protocol: proto}
			protoAgg[proto] = p
		}
		p.Nodes++
		p.Checks += checks
		p.Fails += fails
		p.Outages += outages
		p.NoData += nodata
		if nr.Status == StatusDown || nr.Status == StatusNoData || nr.Status == StatusUnstable {
			p.Problem++
		}
		if n.Speed > 0 {
			p.Speed += n.Speed
			speedN[proto]++
		}
	}
	rep.Summary.Nodes = len(rep.Nodes)

	sort.Slice(rep.Nodes, func(i, j int) bool {
		a, b := rep.Nodes[i], rep.Nodes[j]
		if a.score != b.score {
			return a.score > b.score
		}
		if a.Fails != b.Fails {
			return a.Fails > b.Fails
		}
		return a.Name < b.Name
	})

	for proto, p := range protoAgg {
		if p.Checks > 0 {
			p.FailPct = p.Fails * 100 / p.Checks
		}
		if k := speedN[proto]; k > 0 {
			p.Speed = round1(p.Speed / float64(k))
		}
		rep.Protocols = append(rep.Protocols, *p)
	}
	sort.Slice(rep.Protocols, func(i, j int) bool {
		a, b := rep.Protocols[i], rep.Protocols[j]
		if a.Problem != b.Problem {
			return a.Problem > b.Problem
		}
		if a.FailPct != b.FailPct {
			return a.FailPct > b.FailPct
		}
		return a.Protocol < b.Protocol
	})

	for name, g := range s.groups {
		w := window24Group(g, now)
		gr := GroupReport{Name: name, Type: g.Type, Current: g.Current, Switches: g.Switches, Total: g.Switches,
			LastAt: g.LastAt, LastFrom: g.LastFrom, LastTo: g.LastTo, LastWhy: g.LastWhy, Reserve: append([]string(nil), g.Reserve...)}
		if rep.Window == "24h" {
			gr.Switches = w.Away
		}
		rep.Summary.Switches += gr.Switches
		rep.Groups = append(rep.Groups, gr)
	}
	sort.Slice(rep.Groups, func(i, j int) bool { return rep.Groups[i].Name < rep.Groups[j].Name })

	if events <= 0 || events > maxEvents {
		events = 50
	}
	for i := len(s.events) - 1; i >= 0 && len(rep.Events) < events; i-- {
		e := s.events[i]
		if rep.Window == "24h" && now.Sub(e.At) > 24*time.Hour {
			break
		}
		rep.Events = append(rep.Events, e)
	}

	// уровень: плохо, если лежит или не передаёт данные узел, на котором сидит группа, либо упали все узлы
	rep.Summary.Level = LevelOK
	if rep.Summary.Down+rep.Summary.NoData+rep.Summary.Unstable > 0 {
		rep.Summary.Level = LevelWarn
	}
	byName := map[string]NodeReport{}
	for _, n := range rep.Nodes {
		byName[n.Name] = n
	}
	for _, g := range rep.Groups {
		if n, ok := byName[g.Current]; ok && (n.Status == StatusDown || n.Status == StatusNoData) {
			rep.Summary.Level = LevelBad
		}
	}
	if rep.Summary.Nodes > 0 && rep.Summary.Down == rep.Summary.Nodes {
		rep.Summary.Level = LevelBad
	}
	return rep
}

func window24(n *nodeRec, now time.Time) bucket       { return window(&n.Hours, now) }
func window24Group(g *groupRec, now time.Time) bucket { return window(&g.Hours, now) }

func round1(v float64) float64 { return float64(int(v*10+0.5)) / 10 }

// ---------- снимок во временном каталоге ----------

type snapshot struct {
	Version int                  `json:"version"`
	Since   time.Time            `json:"since"`
	Nodes   map[string]*nodeRec  `json:"nodes"`
	Groups  map[string]*groupRec `json:"groups"`
	Events  []Event              `json:"events"`
	Traffic Traffic              `json:"traffic"`
}

// Save записывает снимок статистики в path (временный файл и переименование). Вызывающий отвечает за то,
// чтобы path был в оперативной памяти: иначе частая запись изнашивает флеш.
func (s *Stats) Save(path string) error {
	s.mu.Lock()
	snap := snapshot{Version: 1, Since: s.since, Nodes: s.nodes, Groups: s.groups, Events: s.events, Traffic: s.traffic}
	b, err := json.Marshal(snap)
	s.mu.Unlock()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// Load читает снимок, если он есть и разбирается; иначе статистика остаётся пустой.
func (s *Stats) Load(path string) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var snap snapshot
	if err := json.Unmarshal(b, &snap); err != nil || snap.Version != 1 {
		return os.ErrInvalid
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if snap.Nodes != nil {
		s.nodes = snap.Nodes
	}
	if snap.Groups != nil {
		s.groups = snap.Groups
	}
	if !snap.Since.IsZero() {
		s.since = snap.Since
	}
	s.events = snap.Events
	s.traffic = snap.Traffic
	return nil
}

// NeedDiag — неисправные узлы, по которым диагноза нет или он старше maxAge.
func (s *Stats) NeedDiag(maxAge time.Duration) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.Now()
	var out []string
	for name, n := range s.nodes {
		bad := now.Before(n.SuspectUntil) || (n.Down && now.Sub(n.LastFail) < maxAge)
		if bad && now.Sub(n.DiagAt) >= maxAge {
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out
}

// SetDiag запоминает диагноз узла ("" — сейчас всё в порядке или судить нечем).
func (s *Stats) SetDiag(name, kind string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if n := s.nodes[name]; n != nil {
		n.Diag, n.DiagAt = kind, s.Now()
	}
}
