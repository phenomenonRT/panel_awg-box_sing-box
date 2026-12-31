package supervisor

// Наблюдение за узлами. Пока работает ядро, раз в несколько секунд опрашивается Clash API:
//   - /proxies: переключения групп, которые делает само ядро (urltest, fallback), и итоги его проверок задержки;
//   - /traffic: текущая скорость всего трафика;
//   - /connections: скорость по узлам и «узлы без ответа» — несколько соединений через узел отправили запросы
//     и ничего не получили, хотя пинг узла в порядке.
// Переключения и проверки групп «быстрый до сбоя» панель делает сама (failover.go) и записывает в статистику там.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"corepanel/internal/model"
)

const (
	proxiesEvery  = 10 * time.Second
	connsEvery    = 15 * time.Second
	pruneEvery    = time.Minute
	stallAge      = 20 * time.Second // соединение моложе этого срока «без ответа» не считается
	stallMinUp    = 1024             // отправлено не меньше, чем один запрос
	stallMaxUp    = 64 << 10         // больше за опрос — это отдача файла, а не запросы без ответа
	stallMinConns = 3                // столько соединений через узел должны ждать ответа одновременно
	stallRounds   = 2                // и так — столько опросов подряд
	maxConnsBody  = 8 << 20
)

// clashGetJSON — GET к Clash API ядра по произвольному пути.
func clashGetJSON(ctx context.Context, set *model.Settings, path string, limit int64, out any) error {
	host, port, err := net.SplitHostPort(strings.TrimSpace(set.General.Controller))
	if err != nil {
		return fmt.Errorf("неверный адрес контроллера: %w", err)
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "127.0.0.1"
	}
	u := &url.URL{Scheme: "http", Host: net.JoinHostPort(host, port), Path: path}
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return err
	}
	if secret := set.General.Secret; secret != "" {
		req.Header.Set("Authorization", "Bearer "+secret)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("Clash API вернул HTTP %d", resp.StatusCode)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, limit)).Decode(out)
}

// coreManaged — группы, в которых узел выбирает само ядро.
func coreManaged(typ string) bool {
	return typ == "urltest" || typ == "urltest_stable" || typ == "fallback"
}

type connRec struct {
	up, down uint64
	waiting  bool // передача шла и встала: запрос отправлен, ответа нет
}

// monitorState — что монитор помнит между опросами одного запуска ядра.
type monitorState struct {
	prev     map[string]connRec // соединения прошлого опроса
	prevAt   time.Time
	streak   map[string]int  // сколько опросов подряд узел «без ответа»
	flagged  map[string]bool // узел уже помечен этим монитором
	histTime map[string]time.Time
	hadHist  map[string]bool
	started  time.Time // начало этого запуска ядра
}

func newMonitorState() *monitorState {
	return &monitorState{prev: map[string]connRec{}, streak: map[string]int{}, flagged: map[string]bool{},
		histTime: map[string]time.Time{}, hadHist: map[string]bool{}, started: time.Now()}
}

// startupGrace — сколько после запуска ядра неудачные проверки не считаются сбоем: сеть и сами узлы
// поднимаются не сразу, и первые проверки часто не проходят просто потому, что ещё рано.
const startupGrace = 60 * time.Second

func (ms *monitorState) warming() bool { return time.Since(ms.started) < startupGrace }

func (s *Supervisor) watchMonitor(done <-chan struct{}) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		select {
		case <-done:
			cancel()
		case <-ctx.Done():
		}
	}()
	ms := newMonitorState()
	var lastProxies, lastConns, lastPrune time.Time
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		select {
		case <-done:
			return
		case <-t.C:
		}
		set := s.getSet()
		if set == nil || set.General.Controller == "" {
			continue
		}
		now := time.Now()
		if now.Sub(lastProxies) >= proxiesEvery {
			lastProxies = now
			s.pollProxies(ctx, set, ms)
			s.pollTraffic(ctx, set)
		}
		if (!set.Monitor.StallOff || set.Monitor.DataCheck) && now.Sub(lastConns) >= connsEvery {
			lastConns = now
			s.pollConnections(ctx, set, ms)
		}
		if now.Sub(lastPrune) >= pruneEvery {
			lastPrune = now
			s.pruneStats(set)
		}
	}
}

// pruneStats забывает узлы и группы, которых больше нет в настройках.
func (s *Supervisor) pruneStats(set *model.Settings) {
	nodes, groups := map[string]bool{}, map[string]bool{}
	for _, n := range set.Nodes {
		nodes[n.Name] = true
	}
	for _, g := range set.Groups {
		groups[g.Name] = true
	}
	s.Stats.Prune(func(n string) bool { return nodes[n] }, func(g string) bool { return groups[g] })
}

// StatsProtocols — протокол каждого узла по имени для отчёта.
func StatsProtocols(set *model.Settings) map[string]string {
	out := make(map[string]string, len(set.Nodes))
	for _, n := range set.Nodes {
		if n.Offline {
			continue
		}
		out[n.Name] = n.Type
	}
	return out
}

// failoverMembers — узлы групп «быстрый до сбоя»: их проверки записывает сама панель.
func failoverMembers(set *model.Settings) map[string]bool {
	out := map[string]bool{}
	for _, g := range set.Groups {
		if g.Type == "failover" || g.Type == "failover_reserve" {
			for _, m := range g.Members {
				out[m] = true
			}
		}
	}
	return out
}

func (s *Supervisor) pollProxies(ctx context.Context, set *model.Settings, ms *monitorState) {
	var resp struct {
		Proxies map[string]struct {
			Now     string `json:"now"`
			History []struct {
				Time  time.Time `json:"time"`
				Delay int       `json:"delay"`
			} `json:"history"`
		} `json:"proxies"`
	}
	if err := clashGetJSON(ctx, set, "/proxies", 4<<20, &resp); err != nil {
		return
	}
	own := failoverMembers(set)
	watched := map[string]bool{} // узлы групп, где выбирает ядро: его проверки видны в истории задержек
	for _, g := range set.Groups {
		if !coreManaged(g.Type) {
			continue
		}
		if p, ok := resp.Proxies[g.Name]; ok && p.Now != "" {
			s.Stats.NoteSwitch(g.Name, g.Type, p.Now)
		}
		for _, m := range g.Members {
			if !own[m] {
				watched[m] = true
			}
		}
	}
	for name := range watched {
		p, ok := resp.Proxies[name]
		if !ok {
			continue
		}
		if n := len(p.History); n > 0 {
			h := p.History[n-1]
			if h.Time.After(ms.histTime[name]) {
				// первое наблюдение после запуска панели — не событие: статистика начнётся со следующей проверки
				if !ms.histTime[name].IsZero() && (h.Delay > 0 || !ms.warming()) {
					s.Stats.Check(name, h.Delay > 0, h.Delay)
				}
				ms.histTime[name] = h.Time
			}
			ms.hadHist[name] = true
		} else if ms.hadHist[name] && !ms.warming() {
			// ядро стирает историю узла, когда его проверка не удалась
			ms.hadHist[name] = false
			s.Stats.Check(name, false, 0)
		}
	}
}

func (s *Supervisor) pollTraffic(ctx context.Context, set *model.Settings) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	// /traffic отдаёт строку в секунду без конца: нужна одна
	host, port, err := net.SplitHostPort(strings.TrimSpace(set.General.Controller))
	if err != nil {
		return
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "127.0.0.1"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+net.JoinHostPort(host, port)+"/traffic", nil)
	if err != nil {
		return
	}
	if secret := set.General.Secret; secret != "" {
		req.Header.Set("Authorization", "Bearer "+secret)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return
	}
	var v struct {
		Up   float64 `json:"up"`
		Down float64 `json:"down"`
	}
	if json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&v) == nil {
		s.Stats.SetTraffic(v.Up, v.Down)
	}
}

// clashDelete — DELETE к Clash API (разрыв соединения).
func clashDelete(ctx context.Context, set *model.Settings, path string) error {
	host, port, err := net.SplitHostPort(strings.TrimSpace(set.General.Controller))
	if err != nil {
		return err
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "127.0.0.1"
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, (&url.URL{Scheme: "http", Host: net.JoinHostPort(host, port), Path: path}).String(), nil)
	if err != nil {
		return err
	}
	if secret := set.General.Secret; secret != "" {
		req.Header.Set("Authorization", "Bearer "+secret)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("Clash API вернул HTTP %d", resp.StatusCode)
	}
	return nil
}

type clashConn struct {
	ID       string   `json:"id"`
	Upload   uint64   `json:"upload"`
	Download uint64   `json:"download"`
	Start    string   `json:"start"`
	Chains   []string `json:"chains"`
	Metadata struct {
		Network       string `json:"network"`
		Host          string `json:"host"`
		DestinationIP string `json:"destinationIP"`
		SourceIP      string `json:"sourceIP"`
	} `json:"metadata"`
}

// nodeRound — что творится с узлом по итогам одного опроса соединений.
type nodeRound struct {
	stalled int    // соединения, отправившие запросы и не получившие ничего
	healthy int    // соединения, по которым за интервал пришли данные
	down    uint64 // принято за интервал, байт
}

// leafNode — узел, через который идёт соединение: в цепочке это единственный элемент, который
// не группа. Порядок цепочки зависит от версии ядра, поэтому смотрим на имена.
func leafNode(chains []string, nodes, groups map[string]bool) string {
	for _, c := range chains {
		if nodes[c] && !groups[c] {
			return c
		}
	}
	return ""
}

// analyzeConnections сравнивает соединения с прошлым опросом.
func analyzeConnections(conns []clashConn, prev map[string]connRec, now time.Time, nodes, groups map[string]bool) (map[string]*nodeRound, map[string]connRec) {
	rounds := map[string]*nodeRound{}
	next := make(map[string]connRec, len(conns))
	for _, c := range conns {
		next[c.ID] = connRec{up: c.Upload, down: c.Download, waiting: prev[c.ID].waiting}
		if c.Metadata.Network != "" && !strings.EqualFold(c.Metadata.Network, "tcp") {
			continue // у UDP односторонний обмен — норма
		}
		node := leafNode(c.Chains, nodes, groups)
		if node == "" {
			continue
		}
		r := rounds[node]
		if r == nil {
			r = &nodeRound{}
			rounds[node] = r
		}
		var delta, sent uint64
		p, ok := prev[c.ID]
		if ok && c.Upload >= p.up {
			sent = c.Upload - p.up
		}
		if ok && c.Download >= p.down {
			delta = c.Download - p.down
		} else if !ok {
			delta = c.Download
		}
		r.down += delta
		// ждёт: после начала передачи клиент отправил запрос, а в ответ ничего (до первых новых данных)
		waiting := delta == 0 && c.Download > 0 && (p.waiting || (sent >= stallMinUp && sent <= stallMaxUp))
		rec := next[c.ID]
		rec.waiting = waiting
		next[c.ID] = rec
		if delta > 0 {
			r.healthy++
			continue
		}
		// ничего не получено ни разу — либо данные шли, а потом встали: клиент шлёт запросы, ответа нет
		// (так выглядит блокировка уже работающего соединения). Крупная отдача файла сюда не попадает.
		if waiting || (c.Download == 0 && c.Upload >= stallMinUp) {
			if st, err := time.Parse(time.RFC3339Nano, c.Start); err == nil && now.Sub(st) >= stallAge {
				r.stalled++
			}
		}
	}
	return rounds, next
}

// udpDown — сколько байт принято через каждый узел по UDP с прошлого опроса (QUIC, например YouTube).
func udpDown(conns []clashConn, prev map[string]connRec, nodes, groups map[string]bool) map[string]uint64 {
	out := map[string]uint64{}
	for _, c := range conns {
		if c.Metadata.Network == "" || strings.EqualFold(c.Metadata.Network, "tcp") {
			continue
		}
		if node := leafNode(c.Chains, nodes, groups); node != "" {
			if p, ok := prev[c.ID]; !ok {
				out[node] += c.Download
			} else if c.Download >= p.down {
				out[node] += c.Download - p.down
			}
		}
	}
	return out
}

func (s *Supervisor) pollConnections(ctx context.Context, set *model.Settings, ms *monitorState) {
	var resp struct {
		Connections []clashConn `json:"connections"`
	}
	if err := clashGetJSON(ctx, set, "/connections", maxConnsBody, &resp); err != nil {
		return
	}
	nodes, groups := map[string]bool{}, map[string]bool{}
	for _, n := range set.Nodes {
		nodes[n.Name] = true
	}
	for _, g := range set.Groups {
		groups[g.Name] = true
	}
	now := time.Now()
	for _, c := range resp.Connections {
		s.Hosts.Note(c.Metadata.DestinationIP, c.Metadata.Host, c.Metadata.SourceIP)
	}
	udp := udpDown(resp.Connections, ms.prev, nodes, groups)
	rounds, next := analyzeConnections(resp.Connections, ms.prev, now, nodes, groups)
	dt := now.Sub(ms.prevAt).Seconds()
	first := ms.prevAt.IsZero()
	ms.prev, ms.prevAt = next, now

	// скорость для статистики: весь приём через узел; поиск зависших соединений смотрит только на TCP
	total := maps.Clone(udp)
	for name, r := range rounds {
		total[name] += r.down
	}
	for name, down := range total {
		if !first && dt > 0 && down > 0 {
			s.Stats.Observed(name, float64(down)*8/1e6/dt)
		}
	}
	for name, r := range rounds {
		if !first && dt > 0 && set.Monitor.DataCheck && set.ProbePort(name) != 0 &&
			s.health.observe(name, float64(r.down)*8/1e6/dt, set.Monitor.MinMbit(), now) {
			go s.confirmSlow(ctx, set, name)
		}
		bad := !set.Monitor.StallOff && r.stalled >= stallMinConns && r.healthy == 0
		if bad {
			ms.streak[name]++
		} else {
			ms.streak[name] = 0
		}
		switch {
		case ms.streak[name] >= stallRounds && !ms.flagged[name]:
			ms.flagged[name] = true
			s.stallSuspect(ctx, set, name, r.stalled)
		case r.healthy > 0 && ms.flagged[name]:
			ms.flagged[name] = false
			s.Stats.ClearSuspect(name)
		}
	}
	for name := range ms.streak {
		if rounds[name] == nil {
			delete(ms.streak, name)
		}
	}
}

// stallSuspect: через узел несколько соединений подряд ждут ответа. Само по себе это ещё не блокировка: так же
// выглядят выключенное видео (клиент послал отмену, ответа на неё не бывает), долгие запросы и уведомления.
// Поэтому узел помечается, только если это подтверждает загрузка файла через него, а без проверки передачи
// данных — только если через него не проходит и проверка задержки.
func (s *Supervisor) stallSuspect(ctx context.Context, set *model.Settings, name string, conns int) {
	detail := fmt.Sprintf("%d соединений отправили запросы и не получили ответа", conns)
	verified := false
	if set.Monitor.DataCheck && set.ProbePort(name) != 0 {
		r := s.probe(ctx, set, name)
		verified = !r.Skipped
		if !r.Skipped && r.OK {
			s.Logs.Add(fmt.Sprintf("[panel] узел %s: соединения ждали ответа, но проверка загрузкой прошла (%.1f Мбит/с) — это не сбой", name, r.Mbit))
			return
		} else if !r.Skipped && r.Err != "" {
			detail += "; загрузка через узел: " + r.Err
		}
	}
	if !verified {
		_, err := clashDelay(ctx, set, name, interfaceRecoveryProbeURL, model.DelayTimeoutDefault)
		switch {
		case ctx.Err() != nil || errors.Is(err, errProbeSkipped) || coreGone(err):
			return
		case err == nil:
			s.Logs.Add(fmt.Sprintf("[panel] узел %s: %s, но проверка задержки проходит — узел не трогаю (включите «Проверять передачу данных», чтобы это проверялось загрузкой)", name, detail))
			return
		}
	}
	if ctx.Err() != nil {
		return // ядро уже останавливают: неудача загрузки не от узла
	}
	s.markNoData(set, name, detail)
}

// ---------- проверка передачи данных по требованию ----------

// ScanItem — итог проверки одного узла.
type ScanItem struct {
	Node    string  `json:"node"`
	OK      bool    `json:"ok"`
	Skipped bool    `json:"skipped,omitempty"`
	Mbit    float64 `json:"mbit,omitempty"`
	KB      int     `json:"kb,omitempty"`
	Error   string  `json:"error,omitempty"`
}

// ScanState — состояние обхода узлов проверкой загрузки.
type ScanState struct {
	Running bool       `json:"running"`
	Done    int        `json:"done"`
	Total   int        `json:"total"`
	Started time.Time  `json:"started,omitempty"`
	Ended   time.Time  `json:"ended,omitempty"`
	Items   []ScanItem `json:"items"`
	Note    string     `json:"note,omitempty"` // например, что адрес проверки не отвечает ни через один узел
}

type scanner struct {
	mu    sync.Mutex
	state ScanState
}

// Scan возвращает состояние последнего обхода.
func (s *Supervisor) Scan() ScanState {
	s.scan.mu.Lock()
	defer s.scan.mu.Unlock()
	st := s.scan.state
	st.Items = append([]ScanItem(nil), st.Items...)
	return st
}

// StartScan запускает обход всех проверяемых узлов в фоне. Ошибка — если обход уже идёт, проверка
// выключена или проверять нечего.
func (s *Supervisor) StartScan(set *model.Settings) error {
	if !set.Monitor.DataCheck {
		return fmt.Errorf("проверка передачи данных выключена: включите её в разделе «Наблюдение» и примените настройки")
	}
	targets := set.ProbeTargets()
	if len(targets) == 0 {
		return fmt.Errorf("проверять нечего: в группах нет включённых узлов")
	}
	s.scan.mu.Lock()
	if s.scan.state.Running {
		s.scan.mu.Unlock()
		return fmt.Errorf("обход уже идёт")
	}
	s.scan.state = ScanState{Running: true, Total: len(targets), Started: time.Now(), Items: []ScanItem{}}
	s.scan.mu.Unlock()
	go s.runScan(set, targets)
	return nil
}

func (s *Supervisor) runScan(set *model.Settings, targets []string) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()
	var items []ScanItem
	for _, name := range targets {
		r := dataProbe(ctx, set, name)
		it := ScanItem{Node: name, OK: r.OK, Skipped: r.Skipped, Mbit: round1(r.Mbit), KB: r.Bytes / 1024, Error: r.Err}
		if !r.Skipped {
			s.Stats.Probe(name, r.ProbeResult)
		}
		items = append(items, it)
		s.scan.mu.Lock()
		s.scan.state.Items = append([]ScanItem(nil), items...)
		s.scan.state.Done = len(items)
		s.scan.mu.Unlock()
	}
	note := s.finishScan(set, items)
	s.scan.mu.Lock()
	s.scan.state.Running, s.scan.state.Ended, s.scan.state.Note = false, time.Now(), note
	s.scan.mu.Unlock()
}

// finishScan отмечает узлы по итогам обхода: у кого загрузка не прошла, тому ставится отметка «данные не идут»,
// у кого прошла — снимается. Если не прошла ни у одного (и узлов больше одного), отметки не ставятся: вернее всего,
// просто недоступен адрес проверки.
func (s *Supervisor) finishScan(set *model.Settings, items []ScanItem) string {
	var failed, passed, checked int
	for _, it := range items {
		switch {
		case it.Skipped:
		case it.OK:
			passed++
			checked++
		default:
			failed++
			checked++
		}
	}
	if checked == 0 {
		return "проверочные входы ядра не отвечают: запустите ядро и примените настройки"
	}
	conclusive := passed > 0 || checked == 1
	for _, it := range items {
		switch {
		case it.Skipped:
		case it.OK:
			s.Stats.ClearSuspect(it.Node)
		case conclusive:
			s.markNoData(set, it.Node, it.Error)
		}
	}
	if !conclusive {
		return "загрузка не прошла ни через один узел: скорее всего, недоступен адрес проверки; отметки узлам не ставились"
	}
	return ""
}

func round1(v float64) float64 { return float64(int(v*10+0.5)) / 10 }
