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
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"corepanel/internal/model"
	"corepanel/internal/stats"
)

// failoverRetry — повтор, пока ядро не отвечает или ни один узел не прошёл проверку.
const failoverRetry = 5 * time.Second

const (
	allDownMax       = time.Minute // до такой паузы растёт повтор, когда не отвечает ни один узел
	offlineFullEvery = time.Minute // без связи всё равно изредка проверяем узлы: вдруг врёт сама проверка интернета
)

// internetProbeURL — второй адрес проверки интернета напрямую: открывается и там, где зарубежные режут.
var internetProbeURL = "https://ya.ru"

// maxVerify — у скольких кандидатов за один выбор проверять передачу данных: каждая неудачная проверка
// длится до probeTimeout, а пока выбор не сделан, пользователь сидит без связи.
const maxVerify = 4

type failoverState struct {
	since      time.Time       // первый шаг после запуска ядра
	picked     bool            // первый выбор после запуска ядра сделан
	allDown    bool            // о недоступности всех узлов уже написано в журнал
	reserve    map[string]bool // упавшие во время работы (только failover_reserve)
	next       time.Time
	lastProbe  time.Time // когда в последний раз проверялась передача данных у текущего узла
	kicked     string    // текущий узел, из-за отметки «данные не идут» которого проверка уже внеочередная
	noted      time.Time // когда в последний раз писали, что адрес проверки, похоже, недоступен
	hourSeen   int64     // час, в начале которого уже перепроверен «плохой в это время» узел
	spares     []string  // запасные узлы (Watch = reserve)
	spareAt    time.Time // когда их в последний раз проверяли
	spareFrom  string    // на каком кандидате остановился поиск запасных
	spareSeen  int       // сколько кандидатов уже перебрано за этот круг
	offline    bool      // нет связи у самого роутера (AllDownPause)
	fullAt     time.Time // когда без связи в последний раз проверяли и узлы
	downRounds int       // сколько проверок подряд не ответил ни один узел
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
				// узел, пойманный на «пинг есть, данных нет», не ждёт очередного срока проверки
				cur := s.Stats.Current(g.Name)
				if cur == "" || cur == st.kicked || !s.Stats.IsSuspect(cur) {
					continue
				}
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
	if st.since.IsZero() {
		st.since = time.Now()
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

	// без связи у роутера серверы не трогаем, только изредка — на случай, если ошиблась сама проверка интернета
	force := false
	switch {
	case !set.Monitor.AllDownPause:
		st.offline = false
	case st.offline && time.Since(st.fullAt) < offlineFullEvery:
		if s.noInternet(ctx, set, g, st, testURL, timeout) {
			return failoverRetry
		}
	case st.offline:
		// редкая тихая проверка: пока не ответил никто, узлам ничего не записывается
		nodes := slices.DeleteFunc(slices.Clone(group.All), func(n string) bool { return n == "direct" })
		if len(rankMembers(ctx, set, nodes, testURL, timeout, nil)) == 0 {
			st.fullAt = time.Now()
			return failoverRetry
		}
		force = true
	case !st.picked || group.Now == "direct": // дальше будут проверяться все узлы сразу
		if s.noInternet(ctx, set, g, st, testURL, timeout) {
			return failoverRetry
		}
	}

	// на «direct» не задерживаемся: он отвечает всегда, а нужен только пока лежат все узлы
	why := "" // почему текущий узел надо менять (stats.Why*)
	if st.picked && group.Now != "" && group.Now != "direct" {
		switch {
		case s.Stats.IsSuspect(group.Now):
			st.kicked = group.Now
			why = stats.WhyNoData
		default:
			// одна потерянная проверка — ещё не сбой
			ok, delay := false, 0
			fails := g.Fails
			if fails < 1 {
				fails = 2
			}
			var err error
			for range fails {
				var d int
				if d, err = clashDelay(ctx, set, group.Now, testURL, timeout); err == nil {
					ok, delay = true, d
					break
				}
			}
			if ctx.Err() != nil {
				return interval
			}
			if coreGone(err) {
				return failoverRetry
			}
			// не отвечает — может, дело не в узле, а в самом интернете
			if !ok && !force && s.noInternet(ctx, set, g, st, testURL, timeout) {
				return failoverRetry
			}
			s.Stats.Check(group.Now, ok, delay)
			switch {
			case !ok:
				why = stats.WhyDown
			case (s.dataCheckDue(set, st, group.Now) || s.badHourDue(set, st, group.Now)) && !s.currentMoves(ctx, set, st, group.Now):
				why = stats.WhyNoData
			}
		}
		if why == "" {
			delete(st.reserve, group.Now)
			st.allDown, st.kicked = false, ""
			st.offline, st.downRounds = false, 0
			s.Stats.SetGroup(g.Name, g.Type, group.Now, reserveNames(g, st))
			if g.Watch == model.WatchReserve {
				s.keepSpares(ctx, set, g, st, group.All, group.Now, testURL, timeout)
			}
			return interval
		}
		if why == stats.WhyDown && g.Type == "failover_reserve" && ctx.Err() == nil {
			if st.reserve == nil {
				st.reserve = map[string]bool{}
			}
			st.reserve[group.Now] = true
		}
	}

	skip := map[string]bool{} // куда без нужды не возвращаемся
	if g.Type == "failover_reserve" {
		for n := range st.reserve {
			skip[n] = true
		}
	}
	for _, n := range s.Stats.Suspects() {
		skip[n] = true
	}
	if set.Monitor.HourMemory {
		for _, n := range s.Stats.BadThisHour() {
			skip[n] = true
		}
	}
	var verify func(context.Context, string) verdict
	errs := map[string]string{}
	if set.Monitor.DataCheck {
		verify = func(ctx context.Context, name string) verdict {
			r := s.probe(ctx, set, name)
			switch {
			case r.Skipped:
				return vSkip
			case r.OK:
				return vPass
			}
			errs[name] = r.Err
			return vFail
		}
	}
	// сразу после запуска ядра узлы ещё поднимаются: первые неудачи выбора сбоями не считаем
	rec := s.Stats.Check
	if !st.picked && time.Since(st.since) < startupGrace {
		rec = func(name string, ok bool, delay int) {
			if ok {
				s.Stats.Check(name, ok, delay)
			}
		}
	}
	var p pick
	// Сначала — узкий круг: запасные и/или узлы из других подсетей. Если там никто не годится, смотрим всех.
	pool := group.All
	if set.Monitor.AvoidSubnet && why != "" {
		if other := otherSubnet(ctx, set, group.All, group.Now); other != nil {
			pool = other
		}
	}
	var narrow [][]string
	if g.Watch == model.WatchReserve && why != "" {
		if spares := usable(st.spares, pool, group.Now, skip); len(spares) > 0 {
			narrow = append(narrow, spares)
		}
	}
	if len(pool) < len(group.All) {
		narrow = append(narrow, pool)
	}
	found := false
	var rejected []string // отвергнутые в узком круге: отметки ставим, только если виноват не адрес проверки
	for _, list := range narrow {
		p = pickMember(ctx, set, list, group.Now, skip, testURL, timeout, verify, rec)
		if p.name != "" && p.name != "direct" && !p.inconclusive && !slices.Contains(p.rejected, p.name) {
			found = true
			break
		}
		for _, n := range p.rejected {
			rejected = append(rejected, n)
			skip[n] = true
		}
	}
	if !found {
		p = pickMember(ctx, set, group.All, group.Now, skip, testURL, timeout, verify, rec)
	}
	if ctx.Err() != nil {
		return interval
	}
	if p.inconclusive && time.Since(st.noted) > time.Hour {
		st.noted = time.Now()
		s.Logs.Add(fmt.Sprintf("[panel] группа %s: проверка передачи данных не прошла ни у одного узла — похоже, недоступен адрес проверки; узел выбран по пингу", g.Name))
	}
	if !p.inconclusive {
		for _, n := range append(rejected, p.rejected...) {
			s.markNoData(set, n, errs[n])
		}
	}
	if p.name == "" {
		if err := clashGetJSON(ctx, set, "/version", 4096, &struct{}{}); err != nil {
			return failoverRetry // не узлы: само ядро перестало отвечать
		}
		if set.Monitor.AllDownPause && s.noInternet(ctx, set, g, st, testURL, timeout) {
			return failoverRetry
		}
		if !st.allDown {
			s.Logs.Add(fmt.Sprintf("[panel] группа %s: ни один узел не отвечает, повторяю проверку", g.Name))
			st.allDown = true
		}
		s.notifyDown(set, g.Name)
		return st.downPause(set)
	}
	if p.name != "direct" {
		st.offline, st.downRounds = false, 0
	}
	if p.verified {
		st.lastProbe = time.Now()
		s.Stats.ClearSuspect(p.name)
	}
	if p.name != group.Now {
		if err := clashCall(ctx, set, http.MethodPut, g.Name, "", nil, map[string]string{"name": p.name}, nil); err != nil {
			s.Logs.Add(fmt.Sprintf("[panel] группа %s: не удалось переключить на %s: %v", g.Name, p.name, err))
			return failoverRetry
		}
		reason, code := "самый быстрый после запуска", stats.WhyStart
		switch {
		case p.tier > 0:
			reason, code = "других рабочих нет, взят узел из резерва", stats.WhyReserve
		case st.picked && group.Now == "direct":
			reason, code = "узел снова отвечает", stats.WhyRecovered
		case st.picked && why == stats.WhyNoData:
			reason, code = "узел "+group.Now+": пинг есть, а данные не идут", stats.WhyNoData
		case st.picked:
			reason, code = "узел "+group.Now+" не отвечает", stats.WhyDown
		}
		s.Logs.Add(fmt.Sprintf("[panel] группа %s: выбран узел %s (%d мс) — %s", g.Name, p.name, p.delay, reason))
		s.Stats.Switch(g.Name, group.Now, p.name, code)
		if p.name == "direct" && st.picked {
			s.notifyDown(set, g.Name)
		}
		if set.Monitor.KillConns && st.picked && group.Now != "direct" && (why == stats.WhyDown || why == stats.WhyNoData) {
			s.killConns(ctx, set, g.Name, group.Now)
		}
	}
	delete(st.reserve, p.name)
	st.picked, st.allDown = true, false
	s.Stats.SetGroup(g.Name, g.Type, p.name, reserveNames(g, st))
	if p.name == "direct" && set.Monitor.AllDownPause { // сидим на direct: все узлы лежат
		return max(interval, st.downPause(set))
	}
	return interval
}

// downPause — пауза после проверки, в которой не ответил никто: 5, 10, 20, 40, 60 секунд.
func (st *failoverState) downPause(set *model.Settings) time.Duration {
	if !set.Monitor.AllDownPause {
		return failoverRetry
	}
	d := failoverRetry << min(st.downRounds, 4)
	st.downRounds++
	return min(d, allDownMax)
}

// noInternet — нет связи у самого роутера: напрямую не открывается ни один из двух адресов. Тогда узлы
// ни при чём: не помечаем их, не переключаемся и не опрашиваем. Без галочки всегда false.
func (s *Supervisor) noInternet(ctx context.Context, set *model.Settings, g model.Group, st *failoverState, testURL string, timeout int) bool {
	if !set.Monitor.AllDownPause {
		return false
	}
	up := false
	for _, u := range []string{testURL, internetProbeURL} {
		_, err := clashDelay(ctx, set, "direct", u, timeout)
		if coreGone(err) {
			return true // ядро перезапускается: ничего не меняем
		}
		if up = err == nil || errors.Is(err, errProbeSkipped); up || ctx.Err() != nil {
			break
		}
	}
	if ctx.Err() != nil {
		return true // ядро останавливается: ничего не меняем
	}
	if up {
		if st.offline {
			st.offline = false
			s.Logs.Add(fmt.Sprintf("[panel] группа %s: связь появилась, проверяю узлы", g.Name))
		}
		return false
	}
	if !st.offline {
		s.Logs.Add(fmt.Sprintf("[panel] группа %s: нет связи у самого роутера — узлы не проверяю и не помечаю", g.Name))
		st.offline, st.fullAt = true, time.Now()
	}
	return true
}

// usable — запасные, которые всё ещё в группе, не текущий узел и без отметок.
func usable(spares, members []string, now string, skip map[string]bool) []string {
	var out []string
	for _, n := range spares {
		if n != now && !skip[n] && slices.Contains(members, n) {
			out = append(out, n)
		}
	}
	return out
}

// spareTries — сколько кандидатов в запасные проверять за один заход: пока идёт перебор, за текущим узлом
// никто не следит, а пачка соединений ко многим серверам заметна.
const spareTries = 4

// keepSpares держит наготове нужное число рабочих запасных узлов. Кандидаты проверяются по одному и только
// пока мест не хватает, чтобы не стучаться ко всем серверам сразу.
func (s *Supervisor) keepSpares(ctx context.Context, set *model.Settings, g model.Group, st *failoverState, members []string, now, testURL string, timeout int) {
	every := time.Duration(g.SpareMinutes) * time.Minute
	if every <= 0 {
		every = 10 * time.Minute
	}
	want := max(g.Spares, 1)
	skip := map[string]bool{}
	for _, n := range s.Stats.Suspects() {
		skip[n] = true
	}
	for n := range st.reserve {
		skip[n] = true
	}
	if set.Monitor.HourMemory {
		for _, n := range s.Stats.BadThisHour() {
			skip[n] = true
		}
	}
	old := usable(st.spares, members, now, skip)
	// всё на месте и срок не подошёл — ничего не проверяем
	if time.Since(st.spareAt) < every && len(old) == len(st.spares) {
		return
	}
	st.spareAt = time.Now()
	// сначала прежние запасные, потом остальные по кругу — после того, на ком остановились в прошлый раз
	at := slices.Index(members, st.spareFrom)
	if at < 0 {
		at = slices.Index(members, now)
	}
	var rest []string
	for i := range members {
		if n := members[(at+1+i)%len(members)]; n != now && n != "direct" && !skip[n] && !slices.Contains(old, n) {
			rest = append(rest, n)
		}
	}
	if set.Monitor.AvoidSubnet { // запасной из той же подсети при сбое всё равно не будет взят первым
		if other := otherSubnet(ctx, set, rest, now); other != nil {
			for _, n := range rest {
				if !slices.Contains(other, n) {
					other = append(other, n)
				}
			}
			rest = other
		}
	}
	var spares []string
	tries, seen, cut := 0, 0, false
	for i, n := range append(append([]string(nil), old...), rest...) {
		if len(spares) >= want || ctx.Err() != nil {
			break
		}
		if tries == spareTries {
			cut = true
			break
		}
		tries++
		d, err := clashDelay(ctx, set, n, testURL, timeout)
		if ctx.Err() != nil || coreGone(err) {
			return
		}
		s.Stats.Check(n, err == nil, d)
		if i >= len(old) {
			seen++
			st.spareFrom = n
		}
		if err == nil {
			spares = append(spares, n)
		}
	}
	st.spareSeen += seen
	if cut && st.spareSeen < len(rest) {
		st.spareAt = time.Time{} // не добрали: продолжим на следующем шаге, не дожидаясь срока
	} else {
		st.spareFrom, st.spareSeen = "", 0
	}
	if len(spares) > 0 && !slices.Equal(spares, st.spares) {
		s.Logs.Add(fmt.Sprintf("[panel] группа %s: запасные узлы: %s", g.Name, strings.Join(spares, ", ")))
	}
	st.spares = spares
}

// reserveNames — резерв группы для отчёта.
func reserveNames(g model.Group, st *failoverState) []string {
	if g.Type != "failover_reserve" {
		return nil
	}
	out := make([]string, 0, len(st.reserve))
	for n := range st.reserve {
		out = append(out, n)
	}
	return out
}

// verdict — итог проверки передачи данных у кандидата.
type verdict int

const (
	vPass verdict = iota // данные идут
	vSkip                // проверить нельзя (проверка выключена для узла или ядро без проверочного входа)
	vFail                // пинг есть, данные не идут
)

// ranked — узел, ответивший на проверку задержки.
type ranked struct {
	name  string
	delay int
}

// pick — итог выбора узла в группе.
type pick struct {
	name         string
	delay        int
	tier         int      // 0 — обычный узел, 1 — из резерва или с отметкой, 2 — текущий узел
	verified     bool     // данные через выбранный узел проверены и идут
	rejected     []string // узлы, у которых пинг есть, а данные не идут
	inconclusive bool     // не прошёл ни один: скорее всего, недоступен сам адрес проверки
}

// pickMember выбирает узел по очереди: сначала из не падавших, затем из резерва, затем текущий
// (вдруг поднялся) и только потом «direct» — он всегда быстрее VPN и годится лишь как запасной.
// Внутри очереди берётся самый быстрый; если включена проверка передачи данных (verify), то самый
// быстрый из тех, у кого данные действительно идут. rec получает итог каждой проверки задержки.
func pickMember(ctx context.Context, set *model.Settings, members []string, now string, skip map[string]bool, testURL string, timeout int,
	verify func(context.Context, string) verdict, rec func(name string, ok bool, delay int)) pick {
	var fresh, held, current []string
	direct := false
	for _, m := range members {
		switch {
		case m == "direct":
			direct = true
		case !skip[m]:
			fresh = append(fresh, m)
		case m != now:
			held = append(held, m)
		default:
			current = append(current, m)
		}
	}
	var (
		first    *ranked // лучший по пингу из всех ответивших: на него откатываемся, когда проверка данных ничего не дала
		firstTie int
		failed   []string
		tried    int
	)
	for i, tier := range [][]string{fresh, held, current} {
		for _, r := range rankMembers(ctx, set, tier, testURL, timeout, rec) {
			if first == nil {
				c := r
				first, firstTie = &c, i
			}
			if verify == nil || tried >= maxVerify {
				return pick{name: r.name, delay: r.delay, tier: i, rejected: failed}
			}
			tried++
			switch verify(ctx, r.name) {
			case vPass:
				return pick{name: r.name, delay: r.delay, tier: i, verified: true, rejected: failed}
			case vSkip:
				return pick{name: r.name, delay: r.delay, tier: i, rejected: failed}
			}
			failed = append(failed, r.name)
		}
	}
	if len(failed) >= 2 { // отвергнуты все: надёжнее считать неисправным адрес проверки, а не все узлы сразу
		return pick{name: first.name, delay: first.delay, tier: firstTie, inconclusive: true}
	}
	if direct && len(failed) == 1 && ctx.Err() == nil { // единственный узел не передаёт данные — лучше direct, чем тупик
		if d, err := clashDelay(ctx, set, "direct", testURL, timeout); err == nil {
			return pick{name: "direct", delay: d, rejected: failed}
		}
	}
	if first != nil {
		return pick{name: first.name, delay: first.delay, tier: firstTie, rejected: failed}
	}
	if direct {
		if d, err := clashDelay(ctx, set, "direct", testURL, timeout); err == nil {
			return pick{name: "direct", delay: d}
		}
	}
	return pick{}
}

// rankMembers — отвечающие участники по возрастанию задержки.
func rankMembers(ctx context.Context, set *model.Settings, members []string, testURL string, timeout int, rec func(string, bool, int)) []ranked {
	var (
		mu  sync.Mutex
		wg  sync.WaitGroup
		out []ranked
	)
	slots := make(chan struct{}, set.ConnLimit.ParallelChecks())
	for _, m := range members {
		wg.Add(1)
		slots <- struct{}{}
		go func() {
			defer func() { <-slots; wg.Done() }()
			d, err := clashDelay(ctx, set, m, testURL, timeout)
			if ctx.Err() != nil || coreGone(err) {
				return // остановка ядра, а не сбой узла
			}
			if rec != nil {
				rec(m, err == nil, d)
			}
			if err != nil {
				return
			}
			mu.Lock()
			defer mu.Unlock()
			out = append(out, ranked{m, d})
		}()
	}
	wg.Wait()
	sort.Slice(out, func(i, j int) bool {
		if out[i].delay != out[j].delay {
			return out[i].delay < out[j].delay
		}
		return out[i].name < out[j].name
	})
	return out
}

// probe проверяет передачу данных через узел и записывает итог в статистику.
func (s *Supervisor) probe(ctx context.Context, set *model.Settings, node string) probeResult {
	r := dataProbe(ctx, set, node)
	if !r.Skipped && ctx.Err() == nil {
		s.health.checked(node)
		s.Stats.Probe(node, r.ProbeResult)
	}
	return r
}

// dataCheckDue: пора ли перепроверить передачу данных у текущего узла.
func (s *Supervisor) dataCheckDue(set *model.Settings, st *failoverState, node string) bool {
	return set.Monitor.DataCheck && set.ProbePort(node) != 0 && time.Since(st.lastProbe) >= set.Monitor.ProbeEvery() &&
		!s.health.provenWithin(node, set.Monitor.ProbeEvery())
}

// currentMoves проверяет передачу данных у текущего узла; false — данные не идут (узел помечен).
func (s *Supervisor) currentMoves(ctx context.Context, set *model.Settings, st *failoverState, node string) bool {
	r := s.probe(ctx, set, node)
	if ctx.Err() != nil || r.Skipped {
		return true
	}
	st.lastProbe = time.Now()
	if r.OK {
		s.Stats.ClearSuspect(node)
		return true
	}
	return !s.markNoData(set, node, r.Err)
}

// markNoData помечает узел «пинг есть, данных нет»: в группах «быстрый до сбоя» на него не возвращаются, пока
// отметка не истечёт или проверка загрузкой не пройдёт.
// false — отметка не поставлена: напрямую тоже плохо, значит, виноват не узел.
func (s *Supervisor) markNoData(set *model.Settings, node, detail string) bool {
	if detail == "" {
		detail = "данные не передаются"
	}
	if !s.nodeToBlame(set, node) {
		return false
	}
	if s.Stats.SetSuspect(node, set.Monitor.SuspectTTL(), detail) {
		s.Logs.Add(fmt.Sprintf("[panel] узел %s не передаёт данные (пинг есть): %s", node, detail))
	}
	return true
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

// coreGone — не ответило само управление ядром (ядро останавливается или перезапускается), а не узел не
// прошёл проверку. Такое нельзя записывать узлу в сбои.
func coreGone(err error) bool {
	var transport *url.Error
	// истёкшее ожидание не в счёт: так выглядит и зависшая проверка одного узла
	return errors.As(err, &transport) && !transport.Timeout()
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
