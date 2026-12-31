package supervisor

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"corepanel/internal/model"
	"corepanel/internal/stats"
)

// rig — поддельное ядро (Clash API) и поддельные проверочные входы для группы из a, b, c и direct.
type rig struct {
	t      *testing.T
	mu     sync.Mutex
	now    string
	delays map[string]int
	data   map[string]string // узел → "ok" | "stall" | "dead"
	set    *model.Settings
	sup    *Supervisor
	st     *failoverState
	g      model.Group
	pings  map[string]int  // сколько раз спрашивали задержку
	gone   map[string]bool // ядро останавливается: на проверку этого узла обрывает соединение
	probes map[string]int  // сколько раз скачивали через узел
}

func newRig(t *testing.T, typ string, dataCheck bool) *rig {
	t.Helper()
	r := &rig{t: t, now: "a", delays: map[string]int{"a": 50, "b": 20, "c": 90, "direct": 1},
		data: map[string]string{"a": "ok", "b": "ok", "c": "ok"}, probes: map[string]int{}, pings: map[string]int{}}
	core := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		r.mu.Lock()
		defer r.mu.Unlock()
		name, isDelay := strings.CutSuffix(strings.TrimPrefix(req.URL.Path, "/proxies/"), "/delay")
		if isDelay {
			r.pings[name]++
		}
		switch {
		case isDelay && r.gone[name]:
			panic(http.ErrAbortHandler)
		case isDelay && r.delays[name] > 0:
			fmt.Fprintf(w, `{"delay":%d}`, r.delays[name])
		case isDelay:
			w.WriteHeader(http.StatusGatewayTimeout)
		case req.Method == http.MethodPut:
			var body struct{ Name string }
			json.NewDecoder(req.Body).Decode(&body)
			r.now = body.Name
			w.WriteHeader(http.StatusNoContent)
		default:
			fmt.Fprintf(w, `{"type":"Selector","now":%q,"all":["a","b","c","direct"]}`, r.now)
		}
	}))
	t.Cleanup(core.Close)

	r.set = model.Default()
	r.set.General.Controller = strings.TrimPrefix(core.URL, "http://")
	for _, n := range []string{"a", "b", "c"} {
		r.set.Nodes = append(r.set.Nodes, model.Node{Name: n, Type: map[string]string{"a": "vless", "b": "trojan", "c": "vless"}[n], Server: n + ".example", Port: 443})
	}
	r.g = model.Group{Name: "Proxy", Type: typ, Interval: 30, Members: []string{"a", "b", "c", "direct"}}
	r.set.Groups = []model.Group{r.g}
	if dataCheck {
		r.set.Monitor = model.Monitor{DataCheck: true, ProbePort: 20000, ProbeURL: "http://files.invalid/x?bytes={bytes}", ProbeKB: 64}
		ports := map[int]string{}
		for _, n := range []string{"a", "b", "c"} {
			node := n
			px := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				r.mu.Lock()
				mode := r.data[node]
				r.probes[node]++
				r.mu.Unlock()
				switch mode {
				case "ok":
					w.Write(make([]byte, 80*1024))
				case "stall":
					w.Header().Set("Content-Length", "65536")
					w.WriteHeader(200)
					w.(http.Flusher).Flush()
					<-req.Context().Done()
				default:
					http.Error(w, "dead", http.StatusBadGateway)
				}
			}))
			t.Cleanup(px.Close)
			ports[r.set.ProbePort(node)] = strings.TrimPrefix(px.URL, "http://")
		}
		old := probeAddr
		probeAddr = func(port int) string {
			if a, ok := ports[port]; ok {
				return a
			}
			return net.JoinHostPort("127.0.0.1", "1")
		}
		oldT := probeTimeout
		probeTimeout = 600 * time.Millisecond
		t.Cleanup(func() { probeAddr, probeTimeout = old, oldT })
	}
	r.sup = &Supervisor{Logs: NewLogBuffer(100), Stats: stats.New(), getSet: func() *model.Settings { return r.set }}
	r.st = &failoverState{}
	return r
}

func (r *rig) step(want, what string, change func()) {
	r.t.Helper()
	r.mu.Lock()
	if change != nil {
		change()
	}
	r.mu.Unlock()
	r.sup.failoverStep(context.Background(), r.set, r.g, r.st)
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.now != want {
		r.t.Errorf("%s: выбран %s, ожидался %s", what, r.now, want)
	}
}

func (r *rig) report() stats.Report {
	return r.sup.Stats.Report(StatsProtocols(r.set), "all", 50)
}

func (r *rig) logs() string {
	return strings.Join(r.sup.Logs.Tail(100), "\n")
}

func node(rep stats.Report, name string) stats.NodeReport {
	for _, n := range rep.Nodes {
		if n.Name == name {
			return n
		}
	}
	return stats.NodeReport{}
}

func TestFailoverRecordsStatistics(t *testing.T) {
	r := newRig(t, "failover", false)
	r.step("b", "после запуска — самый быстрый", nil)
	r.step("c", "b упал", func() { r.delays["b"] = 0; r.delays["a"] = 200 })
	r.step("b", "c упал, b поднялся", func() { r.delays["c"] = 0; r.delays["b"] = 30 })
	rep := r.report()
	if len(rep.Groups) != 1 || rep.Groups[0].Switches != 2 || rep.Groups[0].Current != "b" {
		t.Fatalf("группа: %+v", rep.Groups)
	}
	b, c := node(rep, "b"), node(rep, "c")
	if b.Outages != 1 || b.Away != 1 || b.To != 2 || c.Outages != 1 || c.Away != 1 {
		t.Fatalf("b=%+v c=%+v", b, c)
	}
	if rep.Groups[0].LastWhy != stats.WhyDown {
		t.Fatalf("причина: %s", rep.Groups[0].LastWhy)
	}
	var kinds []string
	for _, e := range rep.Events {
		kinds = append(kinds, e.Kind)
	}
	if !strings.Contains(strings.Join(kinds, ","), stats.EvDown) || !strings.Contains(strings.Join(kinds, ","), stats.EvSwitch) {
		t.Fatalf("события: %v", kinds)
	}
}

func TestFailoverDoesNotReturnToNodeWithoutData(t *testing.T) {
	r := newRig(t, "failover", false) // даже обычный failover не возвращается на узел «пинг есть, данных нет»
	r.step("b", "после запуска", nil)
	r.sup.Stats.SetSuspect("b", time.Hour, "тест")
	r.step("a", "узел с отметкой — уходим, хотя пинг у него лучший", nil)
	rep := r.report()
	if rep.Groups[0].LastWhy != stats.WhyNoData {
		t.Fatalf("причина: %s", rep.Groups[0].LastWhy)
	}
	r.step("c", "a упал — берём c, а не b с отметкой", func() { r.delays["a"] = 0 })
	r.step("b", "остальных нет — отмеченный узел всё же лучше, чем ничего", func() { r.delays["c"] = 0 })
	if !strings.Contains(r.logs(), "взят узел из резерва") {
		t.Fatalf("журнал: %s", r.logs())
	}
}

func TestFailoverVerifiesDataBeforeChoosing(t *testing.T) {
	r := newRig(t, "failover", true)
	r.data["b"] = "stall" // у b лучший пинг, но данные не идут
	r.step("a", "b отвергнут проверкой данных", nil)
	rep := r.report()
	b := node(rep, "b")
	if b.Status != stats.StatusNoData || !b.Suspect || b.NoData != 1 || !strings.Contains(b.SuspectWhy, "получено 0") {
		t.Fatalf("b: %+v", b)
	}
	a := node(rep, "a")
	if a.Speed <= 0 || a.Status == stats.StatusNoData {
		t.Fatalf("a: %+v", a)
	}
	if !strings.Contains(r.logs(), "узел b не передаёт данные") {
		t.Fatalf("журнал: %s", r.logs())
	}
	// b исправился, но группа остаётся на a: отметка действует
	r.data["b"] = "ok"
	r.step("a", "поднявшийся b не перетягивает", nil)
}

func TestFailoverDataCheckInconclusiveWhenEverythingFails(t *testing.T) {
	r := newRig(t, "failover", true)
	for n := range r.data {
		r.data[n] = "dead" // недоступен сам адрес проверки
	}
	r.step("b", "выбор по пингу", nil)
	if s := r.sup.Stats.Suspects(); len(s) != 0 {
		t.Fatalf("отметки при ненадёжной проверке: %v", s)
	}
	if !strings.Contains(r.logs(), "недоступен адрес проверки") {
		t.Fatalf("журнал: %s", r.logs())
	}
}

func TestFailoverPeriodicDataCheckMovesOffBrokenCurrent(t *testing.T) {
	r := newRig(t, "failover", true)
	r.step("b", "после запуска", nil)
	r.mu.Lock()
	r.data["b"] = "stall" // со временем данные через b перестали идти, пинг по-прежнему хороший
	r.mu.Unlock()
	r.st.lastProbe = time.Now() // срок перепроверки ещё не вышел
	r.step("b", "до срока проверки данных остаёмся", nil)
	r.st.lastProbe = time.Now().Add(-time.Hour)
	r.step("a", "перепроверка нашла «данных нет»", nil)
	if rep := r.report(); rep.Groups[0].LastWhy != stats.WhyNoData || node(rep, "b").Status != stats.StatusNoData {
		t.Fatalf("%+v %+v", rep.Groups[0], node(rep, "b"))
	}
}

func TestFailoverSkipsDataCheckForUnlistedNode(t *testing.T) {
	r := newRig(t, "failover", true)
	r.set.Monitor.ProbePort = 20000
	// проверочные входы не слушают (ядро старое): выбор идёт по пингу, ничего не помечается
	probeAddr = func(int) string { return net.JoinHostPort("127.0.0.1", "1") }
	r.step("b", "проверить нельзя — выбор по пингу", nil)
	if s := r.sup.Stats.Suspects(); len(s) != 0 {
		t.Fatalf("%v", s)
	}
}

func TestAnalyzeConnectionsFindsStalledNode(t *testing.T) {
	now := time.Now()
	old := now.Add(-time.Minute).Format(time.RFC3339Nano)
	mk := func(id, node string, up, down uint64) clashConn {
		c := clashConn{ID: id, Upload: up, Download: down, Start: old, Chains: []string{node, "Proxy"}}
		c.Metadata.Network = "tcp"
		return c
	}
	nodes := map[string]bool{"a": true, "b": true}
	groups := map[string]bool{"Proxy": true}
	conns := []clashConn{
		mk("1", "a", 2000, 0), mk("2", "a", 3000, 0), mk("3", "a", 1500, 0), // a: три соединения ждут ответа
		mk("4", "b", 2000, 0), mk("5", "b", 500, 90000), // b: одно ждёт, одно живое
	}
	udp := mk("6", "a", 5000, 0)
	udp.Metadata.Network = "udp"
	conns = append(conns, udp)
	young := mk("7", "a", 5000, 0)
	young.Start = now.Add(-2 * time.Second).Format(time.RFC3339Nano)
	conns = append(conns, young)

	rounds, next := analyzeConnections(conns, nil, now, nodes, groups)
	if r := rounds["a"]; r == nil || r.stalled != 3 || r.healthy != 0 {
		t.Fatalf("a: %+v", r)
	}
	if r := rounds["b"]; r == nil || r.stalled != 1 || r.healthy != 1 || r.down != 90000 {
		t.Fatalf("b: %+v", r)
	}
	if len(next) != len(conns) {
		t.Fatalf("next: %d", len(next))
	}
	// на следующем опросе по соединению 1 пошли данные — узел a жив
	conns[0].Download = 400
	rounds, _ = analyzeConnections(conns, next, now.Add(15*time.Second), nodes, groups)
	if r := rounds["a"]; r.healthy != 1 || r.stalled != 2 {
		t.Fatalf("a после данных: %+v", r)
	}
	// узел находится по любому порядку цепочки
	if leafNode([]string{"Proxy", "b"}, nodes, groups) != "b" || leafNode([]string{"b", "Proxy"}, nodes, groups) != "b" {
		t.Fatal("порядок цепочки")
	}
	if leafNode([]string{"Proxy", "direct"}, nodes, groups) != "" {
		t.Fatal("direct не узел")
	}
}

// monitorCore изображает Clash API с /proxies, /traffic и /connections.
// delay — ответ проверки задержки в мс; без него проверка не проходит.
func monitorCore(t *testing.T, conns func() []clashConn, proxies func() string, delay ...int) *model.Settings {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/proxies":
			fmt.Fprint(w, proxies())
		case "/traffic":
			fmt.Fprintln(w, `{"up":1000,"down":250000}`)
		case "/connections":
			json.NewEncoder(w).Encode(map[string]any{"connections": conns()})
		default:
			if strings.HasSuffix(r.URL.Path, "/delay") {
				if len(delay) > 0 {
					fmt.Fprintf(w, `{"delay":%d}`, delay[0])
				} else {
					w.WriteHeader(http.StatusGatewayTimeout)
				}
				return
			}
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	set := model.Default()
	set.General.Controller = strings.TrimPrefix(srv.URL, "http://")
	set.Nodes = []model.Node{{Name: "a", Type: "vless", Server: "a.example", Port: 443}, {Name: "b", Type: "trojan", Server: "b.example", Port: 443}}
	set.Groups = []model.Group{{Name: "auto", Type: "urltest", Members: []string{"a", "b"}}}
	return set
}

func TestPollConnectionsMarksStalledNodeAfterTwoRounds(t *testing.T) {
	old := time.Now().Add(-time.Minute).Format(time.RFC3339Nano)
	var mu sync.Mutex
	stalled := true
	conns := func() []clashConn {
		mu.Lock()
		defer mu.Unlock()
		var out []clashConn
		for i := range 3 {
			c := clashConn{ID: fmt.Sprint("a", i), Upload: 4000, Start: old, Chains: []string{"a", "auto"}}
			if !stalled {
				c.Download = 50000 * uint64(i+1)
			}
			c.Metadata.Network = "tcp"
			out = append(out, c)
		}
		return out
	}
	set := monitorCore(t, conns, func() string { return `{"proxies":{}}` })
	sup := &Supervisor{Logs: NewLogBuffer(50), Stats: stats.New()}
	ms := newMonitorState()
	sup.pollConnections(context.Background(), set, ms)
	if sup.Stats.IsSuspect("a") {
		t.Fatal("одного опроса мало")
	}
	sup.pollConnections(context.Background(), set, ms)
	if !sup.Stats.IsSuspect("a") {
		t.Fatal("после двух опросов узел должен быть помечен")
	}
	if !strings.Contains(strings.Join(sup.Logs.Tail(100), "\n"), "узел a не передаёт данные") {
		t.Fatalf("журнал: %v", sup.Logs.Tail(100))
	}
	mu.Lock()
	stalled = false
	mu.Unlock()
	sup.pollConnections(context.Background(), set, ms)
	if sup.Stats.IsSuspect("a") {
		t.Fatal("пошли данные — отметка снимается")
	}
}

func TestPollConnectionsStallIsDoubleCheckedByDownload(t *testing.T) {
	old := time.Now().Add(-time.Minute).Format(time.RFC3339Nano)
	conns := func() []clashConn {
		var out []clashConn
		for i := range 3 {
			c := clashConn{ID: fmt.Sprint("a", i), Upload: 4000, Start: old, Chains: []string{"a", "auto"}}
			c.Metadata.Network = "tcp"
			out = append(out, c)
		}
		return out
	}
	set := monitorCore(t, conns, func() string { return `{"proxies":{}}` })
	// проверка загрузкой включена и проходит: тихие соединения — не сбой
	px := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write(make([]byte, 80*1024)) }))
	t.Cleanup(px.Close)
	set.Groups[0].Type = "failover"
	set.Monitor = model.Monitor{DataCheck: true, ProbePort: 20100, ProbeURL: "http://files.invalid/x?bytes={bytes}", ProbeKB: 64}
	old2 := probeAddr
	probeAddr = func(int) string { return strings.TrimPrefix(px.URL, "http://") }
	t.Cleanup(func() { probeAddr = old2 })

	sup := &Supervisor{Logs: NewLogBuffer(50), Stats: stats.New()}
	ms := newMonitorState()
	sup.pollConnections(context.Background(), set, ms)
	sup.pollConnections(context.Background(), set, ms)
	if sup.Stats.IsSuspect("a") {
		t.Fatalf("проверка загрузкой прошла, отметки быть не должно: %v", sup.Logs.Tail(100))
	}
	if !strings.Contains(strings.Join(sup.Logs.Tail(100), "\n"), "это не сбой") {
		t.Fatalf("журнал: %v", sup.Logs.Tail(100))
	}
}

func TestPollProxiesSeesCoreSwitchesAndFailures(t *testing.T) {
	var mu sync.Mutex
	now, aTime := "a", time.Now()
	aHist := true
	proxies := func() string {
		mu.Lock()
		defer mu.Unlock()
		hist := "[]"
		if aHist {
			hist = fmt.Sprintf(`[{"time":%q,"delay":80}]`, aTime.Format(time.RFC3339Nano))
		}
		return fmt.Sprintf(`{"proxies":{"auto":{"type":"URLTest","now":%q},"a":{"type":"VLESS","history":%s},"b":{"type":"Trojan","history":[]}}}`, now, hist)
	}
	set := monitorCore(t, func() []clashConn { return nil }, proxies)
	sup := &Supervisor{Logs: NewLogBuffer(50), Stats: stats.New()}
	ms := newMonitorState()
	ms.started = time.Now().Add(-time.Hour) // начальный отрезок, когда сбои не считаются, прошёл
	rep := func() stats.Report { return sup.Stats.Report(StatsProtocols(set), "all", 20) }

	sup.pollProxies(context.Background(), set, ms) // первое наблюдение — отправная точка
	if r := rep(); r.Groups[0].Switches != 0 || node(r, "a").Checks != 0 {
		t.Fatalf("первое наблюдение не событие: %+v", r)
	}
	mu.Lock()
	aTime = aTime.Add(time.Minute) // новая проверка a в истории
	mu.Unlock()
	sup.pollProxies(context.Background(), set, ms)
	if r := rep(); node(r, "a").Checks != 1 || node(r, "a").Delay != 80 {
		t.Fatalf("a: %+v", node(r, "a"))
	}
	sup.pollProxies(context.Background(), set, ms) // та же запись — второй раз не считается
	if node(rep(), "a").Checks != 1 {
		t.Fatal("одна проверка посчитана дважды")
	}
	mu.Lock()
	now, aHist = "b", false // ядро переключило группу, а у a пропала история — признак неудачной проверки
	mu.Unlock()
	sup.pollProxies(context.Background(), set, ms)
	r := rep()
	if g := r.Groups[0]; g.Switches != 1 || g.LastFrom != "a" || g.LastTo != "b" || g.LastWhy != stats.WhyCore {
		t.Fatalf("группа: %+v", g)
	}
	if a := node(r, "a"); a.Fails != 1 || a.Status != stats.StatusDown {
		t.Fatalf("a: %+v", a)
	}
}

func TestPollTrafficAndObserved(t *testing.T) {
	set := monitorCore(t, func() []clashConn { return nil }, func() string { return `{"proxies":{}}` })
	sup := &Supervisor{Logs: NewLogBuffer(10), Stats: stats.New()}
	sup.pollTraffic(context.Background(), set)
	tr := sup.Stats.Report(StatsProtocols(set), "all", 1).Traffic
	if tr.Down != 250000 || tr.Up != 1000 || tr.Peak != 250000 {
		t.Fatalf("%+v", tr)
	}
}

func TestScanMarksNodesAndIsInconclusiveWhenAllFail(t *testing.T) {
	r := newRig(t, "failover", true)
	r.data["b"] = "stall"
	if err := r.sup.StartScan(r.set); err != nil {
		t.Fatal(err)
	}
	waitScan(t, r.sup)
	sc := r.sup.Scan()
	if sc.Total != 3 || sc.Done != 3 || sc.Note != "" {
		t.Fatalf("%+v", sc)
	}
	var okN int
	for _, it := range sc.Items {
		if it.OK {
			okN++
			if it.Mbit <= 0 || it.KB < 64 {
				t.Errorf("%+v", it)
			}
		}
	}
	if okN != 2 || !r.sup.Stats.IsSuspect("b") || r.sup.Stats.IsSuspect("a") {
		t.Fatalf("ok=%d suspects=%v", okN, r.sup.Stats.Suspects())
	}
	if err := r.sup.StartScan(r.set); err != nil { // второй обход после первого разрешён
		t.Fatal(err)
	}
	waitScan(t, r.sup)

	// адрес проверки недоступен: ни у кого не прошло — отметки не ставятся
	r2 := newRig(t, "failover", true)
	for n := range r2.data {
		r2.data[n] = "dead"
	}
	if err := r2.sup.StartScan(r2.set); err != nil {
		t.Fatal(err)
	}
	waitScan(t, r2.sup)
	if sc := r2.sup.Scan(); !strings.Contains(sc.Note, "недоступен адрес проверки") || len(r2.sup.Stats.Suspects()) != 0 {
		t.Fatalf("%+v %v", sc, r2.sup.Stats.Suspects())
	}
}

func TestScanRefusedWhenDisabled(t *testing.T) {
	r := newRig(t, "failover", false)
	if err := r.sup.StartScan(r.set); err == nil {
		t.Fatal("проверка выключена — обход невозможен")
	}
}

func waitScan(t *testing.T, s *Supervisor) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		if !s.Scan().Running {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("обход не закончился")
}

func TestPollProxiesIgnoresFailuresRightAfterCoreStart(t *testing.T) {
	var mu sync.Mutex
	hist := true
	proxies := func() string {
		mu.Lock()
		defer mu.Unlock()
		h := "[]"
		if hist {
			h = fmt.Sprintf(`[{"time":%q,"delay":80}]`, time.Now().Format(time.RFC3339Nano))
		}
		return fmt.Sprintf(`{"proxies":{"auto":{"type":"URLTest","now":"a"},"a":{"type":"VLESS","history":%s}}}`, h)
	}
	set := monitorCore(t, func() []clashConn { return nil }, proxies)
	sup := &Supervisor{Logs: NewLogBuffer(10), Stats: stats.New()}
	ms := newMonitorState() // ядро только что запущено
	sup.pollProxies(context.Background(), set, ms)
	mu.Lock()
	hist = false
	mu.Unlock()
	sup.pollProxies(context.Background(), set, ms)
	if n := node(sup.Stats.Report(StatsProtocols(set), "all", 5), "a"); n.Fails != 0 || n.Status == stats.StatusDown {
		t.Fatalf("в первую минуту сбой не считается: %+v", n)
	}
}
