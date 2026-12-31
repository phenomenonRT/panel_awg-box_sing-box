package stats

import (
	"path/filepath"
	"testing"
	"time"
)

type clock struct{ t time.Time }

func (c *clock) now() time.Time      { return c.t }
func (c *clock) add(d time.Duration) { c.t = c.t.Add(d) }

func newTest() (*Stats, *clock) {
	c := &clock{t: time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)}
	s := New()
	s.Now = c.now
	s.since = c.t
	return s, c
}

var protos = map[string]string{"a": "vless", "b": "trojan", "c": "vless"}

func find(r Report, name string) NodeReport {
	for _, n := range r.Nodes {
		if n.Name == name {
			return n
		}
	}
	return NodeReport{}
}

func kinds(r Report) []string {
	var k []string
	for _, e := range r.Events {
		k = append(k, e.Kind)
	}
	return k
}

func TestOutageIsCountedOncePerFall(t *testing.T) {
	s, c := newTest()
	s.Check("a", true, 40)
	s.Check("a", false, 0)
	c.add(10 * time.Second)
	s.Check("a", false, 0) // всё ещё лежит: второй сбой подряд — не новый обрыв
	c.add(20 * time.Second)
	s.Check("a", true, 50)
	n := find(s.Report(protos, "all", 10), "a")
	if n.Outages != 1 || n.Checks != 4 || n.Fails != 2 || n.FailPct != 50 {
		t.Fatalf("%+v", n)
	}
	if n.DownTotalS != 30 || n.Status != StatusOK {
		t.Fatalf("downtime %d status %s", n.DownTotalS, n.Status)
	}
	got := kinds(s.Report(protos, "all", 10))
	if len(got) != 2 || got[0] != EvUp || got[1] != EvDown { // от новых к старым
		t.Fatalf("%v", got)
	}
}

func TestStillDownIsReportedAsDown(t *testing.T) {
	s, c := newTest()
	s.Check("a", false, 0)
	s.Check("b", true, 10) // не все узлы лежат — «плохо» ещё не наступило
	c.add(time.Minute)
	r := s.Report(protos, "all", 10)
	n := find(r, "a")
	if n.Status != StatusDown || n.DownTotalS != 60 || r.Summary.Down != 1 || r.Summary.Level != LevelWarn {
		t.Fatalf("%+v %+v", n, r.Summary)
	}
}

func TestUnstableByOutages(t *testing.T) {
	s, c := newTest()
	for range 3 {
		s.Check("a", true, 10)
		s.Check("a", false, 0)
		c.add(time.Minute)
	}
	s.Check("a", true, 10)
	r := s.Report(protos, "24h", 10)
	if n := find(r, "a"); n.Status != StatusUnstable || n.Outages != 3 {
		t.Fatalf("%+v", n)
	}
	if r.Summary.Unstable != 1 {
		t.Fatalf("%+v", r.Summary)
	}
}

func TestStableNodeWithRareFailIsOK(t *testing.T) {
	s, _ := newTest()
	for range 30 {
		s.Check("a", true, 10)
	}
	s.Check("a", false, 0)
	s.Check("a", true, 10)
	if n := find(s.Report(protos, "24h", 10), "a"); n.Status != StatusOK {
		t.Fatalf("%+v", n)
	}
}

func TestWindowForgetsOldHours(t *testing.T) {
	s, c := newTest()
	for range 3 {
		s.Check("a", false, 0)
		s.Check("a", true, 10)
	}
	c.add(25 * time.Hour)
	s.Check("a", true, 10)
	day := find(s.Report(protos, "24h", 10), "a")
	all := find(s.Report(protos, "all", 10), "a")
	if day.Outages != 0 || day.Checks != 1 || day.Status != StatusOK {
		t.Fatalf("day %+v", day)
	}
	if all.Outages != 3 || all.Checks != 7 {
		t.Fatalf("all %+v", all)
	}
}

func TestSwitchCountersAndGroup(t *testing.T) {
	// первый выбор (WhyStart) переключением не считается
	s, _ := newTest()
	s.Switch("g", "", "a", WhyStart)
	s.Switch("g", "a", "b", WhyDown)
	s.Switch("g", "b", "direct", WhyDown)
	s.SetGroup("g", "failover_reserve", "direct", []string{"a"})
	r := s.Report(protos, "all", 10)
	if len(r.Groups) != 1 || r.Groups[0].Switches != 2 || r.Groups[0].Current != "direct" || r.Groups[0].LastWhy != WhyDown {
		t.Fatalf("%+v", r.Groups)
	}
	a := find(r, "a")
	if a.To != 1 || a.Away != 1 || a.Status != StatusReserve || len(a.InReserve) != 1 {
		t.Fatalf("%+v", a)
	}
	if find(r, "b").Away != 1 {
		t.Fatalf("%+v", find(r, "b"))
	}
	if r.Summary.Switches != 2 || r.Summary.Reserve != 1 {
		t.Fatalf("%+v", r.Summary)
	}
	if _, ok := map[string]bool{"direct": true}["direct"]; !ok || find(r, "direct").Name != "" {
		t.Fatal("direct не узел")
	}
}

func TestSuspectLifecycle(t *testing.T) {
	s, c := newTest()
	s.Check("a", true, 20)
	if !s.SetSuspect("a", 30*time.Minute, "загрузка не пошла") {
		t.Fatal("первая отметка должна быть новой")
	}
	if s.SetSuspect("a", 30*time.Minute, "ещё раз") {
		t.Fatal("повторная отметка не новая")
	}
	if !s.IsSuspect("a") || len(s.Suspects()) != 1 {
		t.Fatal("узел должен быть подозрительным")
	}
	r := s.Report(protos, "all", 10)
	if n := find(r, "a"); n.Status != StatusNoData || n.NoData != 1 || !n.Suspect || r.Summary.NoData != 1 {
		t.Fatalf("%+v", n)
	}
	c.add(31 * time.Minute)
	if s.IsSuspect("a") {
		t.Fatal("отметка должна истечь")
	}
	s.SetSuspect("a", time.Hour, "x")
	if !s.ClearSuspect("a") || s.ClearSuspect("a") {
		t.Fatal("снять отметку можно один раз")
	}
	var nodata, ok int
	for _, e := range s.Report(protos, "all", 10).Events {
		switch e.Kind {
		case EvNoData:
			nodata++
		case EvDataOK:
			ok++
		}
	}
	if nodata != 2 || ok != 1 {
		t.Fatalf("events nodata=%d ok=%d", nodata, ok)
	}
}

func TestLevelBadWhenGroupSitsOnBrokenNode(t *testing.T) {
	s, _ := newTest()
	s.Check("a", true, 20)
	s.Check("b", true, 20)
	s.SetGroup("g", "failover", "a", nil)
	if l := s.Report(protos, "all", 5).Summary.Level; l != LevelOK {
		t.Fatalf("level %s", l)
	}
	s.SetSuspect("b", time.Hour, "x")
	if l := s.Report(protos, "all", 5).Summary.Level; l != LevelWarn {
		t.Fatalf("level %s", l)
	}
	s.SetSuspect("a", time.Hour, "x")
	if l := s.Report(protos, "all", 5).Summary.Level; l != LevelBad {
		t.Fatalf("level %s", l)
	}
}

func TestProtocolSummary(t *testing.T) {
	s, _ := newTest()
	for range 10 {
		s.Check("a", true, 10)
		s.Check("c", false, 0)
		s.Check("b", true, 10)
	}
	s.Probe("a", ProbeResult{OK: true, Mbit: 40})
	s.Probe("c", ProbeResult{OK: true, Mbit: 20})
	r := s.Report(protos, "all", 5)
	var vless, trojan ProtoReport
	for _, p := range r.Protocols {
		switch p.Protocol {
		case "vless":
			vless = p
		case "trojan":
			trojan = p
		}
	}
	if vless.Nodes != 2 || vless.Problem != 1 || vless.Fails != 10 || vless.FailPct != 50 || vless.Speed != 30 {
		t.Fatalf("%+v", vless)
	}
	if trojan.Problem != 0 || trojan.FailPct != 0 {
		t.Fatalf("%+v", trojan)
	}
	if r.Protocols[0].Protocol != "vless" {
		t.Fatalf("проблемный протокол первым: %+v", r.Protocols)
	}
}

func TestUnknownNodesAreHidden(t *testing.T) {
	s, _ := newTest()
	s.Check("ghost", false, 0)
	if r := s.Report(protos, "all", 5); len(r.Nodes) != 0 {
		t.Fatalf("%+v", r.Nodes)
	}
	s.Prune(func(n string) bool { return n != "ghost" }, func(string) bool { return true })
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.nodes) != 0 {
		t.Fatal("узел должен быть забыт")
	}
}

func TestNoteSwitchSkipsBaseline(t *testing.T) {
	s, _ := newTest()
	s.NoteSwitch("auto", "urltest", "a")
	s.NoteSwitch("auto", "urltest", "a")
	if r := s.Report(protos, "all", 5); r.Groups[0].Switches != 0 {
		t.Fatalf("первое наблюдение не переключение: %+v", r.Groups[0])
	}
	s.NoteSwitch("auto", "urltest", "b")
	r := s.Report(protos, "all", 5)
	if r.Groups[0].Switches != 1 || r.Groups[0].LastFrom != "a" || r.Groups[0].LastTo != "b" || r.Groups[0].LastWhy != WhyCore {
		t.Fatalf("%+v", r.Groups[0])
	}
}

func TestProbeAndObservedSpeed(t *testing.T) {
	s, _ := newTest()
	s.Probe("a", ProbeResult{OK: true, Mbit: 12.34})
	s.Probe("a", ProbeResult{OK: false, Err: "таймаут"})
	s.Observed("a", 80)
	s.Observed("a", 30)
	n := find(s.Report(protos, "all", 5), "a")
	if n.Speed != 12.3 || n.ProbeErr != "таймаут" || n.Obs != 30 || n.Peak != 80 {
		t.Fatalf("%+v", n)
	}
}

func TestSnapshotRoundTrip(t *testing.T) {
	s, _ := newTest()
	s.Check("a", false, 0)
	s.Switch("g", "a", "b", WhyDown)
	s.SetSuspect("b", time.Hour, "x")
	s.SetTraffic(100, 2000)
	path := filepath.Join(t.TempDir(), "sub", "stats.json")
	if err := s.Save(path); err != nil {
		t.Fatal(err)
	}
	s2, _ := newTest()
	s2.Now = s.Now
	if err := s2.Load(path); err != nil {
		t.Fatal(err)
	}
	r := s2.Report(protos, "all", 10)
	if find(r, "a").Outages != 1 || len(r.Groups) != 1 || !s2.IsSuspect("b") || r.Traffic.Down != 2000 || len(r.Events) != 3 {
		t.Fatalf("%+v", r)
	}
	if err := s2.Load(filepath.Join(t.TempDir(), "нет.json")); err == nil {
		t.Fatal("нет файла — ошибка, статистика остаётся")
	}
}

func TestEventsAreCapped(t *testing.T) {
	s, _ := newTest()
	for range maxEvents + 50 {
		s.Switch("g", "a", "b", WhyDown)
	}
	s.mu.Lock()
	n := len(s.events)
	s.mu.Unlock()
	if n != maxEvents {
		t.Fatalf("events %d", n)
	}
}

func TestResetClearsEverything(t *testing.T) {
	s, _ := newTest()
	s.Check("a", false, 0)
	s.Switch("g", "a", "b", WhyDown)
	s.Reset()
	r := s.Report(protos, "all", 10)
	if len(r.Nodes) != 0 || len(r.Groups) != 0 || len(r.Events) != 0 {
		t.Fatalf("%+v", r)
	}
}

func TestLevelBadWhenEveryNodeIsDown(t *testing.T) {
	s, _ := newTest()
	s.Check("a", false, 0)
	s.Check("b", false, 0)
	s.Check("c", false, 0)
	if l := s.Report(protos, "all", 5).Summary.Level; l != LevelBad {
		t.Fatalf("level %s", l)
	}
}

func TestOldFailureBecomesStale(t *testing.T) {
	s, c := newTest()
	s.Check("a", false, 0)
	s.Check("b", true, 10)
	if n := find(s.Report(protos, "all", 5), "a"); n.Status != StatusDown {
		t.Fatalf("%+v", n)
	}
	c.add(staleDown + time.Minute)
	r := s.Report(protos, "all", 5)
	if n := find(r, "a"); n.Status != StatusStale || r.Summary.Down != 0 || r.Summary.Level != LevelOK {
		t.Fatalf("устаревший сбой не должен считаться текущим: %+v %+v", n, r.Summary)
	}
	s.Check("a", true, 20) // новая проверка проходит — узел снова обычный
	if n := find(s.Report(protos, "all", 5), "a"); n.Status != StatusOK {
		t.Fatalf("%+v", n)
	}
}
