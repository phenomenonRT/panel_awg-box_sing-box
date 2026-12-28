package supervisor

import (
	"context"
	"slices"
	"testing"

	"corepanel/internal/model"
)

func (r *rig) pinged(names ...string) (n int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, x := range names {
		n += r.pings[x]
	}
	return n
}

func (r *rig) forget() {
	r.mu.Lock()
	defer r.mu.Unlock()
	clear(r.pings)
}

func (r *rig) kill(node string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.delays[node] = 0
}

func TestWatchReserveUsesSpareOnly(t *testing.T) {
	r := newRig(t, "failover", false)
	r.g.Watch = model.WatchReserve
	st := &failoverState{}
	step := func() { r.sup.failoverStep(context.Background(), r.set, r.g, st) }
	step() // первый выбор: b — самый быстрый
	step() // текущий проверен, подобран запасной — следующий по кругу
	if r.now != "b" || !slices.Equal(st.spares, []string{"c"}) {
		t.Fatalf("текущий %s, запасные %v", r.now, st.spares)
	}
	r.forget()
	step()
	if r.pinged("a", "c") != 0 {
		t.Fatal("до срока запасной и остальные не трогаются")
	}
	r.kill("b")
	step()
	if r.now != "c" || r.pinged("a") != 0 {
		t.Fatalf("ждали запасной c без опроса остальных: %s, a=%d", r.now, r.pinged("a"))
	}
	r.kill("c")
	step() // подбор нового запасного не мешает: c упал — опрашиваются все
	if r.now != "a" {
		t.Fatalf("запасных не осталось — берётся любой рабочий: %s", r.now)
	}
}

func TestWatchCurrentPingsOnlyCurrentAndFails(t *testing.T) {
	r := newRig(t, "failover", false)
	r.g.Watch, r.g.Fails = model.WatchCurrent, 4
	st := &failoverState{}
	step := func() { r.sup.failoverStep(context.Background(), r.set, r.g, st) }
	step()
	r.forget()
	step()
	if r.pinged("a", "c") != 0 || r.pinged("b") != 1 || len(st.spares) != 0 {
		t.Fatalf("только текущий: a+c=%d b=%d", r.pinged("a", "c"), r.pinged("b"))
	}
	r.kill("b")
	r.forget()
	step()
	if r.now != "a" || r.pinged("b") < 4 {
		t.Fatalf("после 4 неудач — другой узел: %s, b=%d", r.now, r.pinged("b"))
	}
}

func TestScheduledTargetsSkipNarrowGroups(t *testing.T) {
	s := model.Default()
	for _, n := range []string{"a", "b", "c"} {
		s.Nodes = append(s.Nodes, model.Node{Name: n})
	}
	s.Groups = []model.Group{
		{Name: "g", Type: "failover", Watch: model.WatchCurrent, Members: []string{"a", "b"}},
		{Name: "all", Type: "selector", Members: []string{"a", "b", "c"}},
		{Name: "u", Type: "urltest", Members: []string{"b"}},
	}
	if got := s.ScheduledTargets(); !slices.Equal(got, []string{"b", "c"}) {
		t.Fatalf("обход: %v", got)
	}
}
