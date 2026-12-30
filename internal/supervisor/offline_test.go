package supervisor

import (
	"context"
	"slices"
	"testing"
	"time"
)

// Без интернета редкая полная проверка и запуск не должны записывать узлам сбои и отправлять их в резерв.
func TestOfflineRecordsNothing(t *testing.T) {
	for _, started := range []bool{true, false} {
		r := newRig(t, "failover_reserve", false)
		r.set.Monitor.AllDownPause = true
		st := &failoverState{}
		step := func() { r.sup.failoverStep(context.Background(), r.set, r.g, st) }
		if started {
			step()
		}
		for _, n := range []string{"a", "b", "c", "direct"} {
			r.kill(n)
		}
		step()
		st.fullAt = time.Now().Add(-offlineFullEvery)
		step()
		rep := r.sup.Stats.Report(StatsProtocols(r.set), "all", 50)
		var down []string
		for _, n := range rep.Nodes {
			if n.Fails > 0 {
				down = append(down, n.Name)
			}
		}
		slices.Sort(down)
		if len(down) != 0 || len(st.reserve) != 0 {
			t.Fatalf("после запуска=%v: сбои у %v, резерв %v", started, down, st.reserve)
		}
	}
}
