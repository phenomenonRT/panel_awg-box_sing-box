package supervisor

import (
	"context"
	"testing"
	"time"
)

// Нет интернета: узлы не опрашиваются, не уходят в резерв, группа не переключается.
func TestOfflineKeepsNodes(t *testing.T) {
	r := newRig(t, "failover_reserve", false)
	r.set.Monitor.AllDownPause = true
	st := &failoverState{}
	step := func() time.Duration { return r.sup.failoverStep(context.Background(), r.set, r.g, st) }
	step() // b
	for _, n := range []string{"a", "b", "c", "direct"} {
		r.kill(n)
	}
	step()
	r.forget()
	step()
	if r.pinged("a", "b", "c") != 0 || !st.offline || len(st.reserve) != 0 || r.now != "b" {
		t.Fatalf("без связи: offline=%v резерв=%v узел=%s", st.offline, st.reserve, r.now)
	}
	// изредка узлы всё же проверяются, даже если «интернета нет»
	st.fullAt = time.Now().Add(-offlineFullEvery)
	r.forget()
	step()
	if r.pinged("a") == 0 {
		t.Fatal("редкая полная проверка не сделана")
	}
	r.mu.Lock()
	r.delays = map[string]int{"a": 50, "direct": 1}
	r.mu.Unlock()
	step()
	if st.offline || r.now != "a" {
		t.Fatalf("после восстановления: offline=%v узел=%s", st.offline, r.now)
	}
}

// Интернет есть, а узлы лежат: пауза растёт до минуты; без галочки остаётся 5 секунд.
func TestAllDownPauseGrows(t *testing.T) {
	for _, on := range []bool{true, false} {
		r := newRig(t, "failover", false)
		r.set.Monitor.AllDownPause = on
		r.g.Members = []string{"a", "b", "c", "direct"}
		for _, n := range []string{"a", "b", "c"} {
			r.kill(n)
		}
		st := &failoverState{}
		var got []time.Duration
		for range 4 {
			got = append(got, r.sup.failoverStep(context.Background(), r.set, r.g, st))
		}
		if last := got[3]; on && last <= 30*time.Second || !on && last != 30*time.Second {
			t.Fatalf("галочка %v: паузы %v", on, got)
		}
	}
}
