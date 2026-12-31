package supervisor

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"os/exec"
	"syscall"
	"testing"
	"time"

	"corepanel/internal/platform"
	"corepanel/internal/stats"
)

// Ядро останавливается посреди проверки: управление обрывает соединения. Это не сбой узлов.
func TestStoppingCoreIsNotNodeFailure(t *testing.T) {
	r := newRig(t, "failover", false)
	r.step("b", "после запуска", nil)
	r.mu.Lock()
	r.gone = map[string]bool{"b": true, "c": true}
	r.mu.Unlock()
	r.sup.sweepOnce(context.Background(), r.set)
	r.step("b", "ядро не отвечает — не переключаемся", nil)
	rep := r.report()
	for _, name := range []string{"b", "c"} {
		if n := node(rep, name); n.Fails != 0 || r.sup.Stats.IsSuspect(name) {
			t.Errorf("узлу %s записан сбой: %+v", name, n)
		}
	}
}

// Сразу после запуска ядра узлы ещё поднимаются: первый выбор не записывает им сбои.
func TestFirstPickRecordsNoFailures(t *testing.T) {
	r := newRig(t, "failover", false)
	r.step("b", "после запуска", func() { r.delays["a"], r.delays["c"] = 0, 0 })
	rep := r.report()
	for _, name := range []string{"a", "c"} {
		if n := node(rep, name); n.Fails != 0 {
			t.Errorf("узлу %s записан сбой при запуске: %+v", name, n)
		}
	}
}

// Трафик по UDP (QUIC) тоже виден в скорости узла.
func TestObservedSpeedCountsUDP(t *testing.T) {
	var down uint64
	set := monitorCore(t, func() []clashConn {
		down += 5 << 20
		c := clashConn{ID: "q", Download: down, Start: time.Now().Format(time.RFC3339Nano), Chains: []string{"a", "auto"}}
		c.Metadata.Network = "udp"
		return []clashConn{c}
	}, func() string { return fmt.Sprint(`{"proxies":{}}`) })
	sup := &Supervisor{Logs: NewLogBuffer(50), Stats: stats.New()}
	ms := newMonitorState()
	sup.pollConnections(context.Background(), set, ms)
	time.Sleep(20 * time.Millisecond)
	sup.pollConnections(context.Background(), set, ms)
	rep := sup.Stats.Report(StatsProtocols(set), "all", 20)
	if len(rep.Nodes) != 1 || rep.Nodes[0].Obs <= 0 {
		t.Fatalf("скорость по трафику не записана: %+v", rep.Nodes)
	}
}

// Проверки прекращаются сразу, как панель начала останавливать ядро, а не после его завершения.
func TestStopHaltsWatchersBeforeCoreExits(t *testing.T) {
	cmd := exec.Command("sh", "-c", "trap 'sleep 1; exit 0' TERM; echo ready; while :; do sleep 0.1; done")
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Skip(err)
	}
	if _, err := out.Read(make([]byte, 16)); err != nil { // перехват TERM уже стоит
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		_ = cmd.Wait()
		close(done)
	}()
	sup := &Supervisor{Logs: NewLogBuffer(10), Stats: stats.New(), Info: platform.Info{DataDir: t.TempDir()}}
	sup.cmd, sup.done = cmd, done
	quit := sup.watchUntilStopLocked(done)
	go func() { _ = sup.Stop() }()
	select {
	case <-quit:
	case <-time.After(3 * time.Second):
		t.Fatal("наблюдатели не остановлены")
	}
	select {
	case <-done:
		t.Fatal("наблюдатели остановлены только после завершения ядра")
	default:
	}
	<-done
}

// Зависшая проверка одного узла — не «ядро остановилось».
func TestCoreGoneIgnoresTimeouts(t *testing.T) {
	if coreGone(&url.Error{Op: "Get", URL: "x", Err: context.DeadlineExceeded}) {
		t.Fatal("истёкшее ожидание принято за остановку ядра")
	}
	if !coreGone(&url.Error{Op: "Get", URL: "x", Err: syscall.ECONNREFUSED}) {
		t.Fatal("отказ в соединении не распознан")
	}
	if coreGone(errors.New("Clash API вернул HTTP 503")) || coreGone(nil) {
		t.Fatal("ответ ядра принят за его остановку")
	}
}

// Считается прирост с прошлого опроса, а не весь объём соединения.
func TestUDPDownCountsOnlyNewBytes(t *testing.T) {
	c := clashConn{ID: "q", Download: 300, Chains: []string{"a", "auto"}}
	c.Metadata.Network = "udp"
	got := udpDown([]clashConn{c}, map[string]connRec{"q": {down: 100}}, map[string]bool{"a": true}, map[string]bool{"auto": true})
	if got["a"] != 200 {
		t.Fatalf("%v", got)
	}
}
