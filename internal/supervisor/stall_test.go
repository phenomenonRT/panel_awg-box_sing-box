package supervisor

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"corepanel/internal/stats"
)

// stoppedVideo — видео смотрели и выключили: по трём соединениям шли данные, потом клиент послал
// отмену (ответа на неё не бывает), и наступила тишина. ping — ответ проверки задержки.
func stoppedVideo(t *testing.T, ping ...int) *Supervisor {
	t.Helper()
	old := time.Now().Add(-time.Minute).Format(time.RFC3339Nano)
	var mu sync.Mutex
	up := uint64(4000)
	set := monitorCore(t, func() []clashConn {
		mu.Lock()
		defer mu.Unlock()
		var out []clashConn
		for i := range 3 {
			c := clashConn{ID: fmt.Sprint("y", i), Upload: up, Download: 5 << 20, Start: old, Chains: []string{"a", "auto"}}
			c.Metadata.Network = "tcp"
			out = append(out, c)
		}
		return out
	}, func() string { return `{"proxies":{}}` }, ping...)
	sup := &Supervisor{Logs: NewLogBuffer(50), Stats: stats.New()}
	ms := newMonitorState()
	sup.pollConnections(context.Background(), set, ms) // данные идут
	mu.Lock()
	up += 2000 // отмена просмотра
	mu.Unlock()
	sup.pollConnections(context.Background(), set, ms)
	sup.pollConnections(context.Background(), set, ms)
	return sup
}

func TestStoppedVideoIsNotABlock(t *testing.T) {
	sup := stoppedVideo(t, 50)
	if sup.Stats.IsSuspect("a") {
		t.Fatalf("видео выключили, а узел отмечен: %v", sup.Logs.Tail(100))
	}
	if !strings.Contains(strings.Join(sup.Logs.Tail(100), "\n"), "узел не трогаю") {
		t.Fatalf("журнал: %v", sup.Logs.Tail(100))
	}
	if !stoppedVideo(t).Stats.IsSuspect("a") {
		t.Fatal("не проходит и проверка задержки — узел надо отметить")
	}
}
