package supervisor

// Проверка передачи данных через конкретный узел. Проверка задержки (urltest, /delay) читает только заголовки
// ответа и потому не отличает узел, который пропускает мелкие пакеты, от узла, который пропускает данные:
// сервер с урезанной скоростью, обрыв крупных пакетов (MTU), заблокированный объём трафика. Здесь через
// узел скачивается файл целиком, и итог — реальный размер и скорость.
//
// К узлу панель попадает через отдельный локальный вход ядра (см. gen/probe.go), который ведёт только в него.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"corepanel/internal/model"
	"corepanel/internal/stats"
)

// probeTimeout — сколько всего ждать одну проверку: узел, который за это время не отдал нужное, не передаёт данные.
var probeTimeout = 20 * time.Second

// probeAddr — адрес проверочного входа ядра по порту (в тестах подменяется).
var probeAddr = func(port int) string { return net.JoinHostPort("127.0.0.1", strconv.Itoa(port)) }

// probeResult дополняет итог причиной «проверить не удалось»: тогда про узел ничего сказать нельзя.
type probeResult struct {
	stats.ProbeResult
	Skipped bool // проверочный вход не слушает: ядро остановлено или настройки не применены
	Status  int  // HTTP-код, если сервер проверки ответил не 200
}

// dataProbe скачивает файл через узел node.
func dataProbe(ctx context.Context, set *model.Settings, node string) probeResult {
	port := set.ProbePort(node)
	if port == 0 {
		return probeResult{Skipped: true, ProbeResult: stats.ProbeResult{Err: "узел не входит в проверку передачи данных"}}
	}
	addr := probeAddr(port)
	c, err := net.DialTimeout("tcp", addr, time.Second)
	if err != nil {
		return probeResult{Skipped: true, ProbeResult: stats.ProbeResult{Err: "проверочный вход ядра не отвечает: ядро остановлено или настройки не применены"}}
	}
	c.Close()

	target, want, sized := set.Monitor.URL()
	return tooSlow(fetchVia(ctx, "http://"+addr, target, want, sized), set.Monitor.MinMbit())
}

// tooSlow бракует узел, у которого файл дошёл, но медленнее порога: провайдер может не блокировать
// соединение, а прижимать его скорость.
func tooSlow(r probeResult, minMbit float64) probeResult {
	if r.OK && minMbit > 0 && r.Mbit < minMbit {
		r.OK = false
		r.Err = fmt.Sprintf("скорость %.2f Мбит/с ниже порога %.2f Мбит/с", r.Mbit, minMbit)
	}
	return r
}

// fetchVia скачивает target через HTTP-прокси proxy и сообщает, дошло ли нужное число байт.
func fetchVia(ctx context.Context, proxy, target string, want int, sized bool) probeResult {
	pu, err := url.Parse(proxy)
	if err != nil {
		return probeResult{ProbeResult: stats.ProbeResult{Err: err.Error()}}
	}
	tr := &http.Transport{
		Proxy:                 http.ProxyURL(pu),
		DisableKeepAlives:     true,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 12 * time.Second,
	}
	defer tr.CloseIdleConnections()
	ctx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return probeResult{ProbeResult: stats.ProbeResult{Err: err.Error()}}
	}
	req.Header.Set("User-Agent", "corepanel-probe")
	req.Header.Set("Cache-Control", "no-cache")
	req.Header.Set("Accept-Encoding", "identity")

	started := time.Now()
	resp, err := (&http.Client{Transport: tr}).Do(req)
	if err != nil {
		return probeResult{ProbeResult: stats.ProbeResult{Err: "соединение через узел не открылось: " + shortErr(err)}}
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return probeResult{Status: resp.StatusCode, ProbeResult: stats.ProbeResult{Err: fmt.Sprintf("сервер проверки ответил HTTP %d", resp.StatusCode)}}
	}
	need := want
	if !sized && resp.ContentLength > 0 && int(resp.ContentLength) < need {
		need = int(resp.ContentLength)
	}

	first := time.Time{}
	var got int
	buf := make([]byte, 32<<10)
	var readErr error
	for got < want {
		n, err := resp.Body.Read(buf)
		if n > 0 {
			if first.IsZero() {
				first = time.Now()
			}
			got += n
		}
		if err != nil {
			readErr = err
			break
		}
	}
	elapsed := time.Since(started)
	r := stats.ProbeResult{Bytes: got}
	enough := got >= need*9/10
	// файл без «{bytes}» может оказаться короче запрошенного: короткий, но целый ответ — тоже успех
	if !enough && !sized && errors.Is(readErr, io.EOF) && got >= 4096 {
		enough = true
	}
	if !enough {
		r.Err = fmt.Sprintf("получено %d из %d КБ за %.0f с", got/1024, need/1024, elapsed.Seconds())
		if readErr != nil && !errors.Is(readErr, io.EOF) && !errors.Is(readErr, context.DeadlineExceeded) {
			r.Err += ": " + shortErr(readErr)
		}
		return probeResult{ProbeResult: r}
	}
	span := time.Since(first).Seconds()
	if first.IsZero() || span < 0.05 {
		span = elapsed.Seconds()
	}
	if span <= 0 {
		span = 0.001
	}
	r.OK = true
	r.Mbit = float64(got) * 8 / 1e6 / span
	return probeResult{ProbeResult: r}
}

// shortErr сокращает ошибку сети до читаемого вида.
func shortErr(err error) string {
	var ne net.Error
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return "таймаут"
	case errors.As(err, &ne) && ne.Timeout():
		return "таймаут"
	}
	var ue *url.Error
	if errors.As(err, &ue) {
		err = ue.Err
	}
	msg := err.Error()
	if len(msg) > 120 {
		msg = msg[:120] + "…"
	}
	return msg
}
