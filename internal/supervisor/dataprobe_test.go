package supervisor

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"corepanel/internal/model"
)

// proxyServing изображает HTTP-прокси ядра: любой запрос обслуживает handler.
func proxyServing(t *testing.T, h http.HandlerFunc) string {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return srv.URL
}

func shortProbe(t *testing.T) {
	t.Helper()
	old := probeTimeout
	probeTimeout = 700 * time.Millisecond
	t.Cleanup(func() { probeTimeout = old })
}

func TestFetchViaDeliversData(t *testing.T) {
	px := proxyServing(t, func(w http.ResponseWriter, r *http.Request) {
		w.Write(make([]byte, 300*1024))
	})
	r := fetchVia(context.Background(), px, "http://files.invalid/blob", 256*1024, true)
	if !r.OK || r.Bytes < 256*1024 || r.Mbit <= 0 || r.Err != "" {
		t.Fatalf("%+v", r)
	}
}

func TestFetchViaPingOKButNoData(t *testing.T) {
	shortProbe(t)
	// заголовки приходят сразу (как в проверке задержки), тело — нет
	px := proxyServing(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "262144")
		w.WriteHeader(200)
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	})
	r := fetchVia(context.Background(), px, "http://files.invalid/blob", 256*1024, true)
	if r.OK || r.Bytes != 0 || !strings.Contains(r.Err, "получено 0 из 256 КБ") {
		t.Fatalf("%+v", r)
	}
}

func TestFetchViaStallsHalfway(t *testing.T) {
	shortProbe(t)
	px := proxyServing(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "262144")
		w.Write(make([]byte, 20*1024))
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	})
	r := fetchVia(context.Background(), px, "http://files.invalid/blob", 256*1024, true)
	if r.OK || r.Bytes < 20*1024 || r.Bytes >= 256*1024 || !strings.Contains(r.Err, "из 256 КБ") {
		t.Fatalf("%+v", r)
	}
}

func TestFetchViaHTTPError(t *testing.T) {
	px := proxyServing(t, func(w http.ResponseWriter, r *http.Request) { http.Error(w, "no", http.StatusBadGateway) })
	r := fetchVia(context.Background(), px, "http://files.invalid/blob", 64*1024, true)
	if r.OK || !strings.Contains(r.Err, "HTTP 502") {
		t.Fatalf("%+v", r)
	}
}

func TestFetchViaShortFixedFileIsFine(t *testing.T) {
	px := proxyServing(t, func(w http.ResponseWriter, r *http.Request) { w.Write(make([]byte, 40*1024)) })
	// адрес без «{bytes}»: файл короче запрошенных 256 КБ, но пришёл целиком
	if r := fetchVia(context.Background(), px, "http://files.invalid/small.bin", 256*1024, false); !r.OK {
		t.Fatalf("%+v", r)
	}
	// а при размерном адресе нехватка байт — ошибка
	if r := fetchVia(context.Background(), px, "http://files.invalid/x?bytes=262144", 256*1024, true); r.OK {
		t.Fatalf("недокачанный файл принят: %+v", r)
	}
}

func TestFetchViaUnreachableProxy(t *testing.T) {
	r := fetchVia(context.Background(), "http://127.0.0.1:1", "http://files.invalid/blob", 1024, true)
	if r.OK || r.Err == "" {
		t.Fatalf("%+v", r)
	}
}

func TestDataProbeSkippedWhenInputIsNotListening(t *testing.T) {
	set := model.Default()
	set.Nodes = []model.Node{{Name: "a", Type: "vless", Server: "a.example", Port: 443}}
	set.Groups = []model.Group{{Name: "g", Type: "failover", Members: []string{"a"}}}
	set.Monitor = model.Monitor{DataCheck: true, ProbePort: 1}
	if r := dataProbe(context.Background(), set, "a"); !r.Skipped || r.OK {
		t.Fatalf("%+v", r)
	}
	if r := dataProbe(context.Background(), set, "not-in-groups"); !r.Skipped {
		t.Fatalf("узел вне групп: %+v", r)
	}
}
