package server

import (
	"crypto/subtle"
	"net/http"
	"strconv"
	"strings"
	"time"

	"corepanel/internal/stats"
	"corepanel/internal/store"
	"corepanel/internal/supervisor"
)

// keyAuthed: запрос подписан ключом только для чтения (заголовок Authorization: Bearer, X-API-Key
// или параметр key). Такой ключ открывает только статистику и виджет.
func (s *Server) keyAuthed(r *http.Request) bool {
	want := s.St.PanelInfo().APIKeyHash
	if want == "" {
		return false
	}
	key := strings.TrimSpace(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
	if key == "" {
		key = r.Header.Get("X-API-Key")
	}
	if key == "" {
		key = r.URL.Query().Get("key")
	}
	if key == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(store.HashAPIKey(key)), []byte(want)) == 1
}

// readAllowed: статистику можно смотреть и после входа, и по ключу только для чтения.
func (s *Server) readAllowed(w http.ResponseWriter, r *http.Request) bool {
	if s.authed(r) || s.keyAuthed(r) {
		return true
	}
	fail(w, 401, "требуется вход или ключ")
	return false
}

func (s *Server) statsReport(w http.ResponseWriter, r *http.Request) {
	if !s.readAllowed(w, r) {
		return
	}
	set := s.St.Get()
	events, _ := strconv.Atoi(r.URL.Query().Get("events"))
	rep := s.Sup.Stats.Report(supervisor.StatsProtocols(set), r.URL.Query().Get("window"), events)
	ok(w, map[string]any{
		"report":     rep,
		"scan":       s.Sup.Scan(),
		"data_check": set.Monitor.DataCheck,
		"targets":    len(set.ProbeTargets()),
		"probe_kb":   set.Monitor.KB(),
		"api_key":    s.St.PanelInfo().APIKeyHash != "",
		"core":       s.Sup.Status().State,
	})
}

// widgetData — короткая сводка для плитки на рабочем столе: ничего лишнего и читается без разбора.
type widgetNode struct {
	Name     string  `json:"name"`
	Protocol string  `json:"protocol"`
	Status   string  `json:"status"`
	Detail   string  `json:"detail"`
	Speed    float64 `json:"speed_mbit"`
}

func statusText(n stats.NodeReport) string {
	switch n.Status {
	case stats.StatusDown:
		return "не отвечает"
	case stats.StatusNoData:
		return "пинг есть, данные не идут"
	case stats.StatusUnstable:
		return "нестабилен: " + strconv.Itoa(n.Outages) + " сбоев"
	case stats.StatusReserve:
		return "в резерве после сбоя"
	}
	return ""
}

func (s *Server) widget(w http.ResponseWriter, r *http.Request) {
	if !s.readAllowed(w, r) {
		return
	}
	set := s.St.Get()
	rep := s.Sup.Stats.Report(supervisor.StatsProtocols(set), "24h", 5)
	st := s.Sup.Status()
	level, headline := rep.Summary.Level, "Всё в порядке"
	switch {
	case st.State != "running":
		level, headline = stats.LevelBad, "Ядро не запущено"
	case level == stats.LevelBad:
		headline = "Есть проблема: группа сидит на неработающем узле"
	case level == stats.LevelWarn:
		var parts []string
		if n := rep.Summary.Down; n > 0 {
			parts = append(parts, strconv.Itoa(n)+" не отвечают")
		}
		if n := rep.Summary.NoData; n > 0 {
			parts = append(parts, strconv.Itoa(n)+" без данных")
		}
		if n := rep.Summary.Unstable; n > 0 {
			parts = append(parts, strconv.Itoa(n)+" нестабильны")
		}
		headline = "Узлы: " + strings.Join(parts, ", ")
	}
	problems := []widgetNode{}
	for _, n := range rep.Nodes {
		if txt := statusText(n); txt != "" && n.Status != stats.StatusReserve && len(problems) < 5 {
			problems = append(problems, widgetNode{Name: n.Name, Protocol: n.Protocol, Status: n.Status, Detail: txt, Speed: n.Speed})
		}
	}
	groups := []map[string]any{}
	for _, g := range rep.Groups {
		groups = append(groups, map[string]any{"name": g.Name, "current": g.Current, "switches_24h": g.Switches, "last_why": g.LastWhy})
	}
	ok(w, map[string]any{
		"level":      level,
		"headline":   headline,
		"core":       st.State,
		"summary":    rep.Summary,
		"problems":   problems,
		"groups":     groups,
		"down_mbit":  round1(rep.Traffic.Down * 8 / 1e6),
		"up_mbit":    round1(rep.Traffic.Up * 8 / 1e6),
		"updated_at": time.Now().Format(time.RFC3339),
	})
}

func round1(v float64) float64 { return float64(int(v*10+0.5)) / 10 }

func (s *Server) statsReset(w http.ResponseWriter, r *http.Request) {
	s.Sup.Stats.Reset()
	ok(w, map[string]any{"ok": true})
}

func (s *Server) statsScan(w http.ResponseWriter, r *http.Request) {
	if err := s.Sup.StartScan(s.St.Get()); err != nil {
		fail(w, 400, err.Error())
		return
	}
	ok(w, s.Sup.Scan())
}

// apiKey создаёт или отзывает ключ только для чтения. Ключ показывается один раз.
func (s *Server) apiKey(w http.ResponseWriter, r *http.Request) {
	var in struct{ Action string }
	if !decode(w, r, &in) {
		return
	}
	switch in.Action {
	case "create":
		key := store.RandomToken(24)
		if err := s.St.SetAPIKey(store.HashAPIKey(key)); err != nil {
			fail(w, 500, err.Error())
			return
		}
		ok(w, map[string]any{"key": key})
	case "revoke":
		if err := s.St.SetAPIKey(""); err != nil {
			fail(w, 500, err.Error())
			return
		}
		ok(w, map[string]any{"ok": true})
	default:
		fail(w, 400, "action: create или revoke")
	}
}
