package model

import (
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Monitor — наблюдение за узлами. Статистика сбоев и переключений идёт всегда и ничего не стоит;
// здесь настраивается то, что создаёт дополнительную нагрузку или трафик.
type Monitor struct {
	// StallOff выключает слежение за живыми соединениями (по умолчанию оно включено): узел, через который
	// несколько соединений подряд отправляют запросы, но ничего не получают, считается «пинг есть, данных нет».
	StallOff bool `json:"stall_off,omitempty"`
	// DataCheck — проверять передачу данных: через каждый узел из групп панель время от времени
	// скачивает небольшой файл. Это единственный способ найти узел, у которого пинг в порядке, а данные не идут.
	DataCheck bool `json:"data_check,omitempty"`
	// AvoidSubnet — после сбоя сначала брать узел из другой подсети. Diagnose — определять, что с узлом.
	AvoidSubnet bool `json:"avoid_subnet,omitempty"`
	Diagnose    bool `json:"diagnose,omitempty"`
	// AllDownPause — когда никто не отвечает, сначала проверить интернет напрямую и не опрашивать серверы часто.
	AllDownPause bool `json:"all_down_pause,omitempty"`
	// ProbeURL — откуда скачивать; «{bytes}» заменяется размером. Пусто — стандартный адрес.
	ProbeURL string `json:"probe_url,omitempty"`
	// ProbeKB — сколько килобайт скачивать за одну проверку (0 = 256).
	ProbeKB int `json:"probe_kb,omitempty"`
	// ProbeMinKbit — ниже этой скорости загрузки узел считается непригодным: так ловится урезанная скорость,
	// при которой файл всё же доходит (0 = 500 Кбит/с, -1 — скорость не проверять).
	ProbeMinKbit int `json:"probe_min_kbit,omitempty"`
	// Дополнительные функции, все по умолчанию выключены.
	KillConns    bool   `json:"kill_conns,omitempty"`    // разрывать соединения плохого узла после переключения
	DirectCheck  bool   `json:"direct_check,omitempty"`  // перед отметкой сравнить с загрузкой напрямую
	DirectURL    string `json:"direct_url,omitempty"`    // файл для прямой проверки (пусто — тот же, что для узлов)
	HourMemory   bool   `json:"hour_memory,omitempty"`   // помнить, в какие часы узел плох
	QualityChart bool   `json:"quality_chart,omitempty"` // круговая диаграмма качества за сутки
	ProtoHint    bool   `json:"proto_hint,omitempty"`    // сообщать, когда плохи все узлы одного протокола
	Telegram     bool   `json:"telegram,omitempty"`      // писать в Telegram, когда в группе не осталось рабочих узлов
	TGToken      string `json:"tg_token,omitempty"`
	TGChat       string `json:"tg_chat,omitempty"`
	// ProbeMinutes — как часто перепроверять текущий узел групп и узлы с отметкой (0 = 15).
	ProbeMinutes int `json:"probe_minutes,omitempty"`
	// ProbePort — первый из локальных портов проверки (0 = 19100); для каждого узла нужен свой порт подряд.
	ProbePort int `json:"probe_port,omitempty"`
	// SuspectMinutes — сколько группа не возвращается на узел, пойманный на «пинг есть, данных нет» (0 = 30).
	SuspectMinutes int `json:"suspect_minutes,omitempty"`
	// SweepOff выключает обход узлов по расписанию (по умолчанию он включён): раз в SweepMinutes проверяется
	// задержка всех узлов групп; не отвечающие получают отметку, в группах «быстрый до сбоя» выбираются в
	// последнюю очередь, в интерфейсе показываются в конце списка.
	SweepOff bool `json:"sweep_off,omitempty"`
	// SweepMinutes — как часто обходить узлы (0 = 30).
	SweepMinutes int `json:"sweep_minutes,omitempty"`
}

const (
	DefaultProbeURL       = "https://speed.cloudflare.com/__down?bytes={bytes}"
	DefaultProbeKB        = 256
	MinProbeKB            = 32
	MaxProbeKB            = 4096
	DefaultProbeMinutes   = 15
	DefaultProbeMinKbit   = 500
	MaxProbeMinKbit       = 100000
	MinProbeMinutes       = 5
	MaxProbeMinutes       = 1440
	DefaultProbePort      = 19100
	DefaultSuspectMinutes = 30
	DefaultSweepMinutes   = 30
	MinSweepMinutes       = 5
	MaxSweepMinutes       = 1440
	MinSuspectMinutes     = 5
	MaxSuspectMinutes     = 1440
	// MaxProbeTargets — сколько узлов можно проверять передачей данных: на каждый открывается свой локальный порт.
	MaxProbeTargets = 40
)

// KB — размер загрузки за проверку.
func (m Monitor) KB() int {
	if m.ProbeKB <= 0 {
		return DefaultProbeKB
	}
	return min(max(m.ProbeKB, MinProbeKB), MaxProbeKB)
}

// MinMbit — порог скорости в Мбит/с; 0 — порога нет.
func (m Monitor) MinMbit() float64 {
	switch {
	case m.ProbeMinKbit < 0:
		return 0
	case m.ProbeMinKbit == 0:
		return DefaultProbeMinKbit / 1000.0
	}
	return float64(min(m.ProbeMinKbit, MaxProbeMinKbit)) / 1000
}

// ProbeEvery — как часто перепроверять передачу данных у текущих узлов.
func (m Monitor) ProbeEvery() time.Duration {
	v := m.ProbeMinutes
	if v <= 0 {
		v = DefaultProbeMinutes
	}
	return time.Duration(min(max(v, MinProbeMinutes), MaxProbeMinutes)) * time.Minute
}

// SuspectTTL — срок отметки «пинг есть, данных нет».
func (m Monitor) SuspectTTL() time.Duration {
	v := m.SuspectMinutes
	if v <= 0 {
		v = DefaultSuspectMinutes
	}
	return time.Duration(min(max(v, MinSuspectMinutes), MaxSuspectMinutes)) * time.Minute
}

// SweepEvery — как часто обходить все узлы групп.
func (m Monitor) SweepEvery() time.Duration {
	v := m.SweepMinutes
	if v <= 0 {
		v = DefaultSweepMinutes
	}
	return time.Duration(min(max(v, MinSweepMinutes), MaxSweepMinutes)) * time.Minute
}

// SweepTargets — включённые узлы, которые состоят хотя бы в одной группе, без повторов.
func (s *Settings) SweepTargets() []string {
	active := map[string]bool{}
	for _, n := range s.Nodes {
		if !n.Disabled && !n.Offline {
			active[n.Name] = true
		}
	}
	var out []string
	seen := map[string]bool{}
	for _, g := range s.Groups {
		for _, m := range g.Members {
			if active[m] && !seen[m] {
				seen[m] = true
				out = append(out, m)
			}
		}
	}
	return out
}

// ScheduledTargets — кого проверять обходом по расписанию. Узлы групп, которые следят не за всеми, не
// трогаются, если их не держит другая группа с проверкой всех (выбор вручную такой не считается).
func (s *Settings) ScheduledTargets() []string {
	narrow, wide := map[string]bool{}, map[string]bool{}
	for _, g := range s.Groups {
		for _, m := range g.Members {
			switch {
			case g.Narrow():
				narrow[m] = true
			case g.Type != "selector":
				wide[m] = true
			}
		}
	}
	var out []string
	for _, n := range s.SweepTargets() {
		if !narrow[n] || wide[n] {
			out = append(out, n)
		}
	}
	return out
}

// PortBase — первый порт проверки.
func (m Monitor) PortBase() int {
	if m.ProbePort <= 0 {
		return DefaultProbePort
	}
	return m.ProbePort
}

// URL — адрес загрузки и сколько байт ожидать. Если в адресе нет «{bytes}», размер задаёт сам файл,
// и ждать надо не больше размера, объявленного сервером (want = 0 — читать, сколько отдадут, не больше KB).
func (m Monitor) URL() (u string, want int, sized bool) {
	u = strings.TrimSpace(m.ProbeURL)
	if u == "" {
		u = DefaultProbeURL
	}
	want = m.KB() * 1024
	if strings.Contains(u, "{bytes}") {
		return strings.ReplaceAll(u, "{bytes}", strconv.Itoa(want)), want, true
	}
	return u, want, false
}

// ProbeTargets — узлы, через которые проверяется передача данных, в порядке портов: сначала прямые участники
// групп «быстрый до сбоя», затем остальных групп. Пусто, пока проверка выключена.
func (s *Settings) ProbeTargets() []string {
	if !s.Monitor.DataCheck {
		return nil
	}
	active := map[string]bool{}
	for _, n := range s.Nodes {
		if !n.Disabled && !n.Offline {
			active[n.Name] = true
		}
	}
	var out []string
	seen := map[string]bool{}
	add := func(g Group) {
		for _, m := range g.Members {
			if active[m] && !seen[m] && len(out) < MaxProbeTargets {
				seen[m] = true
				out = append(out, m)
			}
		}
	}
	for _, g := range s.Groups {
		if g.Type == "failover" || g.Type == "failover_reserve" {
			add(g)
		}
	}
	for _, g := range s.Groups {
		if g.Type != "failover" && g.Type != "failover_reserve" {
			add(g)
		}
	}
	return out
}

// ProbePort — порт проверки узла; 0, если узел не проверяется.
func (s *Settings) ProbePort(node string) int {
	if node == "direct" { // вход для сравнения с прямым соединением — сразу после входов узлов
		if s.Monitor.DataCheck && (s.Monitor.DirectCheck || s.Monitor.Diagnose) {
			return s.Monitor.PortBase() + MaxProbeTargets
		}
		return 0
	}
	for i, n := range s.ProbeTargets() {
		if n == node {
			return s.Monitor.PortBase() + i
		}
	}
	return 0
}

// validateMonitor проверяет настройки наблюдения.
func (s *Settings) validateMonitor(add func(level, f string, a ...any)) {
	m := s.Monitor
	if m.ProbeKB != 0 && (m.ProbeKB < MinProbeKB || m.ProbeKB > MaxProbeKB) {
		add("error", "наблюдение: размер проверки должен быть от %d до %d КБ", MinProbeKB, MaxProbeKB)
	}
	if m.Telegram && (!tgTokenRe.MatchString(m.TGToken) || !tgChatRe.MatchString(m.TGChat)) {
		add("error", "наблюдение: для Telegram нужны токен бота (вида 123456:ABC…) и ID чата (число или @имя)")
	}
	if m.DirectURL != "" && !strings.HasPrefix(m.DirectURL, "http://") && !strings.HasPrefix(m.DirectURL, "https://") {
		add("error", "наблюдение: адрес для прямой проверки должен начинаться с http:// или https://")
	}
	if m.ProbeMinKbit < -1 || m.ProbeMinKbit > MaxProbeMinKbit {
		add("error", "наблюдение: минимальная скорость должна быть от 0 до %d Кбит/с (или -1, чтобы не проверять)", MaxProbeMinKbit)
	}
	if m.ProbeMinutes != 0 && (m.ProbeMinutes < MinProbeMinutes || m.ProbeMinutes > MaxProbeMinutes) {
		add("error", "наблюдение: период проверки передачи данных должен быть от %d до %d минут", MinProbeMinutes, MaxProbeMinutes)
	}
	if m.SuspectMinutes != 0 && (m.SuspectMinutes < MinSuspectMinutes || m.SuspectMinutes > MaxSuspectMinutes) {
		add("error", "наблюдение: срок отметки узла должен быть от %d до %d минут", MinSuspectMinutes, MaxSuspectMinutes)
	}
	if m.SweepMinutes != 0 && (m.SweepMinutes < MinSweepMinutes || m.SweepMinutes > MaxSweepMinutes) {
		add("error", "наблюдение: период обхода узлов должен быть от %d до %d минут", MinSweepMinutes, MaxSweepMinutes)
	}
	if u := strings.TrimSpace(m.ProbeURL); u != "" {
		pu, err := url.Parse(strings.ReplaceAll(u, "{bytes}", "1"))
		if err != nil || (pu.Scheme != "http" && pu.Scheme != "https") || pu.Host == "" {
			add("error", "наблюдение: адрес проверки должен начинаться с http:// или https://")
		}
	}
	if !m.DataCheck {
		return
	}
	targets := s.ProbeTargets()
	if len(targets) == 0 {
		add("warn", "наблюдение: проверять передачу данных пока нечего — в группах нет включённых узлов")
		return
	}
	base := m.PortBase()
	if base < 1024 || base+len(targets) > 65535 {
		add("error", "наблюдение: первый порт проверки должен быть от 1024 до %d", 65535-len(targets))
		return
	}
	used := map[int]string{}
	for what, p := range map[string]int{"mixed": s.Inbounds.MixedPort, "redirect": s.Inbounds.RedirPort, "tproxy": s.Inbounds.TProxyPort} {
		if p > 0 {
			used[p] = what
		}
	}
	for what, addr := range map[string]string{"Clash API": s.General.Controller, "DNS": s.DNS.Listen} {
		if _, ps, err := net.SplitHostPort(addr); err == nil {
			if p, err := strconv.Atoi(ps); err == nil && (what != "DNS" || s.DNS.Enabled) {
				used[p] = what
			}
		}
	}
	for _, p := range s.Proxies {
		if !p.Disabled && p.Port > 0 {
			used[p.Port] = "прокси «" + p.Name + "»"
		}
	}
	for i := range targets {
		if other := used[base+i]; other != "" {
			add("error", "наблюдение: порт проверки %d уже занят (%s): выберите другой первый порт проверки", base+i, other)
			return
		}
	}
	if len(targets) == MaxProbeTargets {
		add("warn", "наблюдение: передача данных проверяется только у первых %d узлов групп", MaxProbeTargets)
	}
}

var (
	tgTokenRe = regexp.MustCompile(`^\d+:[A-Za-z0-9_-]{20,}$`)
	tgChatRe  = regexp.MustCompile(`^(-?\d+|@[A-Za-z0-9_]{4,})$`)
)
