package model

import "slices"

// ConnLimit — сколько соединений держать с одним сервером и сколько узлов проверять одновременно.
type ConnLimit struct {
	Max int `json:"max,omitempty"` // соединений с сервером: 1–4, 0 — по умолчанию (3), -1 — не ограничивать
	// MuxNodes — узлы, серверы которых поддерживают мультиплексирование sing-box. Отмечает пользователь:
	// без поддержки на сервере такой узел перестанет работать. Хранятся имена, чтобы отметки переживали
	// обновление подписки.
	MuxNodes []string `json:"mux_nodes,omitempty"`
	Checks   int      `json:"checks,omitempty"` // узлов проверяется одновременно: 0 — 4
}

// DefaultMaxConns — ограничение, когда пользователь его не менял.
const DefaultMaxConns = 3

// Limit — сколько соединений держать с сервером; 0 — без ограничения.
func (c ConnLimit) Limit() int {
	switch {
	case c.Max == 0:
		return DefaultMaxConns
	case c.Max < 0:
		return 0
	}
	return c.Max
}

// DefaultParallelChecks — сколько узлов проверяется одновременно, если не задано.
const DefaultParallelChecks = 4

// ParallelChecks — сколько узлов проверять одновременно.
func (c ConnLimit) ParallelChecks() int {
	if c.Checks < 1 || c.Checks > DefaultParallelChecks {
		return DefaultParallelChecks
	}
	return c.Checks
}

// Muxable — можно ли включить узлу мультиплексирование: XTLS Vision с ним несовместим, а grpc, h2, quic и
// xhttp переиспользуют соединения сами.
func (n Node) Muxable() bool {
	switch n.Type {
	case "vless", "vmess", "trojan", "shadowsocks":
	default:
		return false
	}
	return n.Flow == "" && slices.Contains([]string{"", "tcp", "raw", "ws", "httpupgrade"}, n.Network)
}
